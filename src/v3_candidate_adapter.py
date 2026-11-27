#!/usr/bin/env python3
import base64
import json
import os
import subprocess
from datetime import timedelta
from pathlib import Path

from sigma_investigation import INDEX, WINDOW_END, WINDOW_START
from sigma_replay_detector import (dispatch_pending, es_search, open_ledger,
                                   output_file, parse_utc, read_authorization,
                                   save_alert, utc_string, write_reports)


BASE = Path(os.environ.get('IRIS_RUNTIME_DIR', Path(__file__).resolve().parents[1]))
RULE_LAB = Path(os.environ.get('IRIS_RULE_LAB_DIR', BASE / 'rule_lab'))
V3_RESULTS = RULE_LAB / 'attack_v3_optimization_results'
DEFAULT_CANDIDATES = V3_RESULTS / 'llm_candidate_samples.redacted.jsonl'
DEFAULT_PSEUDONYM_MAP = V3_RESULTS / 'local_only/pseudonym_map.json'
DEFAULT_LEDGER = BASE / 'data/v3_candidate_replay.sqlite'
DEFAULT_OUTPUT_DIR = BASE / 'exports/v3_reports'
RULE_LAB_PYTHON = Path(os.environ.get(
    'IRIS_RULE_LAB_PYTHON', BASE / '.venv/bin/python'))
ES_API_KEY_FILE = Path(os.environ.get(
    'IRIS_ES_API_KEY_FILE', BASE / 'private/mcp_api_key'))
UI_PASSWORD_FILE = Path(os.environ.get(
    'IRIS_UI_PASSWORD_FILE', BASE / 'private/ui_password'))
UI_USERNAME = os.environ.get('IRIS_UI_USERNAME', 'admin')


def read_candidates(path):
    candidates = []
    with path.open(encoding='utf-8') as source:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(f'Invalid V3 candidate JSON on line {line_number}') from error
            if not isinstance(item, dict):
                raise ValueError(f'V3 candidate line {line_number} is not an object')
            candidates.append(item)
    return candidates


def parse_event_ref(value):
    if not isinstance(value, str) or 'SYNTHETIC' in value:
        return None
    parts = value.split('/', 2)
    if len(parts) != 3 or not parts[2].isdigit():
        return None
    return parts[0], parts[1], int(parts[2])


def channel_matches(short_name, channel):
    value = str(channel or '').casefold()
    if short_name == 'sysmon':
        return 'sysmon' in value
    if short_name == 'ps_op':
        return 'powershell' in value and 'operational' in value
    if short_name == 'ps_classic':
        return value == 'windows powershell'
    if short_name == 'security':
        return value == 'security'
    if short_name == 'system':
        return value == 'system'
    return True


def source_record_id(source):
    winlog = source.get('winlog') if isinstance(source, dict) else None
    if not isinstance(winlog, dict):
        return None
    value = winlog.get('record_id')
    if value is None and isinstance(winlog.get('event_data'), dict):
        value = winlog['event_data'].get('RecordNumber')
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def evidence_search_body(evidence):
    parsed = parse_event_ref(evidence.get('event_ref'))
    if parsed is None:
        raise ValueError('Evidence has no resolvable local event reference')
    _, _, record_id = parsed
    timestamp = parse_utc(evidence['timestamp'])
    return {
        'size': 50,
        'track_total_hits': True,
        'query': {'bool': {'filter': [
            {'range': {'@timestamp': {
                'gte': utc_string(timestamp - timedelta(seconds=1)),
                'lte': utc_string(timestamp + timedelta(seconds=1)),
            }}},
            {'bool': {'should': [
                {'term': {'winlog.record_id': record_id}},
                {'term': {'winlog.record_id.keyword': str(record_id)}},
                {'term': {'winlog.event_data.RecordNumber': str(record_id)}},
            ], 'minimum_should_match': 1}},
        ]}},
        'sort': [{'@timestamp': 'asc'}],
    }


def resolve_evidence(evidence, expected_host, authorization):
    parsed = parse_event_ref(evidence.get('event_ref'))
    if parsed is None:
        return None
    _, short_channel, record_id = parsed
    response = es_search(evidence_search_body(evidence), authorization)
    expected_time = parse_utc(evidence['timestamp'])
    matches = []
    for hit in response.get('hits', {}).get('hits', []):
        source = hit.get('_source') or {}
        host = (source.get('host') or {}).get('name')
        channel = (source.get('winlog') or {}).get('channel')
        if not isinstance(host, str) or host.casefold() != expected_host.casefold():
            continue
        if source_record_id(source) != record_id or not channel_matches(short_channel, channel):
            continue
        event_time = parse_utc(source.get('@timestamp'))
        matches.append((abs((event_time - expected_time).total_seconds()), hit))
    if not matches:
        return None
    matches.sort(key=lambda item: (item[0], item[1].get('_id', '')))
    return matches[0][1]


def compact_v3_evidence(evidence, hit):
    parsed = parse_event_ref(evidence.get('event_ref'))
    return {
        'document_id': hit['_id'],
        'timestamp': hit['_source'].get('@timestamp'),
        'event_type': evidence.get('event_type'),
        'role': evidence.get('role'),
        'rule_id': evidence.get('rule_id'),
        'record_id': parsed[2] if parsed else None,
    }


def build_v3_alert(candidate, pseudonym_map, authorization):
    candidate_id = candidate.get('candidate_id')
    if not isinstance(candidate_id, str) or not candidate_id:
        raise ValueError('V3 candidate_id is required')
    host_id = candidate.get('host_id')
    expected_host = pseudonym_map.get(host_id)
    if not isinstance(expected_host, str) or not expected_host:
        raise ValueError(f'No local host mapping for V3 candidate {candidate_id}')

    resolved, unresolved = [], []
    cache = {}
    for evidence in candidate.get('observed_evidence') or []:
        parsed = parse_event_ref(evidence.get('event_ref'))
        if parsed is None:
            unresolved.append(evidence.get('event_ref'))
            continue
        cache_key = (parsed[1], parsed[2], evidence.get('timestamp'))
        hit = cache.get(cache_key)
        if hit is None:
            hit = resolve_evidence(evidence, expected_host, authorization)
            if hit is not None:
                cache[cache_key] = hit
        if hit is None:
            unresolved.append(evidence.get('event_ref'))
            continue
        resolved.append((evidence, hit))
    if not resolved:
        raise RuntimeError(f'No Elasticsearch evidence resolved for V3 candidate {candidate_id}')

    role_rank = {'anchor': 4, 'success_evidence': 3, 'corroboration': 2,
                 'join': 1, 'context': 0}
    representative_evidence, representative = max(
        resolved,
        key=lambda item: (parse_utc(item[1]['_source']['@timestamp']),
                          role_rank.get(item[0].get('role'), -1)))
    source = representative['_source']
    host = (source.get('host') or {}).get('name')
    event_time = source.get('@timestamp')
    if not host or not event_time or not representative.get('_id'):
        raise RuntimeError(f'Resolved V3 evidence is missing required fields: {candidate_id}')

    end_value = (candidate.get('time_range_utc') or {}).get('end') or event_time
    as_of = max(parse_utc(event_time), parse_utc(end_value))
    if not (WINDOW_START <= parse_utc(event_time) <= as_of < WINDOW_END):
        raise ValueError(f'V3 candidate {candidate_id} is outside the experiment window')

    process = source.get('process') if isinstance(source.get('process'), dict) else {}
    fields = {
        'event.code': str((source.get('event') or {}).get('code', '')),
        'winlog.channel': (source.get('winlog') or {}).get('channel', ''),
        'message': str(source.get('message', ''))[:4000],
        'v3.candidate_id': candidate_id,
        'v3.rule_ids': list(candidate.get('rule_ids') or []),
        'v3.attack_techniques': list(candidate.get('attack_techniques') or []),
        'v3.behavior_summary': str(candidate.get('behavior_summary', ''))[:1000],
        'v3.execution_success': candidate.get('execution_success'),
        'v3.join_quality': candidate.get('join_quality'),
        'v3.missing_telemetry': list(candidate.get('missing_telemetry') or []),
        'v3.evidence': [compact_v3_evidence(evidence, hit)
                        for evidence, hit in resolved],
        'v3.unresolved_evidence_count': len(unresolved),
    }
    if process.get('command_line'):
        fields['process.command_line'] = str(process['command_line'])[:4000]
    if process.get('entity_id'):
        fields['process.entity_id'] = str(process['entity_id'])

    rule_ids = list(candidate.get('rule_ids') or [])
    detection = {
        'v3_candidate': {
            'rule_ids': rule_ids,
            'attack_techniques': list(candidate.get('attack_techniques') or []),
            'unit_statuses': list(candidate.get('unit_statuses') or []),
        },
        'condition': 'v3_candidate',
    }
    alert = {
        'alert_id': 'v3-' + candidate_id,
        'as_of': utc_string(as_of),
        'rule': {
            'id': 'v3-candidate-' + candidate_id,
            'title': 'V3: ' + (str(candidate.get('behavior_summary') or candidate_id)[:300]),
            'level': 'high',
            'logsource': {'product': 'windows', 'service': 'rule_lab_v3'},
            'detection': detection,
            'falsepositives': ['V3 MATCH는 조사 후보이며 악성 확정이 아님'],
        },
        'event': {
            'index': INDEX,
            'id': representative['_id'],
            'timestamp': event_time,
            'host': host,
            'fields': fields,
        },
        'matched_on': ['v3.rule_ids', 'v3.observed_evidence'],
    }
    return alert, {
        'candidate': candidate,
        'representative_document': representative,
        'resolved_evidence': len(resolved),
        'unresolved_evidence': unresolved,
        'representative_role': representative_evidence.get('role'),
    }


def load_v3_alerts(candidate_path, mapping_path, authorization, start, end):
    candidates = read_candidates(candidate_path)
    pseudonym_map = json.loads(mapping_path.read_text(encoding='utf-8'))
    alerts, records = [], []
    considered = 0
    for candidate in candidates:
        if candidate.get('split') != 'DEV' or not candidate.get('requires_llm_review'):
            continue
        considered += 1
        alert, record = build_v3_alert(candidate, pseudonym_map, authorization)
        event_time = parse_utc(alert['event']['timestamp'])
        if start <= event_time < end:
            alerts.append(alert)
            records.append(record)
    ordered = sorted(zip(alerts, records),
                     key=lambda item: (item[0]['event']['timestamp'], item[0]['alert_id']))
    return [item[0] for item in ordered], [item[1] for item in ordered], {
        'candidate_lines': len(candidates),
        'reviewable_dev_candidates': considered,
        'resolved_alerts': len(ordered),
    }


def refresh_candidates():
    if not RULE_LAB_PYTHON.is_file():
        raise RuntimeError(f'Rule-lab Python is missing: {RULE_LAB_PYTHON}')
    completed = subprocess.run(
        [str(RULE_LAB_PYTHON), '-m', 'attack_v3_optimized.export_run'],
        cwd=RULE_LAB, text=True, capture_output=True, timeout=900, check=False)
    if completed.returncode != 0:
        raise RuntimeError('V3 candidate refresh failed: ' + completed.stderr[-2000:])
    return completed.stdout.strip().splitlines()


def run_v3(*, start, end, ledger, output_dir, max_alerts=None,
           siem_only=False, refresh=False):
    if refresh:
        refresh_lines = refresh_candidates()
        print(json.dumps({'mode': 'v3_refresh', 'output': refresh_lines},
                         ensure_ascii=False), flush=True)
    for path in (DEFAULT_CANDIDATES, DEFAULT_PSEUDONYM_MAP):
        if not path.is_file():
            raise RuntimeError(f'Required V3 file is missing: {path}')
    es_auth = read_authorization(ES_API_KEY_FILE, 'ApiKey')
    alerts, records, stats = load_v3_alerts(
        DEFAULT_CANDIDATES, DEFAULT_PSEUDONYM_MAP, es_auth, start, end)
    if siem_only:
        path, output = output_file(output_dir, 'v3_siem_candidates', '.jsonl')
        try:
            for alert, record in zip(alerts, records):
                output.write(json.dumps({
                    'alert': alert,
                    'candidate': record['candidate'],
                    'representative_siem_log': record['representative_document']['_source'],
                    'resolved_evidence': record['resolved_evidence'],
                    'unresolved_evidence': record['unresolved_evidence'],
                }, ensure_ascii=False) + '\n')
        finally:
            output.close()
        summary = {'status': 'complete', 'mode': 'v3_siem', **stats,
                   'llm_calls': 0, 'full_logs': str(path)}
        print(json.dumps(summary, ensure_ascii=False), flush=True)
        return summary

    ui_password = UI_PASSWORD_FILE.read_text(encoding='utf-8').strip()
    ui_auth = 'Basic ' + base64.b64encode(
        f'{UI_USERNAME}:{ui_password}'.encode()).decode()
    connection = open_ledger(ledger)
    try:
        for alert in alerts:
            save_alert(connection, alert)
        submitted, limit_reached = dispatch_pending(
            connection, ui_auth, max_alerts, 0, start, end)
    finally:
        connection.close()
    report_paths, alert_count, done = write_reports(ledger, start, end, output_dir)
    summary = {
        'status': 'limit_reached' if limit_reached else 'complete',
        'mode': 'v3', **stats,
        'new_investigations': submitted,
        'alerts': alert_count,
        'investigations_done': done,
        'reports': [str(path) for path in report_paths],
        'ledger': str(ledger),
    }
    print(json.dumps(summary, ensure_ascii=False), flush=True)
    return summary
