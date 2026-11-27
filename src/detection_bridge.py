#!/usr/bin/env python3
import argparse
import base64
import hashlib
import html
import json
import os
import re
import sqlite3
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import sigma_investigation as si
from sigma_replay_detector import (es_search, parse_utc, read_authorization, report_html,
                                   request_json, utc_string)

BASE = Path(os.environ.get('IRIS_RUNTIME_DIR', Path(__file__).resolve().parents[1]))
RULE_LAB = Path(os.environ.get('IRIS_RULE_LAB_DIR', BASE / 'rule_lab'))
SIGMA_SNAPSHOT = RULE_LAB / 'sigmahq_snapshot'
DEFAULT_API_URL = os.environ.get(
    'IRIS_INVESTIGATION_URL', 'http://127.0.0.1:8766/api/investigate')
ES_API_KEY_FILE = Path(os.environ.get(
    'IRIS_ES_API_KEY_FILE', BASE / 'private/mcp_api_key'))
UI_PASSWORD_FILE = Path(os.environ.get(
    'IRIS_UI_PASSWORD_FILE', BASE / 'private/ui_password'))
UI_USERNAME = os.environ.get('IRIS_UI_USERNAME', 'admin')
SCHEMA_VERSION = 'detection-bridge-1.0'
BRIDGE_VERSION = 'bridge-alert-1.0'
FORBIDDEN_PATH_TOKENS = ('temporal_test', '2025-01-08', 'ground_truth', 'groundtruth', 'label')
CHANNELS = {
    'sysmon': 'Microsoft-Windows-Sysmon/Operational',
    'security': 'Security',
    'system': 'System',
    'ps_op': 'Microsoft-Windows-PowerShell/Operational',
    'ps_classic': 'Windows PowerShell',
    'wmi': 'Microsoft-Windows-WMI-Activity/Operational',
    'task': 'Microsoft-Windows-TaskScheduler/Operational',
    'winrm': 'Microsoft-Windows-WinRM/Operational',
    'application': 'Application',
}
EVIDENCE_ROLES = ('anchor', 'sigma_match', 'success_evidence', 'corroboration', 'join', 'context')
MAX_SIGMA_DETECTION_CHARS = 1500


class RefusedInput(ValueError):
    pass


def now():
    return utc_string(datetime.now(timezone.utc))


def iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(
        timespec='milliseconds').replace('+00:00', 'Z')


def sha(value):
    if not isinstance(value, (bytes, str)):
        value = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    if isinstance(value, str):
        value = value.encode()
    return hashlib.sha256(value).hexdigest()


def guard_path(path):
    text = str(path).casefold()
    parts = [part.casefold() for part in Path(path).parts]
    if any(token in text for token in FORBIDDEN_PATH_TOKENS) or 'test' in parts:
        raise RefusedInput(f'Refusing TEST / Ground-Truth / label path: {path}')
    return path


def read_candidates(path):
    guard_path(path)
    manifest_path = path.parent / 'manifest.json'
    manifest = json.loads(manifest_path.read_text(encoding='utf-8')) if manifest_path.is_file() else {}
    if manifest and (manifest.get('ground_truth_used') or manifest.get('test_accessed')):
        raise RefusedInput('Candidate run manifest reports Ground Truth or TEST access')
    candidates = []
    with path.open(encoding='utf-8') as source:
        for number, line in enumerate(source, 1):
            if not line.strip():
                continue
            item = json.loads(line)
            if item.get('schema_version') != SCHEMA_VERSION:
                raise ValueError(f'line {number}: unsupported schema {item.get("schema_version")}')
            if item.get('split') != 'DEV':
                raise RefusedInput(f'line {number}: only DEV candidates are accepted')
            if item.get('ground_truth_used') or item.get('test_accessed'):
                raise RefusedInput(f'line {number}: candidate reports Ground Truth/TEST access')
            candidates.append(item)
    return candidates, manifest


# 증거 조회
def resolution_query(evidence):
    ts = evidence['ts']
    return {
        'size': 10, 'track_total_hits': True,
        '_source': ['@timestamp', 'host.name', 'winlog.channel', 'winlog.record_id', 'event.code'],
        'query': {'bool': {'filter': [
            {'term': {'host.name': {'value': evidence['host'], 'case_insensitive': True}}},
            {'term': {'winlog.record_id': int(evidence['rid'])}},
            {'range': {'@timestamp': {'gte': iso(ts - 1), 'lte': iso(ts + 1)}}},
        ]}},
    }


def resolve_evidence(evidence, es_auth, cache, search=es_search):
    if evidence.get('stub_no_event1'):
        return {'state': 'NO_RAW_EVENT_STUB',
                'reason': 'process known only from other events (no Event 1 observed)'}
    if evidence.get('rid') is None or evidence.get('chan') not in CHANNELS:
        return {'state': 'NO_RESOLVABLE_KEY', 'reason': 'record ID or channel missing'}
    key = (evidence['host'].casefold(), evidence['chan'], int(evidence['rid']),
           round(evidence['ts'], 3))
    if key in cache:
        return cache[key]
    response = search(resolution_query(evidence), es_auth, si.INDEX)
    channel = CHANNELS[evidence['chan']]
    matches = []
    for hit in response.get('hits', {}).get('hits', []):
        source = hit.get('_source') or {}
        winlog = source.get('winlog') or {}
        host = (source.get('host') or {}).get('name') or ''
        if host.casefold() != key[0] or winlog.get('channel') != channel:
            continue
        if int(winlog.get('record_id', -1)) != key[2]:
            continue
        if abs(parse_utc(source['@timestamp']).timestamp() - evidence['ts']) > 0.0015:
            continue
        if evidence.get('eid') is not None and str((source.get('event') or {}).get('code')) != str(evidence['eid']):
            continue
        matches.append({'document_id': hit['_id'], 'timestamp': source['@timestamp'],
                        'host': host, 'channel': winlog.get('channel'),
                        'event_code': str((source.get('event') or {}).get('code'))})
    if len(matches) == 1:
        result = {'state': 'RESOLVED_UNIQUE', **matches[0]}
    elif matches:
        result = {'state': 'AMBIGUOUS_MULTIPLE', 'documents': matches,
                  'reason': f'{len(matches)} documents share host/channel/record/time'}
    else:
        result = {'state': 'NOT_FOUND', 'reason': 'no document with the same host/channel/record/time'}
    cache[key] = result
    return result


# 경보 생성
def sigma_rule_metadata(rule):
    path = rule.get('path')
    if not path:
        return None
    import yaml
    full = (SIGMA_SNAPSHOT / path).resolve()
    if SIGMA_SNAPSHOT.resolve() not in full.parents or not full.is_file():
        return None
    data = yaml.safe_load(full.read_text(encoding='utf-8'))
    detection = data.get('detection') or {}
    if len(json.dumps(detection, ensure_ascii=False, default=str)) > MAX_SIGMA_DETECTION_CHARS:
        detection = {'condition': detection.get('condition'),
                     'omitted': 'selection lists omitted for model context; see rule path',
                     'rule_path': path}
    return {'id': data.get('id') or rule['id'], 'title': data.get('title') or rule.get('title') or rule['id'],
            'logsource': data.get('logsource') or {}, 'detection': json.loads(json.dumps(detection, default=str)),
            'level': data.get('level', 'medium'), 'falsepositives': data.get('falsepositives') or []}


def compact_bridge_candidate(candidate):
    units = [{
        'rule_id': unit['rule_id'], 'title_ko': unit.get('title_ko'), 'status': unit['status'],
        'success_evidence': unit.get('success_evidence'),
        'missing_evidence': (unit.get('missing_evidence') or [])[:3],
        'first_detected_at': unit.get('first_detected_at'),
    } for unit in candidate.get('units', [])[:8]]
    uncertainty = candidate.get('uncertainty') or {}
    return si.drop_empty({
        'candidate_id': candidate['candidate_id'], 'incident_id': candidate['incident_id'],
        'sources': candidate['sources'], 'detected_at': candidate['detected_at'],
        'as_of': candidate['as_of'], 'time_range_utc': candidate.get('time_range_utc'),
        'v3_units': units,
        'sigma_rules': [{'id': r['id'], 'title': r.get('title'), 'level': r.get('level')}
                        for r in candidate.get('sigma_rules', [])[:6]],
        'attack_techniques': candidate.get('attack_techniques', [])[:8],
        'request_vs_success': 'command lines are requests; success needs a separate success event',
        'join_quality': uncertainty.get('join_quality'),
        'finalization': uncertainty.get('finalization'),
        'host_telemetry_absent': uncertainty.get('host_telemetry_absent'),
        'stub_processes': uncertainty.get('stub_processes'),
        'model_verdict_is_not_ground_truth': True,
    })


def evidence_view(evidence, resolution):
    process = evidence.get('guid')
    linked = evidence.get('linked_process') or {}
    return si.drop_empty({
        'evidence_index': evidence.get('evidence_index'),
        'document_id': resolution.get('document_id'),
        'timestamp': resolution.get('timestamp') or iso(evidence['ts']),
        'event_code': resolution.get('event_code'),
        'event_type': ('process_stub_no_event1' if evidence.get('stub_no_event1')
                       else evidence.get('event_label')),
        'roles': evidence.get('roles'), 'rule_ids': (evidence.get('rule_ids') or [])[:4],
        'process': ({'guid': process, 'image': evidence.get('image')} if process else None),
        'linked_process': ({'guid': linked.get('guid'), 'via': linked.get('via'),
                            'image': linked.get('image')} if linked else None),
        'file_path': evidence.get('path'),
        'resolution': resolution['state'],
    })


def choose_representative(candidate, resolved):
    anchors = [(e, r) for e, r in resolved
               if {'anchor', 'sigma_match'} & set(e.get('roles') or [])]
    pool = anchors or resolved
    return min(pool, key=lambda item: (item[0]['ts'], item[0].get('evidence_index') or 0))


def build_alert(candidate, es_auth, cache, search=es_search):
    as_of = parse_utc(candidate['as_of'])
    detected_at = parse_utc(candidate['detected_at'])
    if not as_of < detected_at:
        raise ValueError('as_of must precede detected_at')
    resolutions, resolved = [], []
    for evidence in candidate['evidence']:
        if evidence['ts'] > as_of.timestamp() + 1e-6:
            raise ValueError(f'future evidence in candidate {candidate["candidate_id"]}')
        resolution = resolve_evidence(evidence, es_auth, cache, search)
        resolutions.append({'evidence_index': evidence.get('evidence_index'),
                            'key': {k: evidence.get(k) for k in ('host', 'chan', 'eid', 'rid')}
                                   | {'ts': iso(evidence['ts'])},
                            'roles': evidence.get('roles'), **resolution})
        if resolution['state'] == 'RESOLVED_UNIQUE':
            if parse_utc(resolution['timestamp']) > as_of:
                raise ValueError('resolved document is after as_of')
            resolved.append((evidence, resolution))
    counts = defaultdict(int)
    for item in resolutions:
        counts[item['state']] += 1
    record = {'evidence': resolutions, 'counts': dict(counts)}
    if not resolved:
        record['status'] = 'unresolved'
        return None, record
    rep_evidence, rep = choose_representative(candidate, resolved)
    doc = search({'size': 1, 'query': {'ids': {'values': [rep['document_id']]}}}, es_auth, si.INDEX)
    hits = doc.get('hits', {}).get('hits', [])
    if len(hits) != 1:
        record['status'] = 'unresolved'
        record['reason'] = 'representative document disappeared'
        return None, record
    source = hits[0]['_source']
    process = source.get('process') if isinstance(source.get('process'), dict) else {}
    fields = {
        'event.code': str((source.get('event') or {}).get('code', '')),
        'winlog.channel': (source.get('winlog') or {}).get('channel', ''),
        'message': str(source.get('message', ''))[:4000],
    }
    if process.get('command_line'):
        fields['process.command_line'] = str(process['command_line'])[:4000]
    if process.get('entity_id'):
        fields['process.entity_id'] = str(process['entity_id'])
    by_index = {item['evidence_index']: item for item in resolutions}
    if 'V3' in candidate['sources']:
        # V3 조사 필드 구성
        fields['v3.candidate_id'] = candidate['candidate_id']
        fields['v3.rule_ids'] = candidate['rule_ids']['v3']
        fields['v3.attack_techniques'] = candidate.get('attack_techniques', [])
        fields['v3.join_quality'] = (candidate.get('uncertainty') or {}).get('join_quality')
        fields['v3.missing_telemetry'] = (candidate.get('uncertainty') or {}).get('host_telemetry_absent', [])
        fields['v3.unresolved_evidence_count'] = sum(
            1 for item in resolutions if item['state'] != 'RESOLVED_UNIQUE')
        fields['v3.evidence'] = [evidence_view(e, by_index[e.get('evidence_index')])
                                 for e in candidate['evidence']][:12]
    bridge = compact_bridge_candidate(candidate)
    sigma_rule = None
    if candidate['sources'] == ['SIGMA'] and candidate.get('sigma_rules'):
        sigma_rule = sigma_rule_metadata(candidate['sigma_rules'][0])
    if sigma_rule is not None:
        # 기존 Sigma 경보 형식 유지
        rule = dict(sigma_rule)
        rule['detection'] = dict(rule['detection']) | {'bridge_candidate': bridge}
        matched_on = ['sigma.rule', 'bridge.evidence']
    else:
        titles = [u.get('title_ko') or u['rule_id'] for u in candidate.get('units', [])]
        titles += [r.get('title') or r['id'] for r in candidate.get('sigma_rules', [])]
        rule = {
            'id': 'bridge:' + '+'.join(candidate['rule_ids']['v3'] + candidate['rule_ids']['sigma'])[:300],
            'title': ('+'.join(candidate['sources']) + ': ' + ' / '.join(dict.fromkeys(titles)))[:300],
            'level': 'high' if 'V3' in candidate['sources'] else 'medium',
            'logsource': {'product': 'windows', 'service': 'rule_lab_prefix_replay'},
            'detection': {'bridge_candidate': bridge, 'condition': 'bridge_candidate'},
            'falsepositives': ['탐지 후보는 조사 대상일 뿐 악성 확정이 아님'],
        }
        matched_on = ['bridge.sources', 'bridge.evidence']
    alert = {
        'alert_id': 'bridge-' + candidate['candidate_id'],
        'as_of': candidate['as_of'],
        'rule': rule,
        'event': {'index': si.INDEX, 'id': rep['document_id'], 'timestamp': source['@timestamp'],
                  'host': (source.get('host') or {}).get('name'), 'fields': fields},
        'matched_on': matched_on,
    }
    si.validate_alert(alert)
    record['status'] = 'resolved'
    record['representative'] = {'evidence_index': rep_evidence.get('evidence_index'),
                                'event_type': rep_evidence.get('event_label'),
                                'roles': rep_evidence.get('roles'), 'document_id': rep['document_id']}
    return alert, record


# 조사 제외 정책
def load_suppressions(path):
    if not path:
        return None
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    for policy in data['policies']:
        policy['_regex'] = re.compile(policy['command_line_regex'])
        for key in ('id', 'sources', 'sigma_rule_ids', 'event_code', 'image', 'parent_images'):
            if not policy.get(key):
                raise RefusedInput(f'suppression policy missing {key}')
    data['sha256'] = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    return data


def sysmon_field(message, name):
    match = re.search(r'(?m)^' + re.escape(name) + r': (.*?)\r?$', message)
    return match.group(1) if match else None


def suppression_match(candidate, alert, resolution, suppressions):
    if not suppressions or alert is None:
        return None
    fields = alert['event']['fields']
    message = fields.get('message', '')
    for policy in suppressions['policies']:
        if (sorted(candidate['sources']) != sorted(policy['sources'])
                or sorted(candidate['rule_ids']['sigma']) != sorted(policy['sigma_rule_ids'])
                or candidate['rule_ids']['v3']
                or len(candidate['evidence']) != 1
                or resolution.get('counts') != {'RESOLVED_UNIQUE': 1}
                or fields.get('event.code') != policy['event_code']):
            continue
        image = sysmon_field(message, 'Image')
        command = sysmon_field(message, 'CommandLine')
        parent = sysmon_field(message, 'ParentImage')
        if (image and image.lower() == policy['image'].lower() and command
                and policy['_regex'].fullmatch(command) and parent
                and parent.lower() in {p.lower() for p in policy['parent_images']}):
            return policy['id']
    return None


# 조사 재사용 키
def investigation_config(mode):
    code = Path(si.__file__).read_bytes()
    prompts = {'planner': si.PLANNER_SYSTEM, 'analyst': si.ANALYST_SYSTEM,
               'schema': si.ANALYST_SCHEMA, 'tool': si.SEARCH_LOGS_TOOL}
    return {'mode': mode, 'model': si.MODEL if mode == 'real' else 'mock-deterministic-1',
            'prompt_sha256': sha(prompts), 'investigation_code_sha256': sha(code),
            'max_stages': si.MAX_STAGES, 'bridge_version': BRIDGE_VERSION}


def reuse_key(alert, config):
    fields = alert['event']['fields']
    material = {
        'config': config, 'as_of': alert['as_of'], 'event_id': alert['event']['id'],
        'rule_id': alert['rule']['id'],
        'bridge': {k: v for k, v in alert['rule']['detection']['bridge_candidate'].items()
                   if k not in ('candidate_id', 'incident_id', 'detected_at')},
        'evidence': [(e.get('document_id'), e.get('resolution'), tuple(e.get('roles') or []))
                     for e in fields.get('v3.evidence', [])],
    }
    return sha(material)


# 실행 기록
def open_ledger(path):
    connection = sqlite3.connect(path)
    os.chmod(path, 0o600)
    connection.executescript('''
    CREATE TABLE IF NOT EXISTS candidates (
        candidate_id TEXT PRIMARY KEY, incident_id TEXT NOT NULL, version INTEGER NOT NULL,
        supersedes TEXT, detected_at TEXT NOT NULL, as_of TEXT NOT NULL, host TEXT NOT NULL,
        sources TEXT NOT NULL, requires_review INTEGER NOT NULL, status TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0, reuse_key TEXT, alert_json TEXT,
        resolution_json TEXT, result_json TEXT, result_origin TEXT, error TEXT,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS investigations (
        reuse_key TEXT PRIMARY KEY, config_json TEXT NOT NULL, first_candidate_id TEXT NOT NULL,
        result_json TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT, tick TEXT, candidate_id TEXT, event TEXT, detail TEXT,
        at TEXT NOT NULL);
    ''')
    connection.commit()
    return connection


def log(connection, tick, candidate_id, event, detail=None):
    connection.execute('INSERT INTO events (tick, candidate_id, event, detail, at) VALUES (?,?,?,?,?)',
                       (tick, candidate_id, event,
                        json.dumps(detail, ensure_ascii=False) if detail is not None else None, now()))


def set_status(connection, candidate_id, status, **values):
    columns = ['status = ?', 'updated_at = ?']
    params = [status, now()]
    for name, value in values.items():
        columns.append(f'{name} = ?')
        params.append(value)
    connection.execute(f'UPDATE candidates SET {", ".join(columns)} WHERE candidate_id = ?',
                       params + [candidate_id])


# 조사기
MOCK_STATS = {'calls': 0, 'max_input_chars': 0}


def mock_chat(messages, **kwargs):
    system = messages[0]['content']
    MOCK_STATS['calls'] += 1
    MOCK_STATS['max_input_chars'] = max(MOCK_STATS['max_input_chars'],
                                        sum(len(m['content']) for m in messages))
    if system == si.PLANNER_SYSTEM:
        return {'role': 'assistant', 'content': 'NO_MORE_QUERIES'}
    payload = json.loads(messages[1]['content'])
    observed = payload.get('observed_events') or []
    return {'role': 'assistant', 'content': json.dumps({
        'decision': 'stop', 'verdict': 'inconclusive',
        'summary': '[MOCK] 모의 모델 응답입니다. 실제 판정이 아닙니다.',
        'findings': [f'[MOCK] 관측 이벤트 {len(observed)}건 수신'],
        'timeline': [{'event_index': e['event_index'], 'description': '[MOCK] 관측 이벤트'}
                     for e in observed[:2]],
        'investigation': '[MOCK] 연결 경로 시험용 응답입니다.',
        'limitations': ['[MOCK] 모델 추론을 수행하지 않았습니다.'],
        'recommendations': [], 'next_question': ''}, ensure_ascii=False)}


def make_investigator(mode, api_url):
    if mode == 'mock':
        return lambda alert: si.investigate(alert, chat_fn=mock_chat)
    if mode == 'real':
        password = UI_PASSWORD_FILE.read_text(encoding='utf-8').strip()
        authorization = 'Basic ' + base64.b64encode(
            f'{UI_USERNAME}:{password}'.encode()).decode()

        def call(alert):
            result = request_json(api_url, method='POST', body=alert,
                                  authorization=authorization, timeout=1900)
            if result.get('alert_id') != alert['alert_id'] or result.get('verdict') not in (
                    'true_positive', 'false_positive', 'inconclusive'):
                raise RuntimeError('Investigation API returned an invalid response: '
                                   + str(result.get('error', ''))[:300])
            return result
        return call
    return None


def annotate_result(result, alert):
    # 보고서 증거 연결
    host = str(alert['event']['host']).casefold()
    detector = [dict(item) for item in alert['event']['fields'].get('v3.evidence', []) if item.get('document_id')]
    detector.append({'evidence_index': 'alert', 'document_id': alert['event']['id'],
                     'timestamp': alert['event']['timestamp'],
                     'event_code': alert['event']['fields'].get('event.code')})
    mapped = 0
    for event in result.get('evidence_events') or []:
        same = [d for d in detector if d.get('timestamp') == event.get('timestamp') and
                str(d.get('event_code')) == str(event.get('event_code')) and
                str(event.get('host', '')).casefold() == host]
        ids = sorted({d['document_id'] for d in same})
        if len(ids) == 1:
            event['detector_mapping'] = {'state': 'MATCHED_DETECTOR_EVIDENCE', 'document_id': ids[0],
                                         'evidence_index': [d['evidence_index'] for d in same]}
            mapped += 1
        elif ids:
            event['detector_mapping'] = {'state': 'AMBIGUOUS', 'document_ids': ids}
        else:
            event['detector_mapping'] = {'state': 'MODEL_QUERY_ONLY',
                                         'note': 'found by investigation queries, not a detector evidence item'}
    usage = [stage.get('model_usage') or {} for stage in result.get('stage_trace') or []]
    prompts = [u.get(k, {}).get('prompt_eval_count') for u in usage for k in ('analysis', 'planner')
               if isinstance(u.get(k), dict)]
    ctx = next((u[k]['num_ctx'] for u in usage for k in ('analysis', 'planner')
                if isinstance(u.get(k), dict) and u[k].get('num_ctx')), None)
    prompts = [p for p in prompts if isinstance(p, int)]
    # 컨텍스트 절단 여부 확인
    totals = [(u[k].get('prompt_eval_count') or 0) + (u[k].get('eval_count') or 0)
              for u in usage for k in ('analysis', 'planner') if isinstance(u.get(k), dict)]
    result['bridge_audit'] = {
        'evidence_events': len(result.get('evidence_events') or []),
        'mapped_to_detector_evidence': mapped,
        'max_prompt_tokens': max(prompts) if prompts else None, 'num_ctx': ctx,
        'max_total_tokens': max(totals) if totals else None,
        'context_possibly_truncated': bool(ctx and ((prompts and max(prompts) >= ctx - 8) or
                                                    (totals and max(totals) >= ctx - 8))) or any(
            isinstance(u.get(k), dict) and u[k].get('truncation_unresolved')
            for u in usage for k in ('analysis', 'planner')),
        'ctx_retries': [r for u in usage for k in ('analysis', 'planner') if isinstance(u.get(k), dict)
                        for r in u[k].get('ctx_retries', [])],
    }
    return result


# 보고서
def bridge_section(alert, row, resolution):
    detection = alert['rule']['detection'].get('bridge_candidate', {})
    rows = []
    for item in resolution.get('evidence', []):
        key = item.get('key', {})
        doc = item.get('document_id') or ', '.join(d['document_id'][:16] + '…' for d in item.get('documents', []))
        rows.append('<tr>' + ''.join(f'<td>{html.escape(str(v))}</td>' for v in (
            item.get('evidence_index'), key.get('ts'), f"{key.get('chan')}/{key.get('eid')}",
            key.get('rid'), ','.join(item.get('roles') or []), item['state'], doc or '-')) + '</tr>')
    meta = [('출처', ' + '.join(detection.get('sources', []))), ('후보 ID', row['candidate_id']),
            ('사건 ID', row['incident_id']), ('후보 버전', f"v{row['version']}" + (
                f" (이전 {row['supersedes']} 대체)" if row['supersedes'] else '')),
            ('탐지 시각(detected_at)', row['detected_at']), ('조사 기준 시각(as_of)', row['as_of']),
            ('결과 출처', row['result_origin'] or '-'), ('연결 품질', detection.get('join_quality')),
            ('확정 여부', detection.get('finalization'))]
    meta_html = ''.join(f'<li>{html.escape(str(k))}: {html.escape(str(v))}</li>' for k, v in meta)
    result = json.loads(row['result_json']) if row['result_json'] else {}
    observed_rows = []
    for event in result.get('evidence_events') or []:
        mapping = event.get('detector_mapping') or {}
        observed_rows.append('<tr>' + ''.join(f'<td>{html.escape(str(v))}</td>' for v in (
            event.get('event_index'), event.get('timestamp'), event.get('event_code'),
            mapping.get('state', '-'), mapping.get('document_id', '-'))) + '</tr>')
    audit = result.get('bridge_audit') or {}
    meta.append(('모델 입력 최대 토큰 / num_ctx', f"{audit.get('max_prompt_tokens')} / {audit.get('num_ctx')}"
                 + (' (잘림 가능)' if audit.get('context_possibly_truncated') else '')))
    meta_html = ''.join(f'<li>{html.escape(str(k))}: {html.escape(str(v))}</li>' for k, v in meta)
    observed_html = ('<h3>보고서 관측 이벤트 ↔ 탐지 증거</h3><div style="overflow-x:auto">'
                     '<table style="border-collapse:collapse;font-size:12px"><tr><th>#</th><th>시각</th>'
                     '<th>코드</th><th>대응</th><th>문서 ID</th></tr>' + ''.join(observed_rows) + '</table></div>')
    return ('<section><h2>4. 탐지 후보와 원본 대응</h2>'
            '<p class="notice">판정은 모델의 조사 의견이며 정답 라벨이 아닙니다. 타임라인에서 '
            '“코드 보완” 표시는 모델이 고르지 않아 코드가 관측 이벤트로 채운 항목입니다.</p>'
            f'<ul>{meta_html}</ul><h3>증거 ↔ Elasticsearch 문서</h3>'
            '<div style="overflow-x:auto"><table style="border-collapse:collapse;font-size:12px">'
            '<tr><th>#</th><th>시각</th><th>채널/ID</th><th>record</th><th>역할</th><th>대응</th>'
            f'<th>문서 ID</th></tr>{"".join(rows)}</table></div>{observed_html}</section>')


def write_report(run_dir, row, mode):
    alert = json.loads(row['alert_json'])
    result = json.loads(row['result_json']) if row['result_json'] else {}
    resolution = json.loads(row['resolution_json'] or '{}')
    status = f"{row['status']} · mode={mode}"
    page = report_html(alert, result, status, row['error'])
    if mode == 'mock':
        page = page.replace('<h1>alert 분석 보고서</h1>',
                            '<h1>alert 분석 보고서 <small>[MOCK 모델 — 실제 판정 아님]</small></h1>', 1)
    page = page.replace('<footer>', bridge_section(alert, row, resolution) + '<footer>', 1)
    directory = run_dir / 'html_reports' / alert['alert_id']
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = directory / (parse_utc(row['as_of']).strftime('asof_%Y-%m-%d_%H-%M-%S') + f"_v{row['version']}.html")
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as output:
        output.write(page)
    return path


# 실행 흐름
def run(args, *, search=es_search, investigator=None):
    candidates_path = Path(args.candidates)
    candidates, manifest = read_candidates(candidates_path)
    run_dir = Path(args.run_dir)
    guard_path(run_dir)
    run_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    connection = open_ledger(run_dir / 'bridge_ledger.sqlite')
    connection.row_factory = sqlite3.Row
    alerts_out = open(run_dir / 'alerts.jsonl', 'w', encoding='utf-8')
    os.chmod(run_dir / 'alerts.jsonl', 0o600)
    es_auth = read_authorization(ES_API_KEY_FILE, 'ApiKey') if search is es_search else None
    config = investigation_config(args.mode)
    suppressions = load_suppressions(getattr(args, 'suppressions', None))
    if investigator is None:
        investigator = make_investigator(args.mode, args.api_url)
    selected = set(args.only_candidate or [])
    sources = set(args.sources.split(',')) if args.sources else None
    by_tick = defaultdict(list)
    for candidate in candidates:
        tick = candidate['detected_at']
        if args.start and parse_utc(tick) < parse_utc(args.start):
            continue
        if args.end and parse_utc(tick) >= parse_utc(args.end):
            continue
        by_tick[tick].append(candidate)
    cache, versions = {}, defaultdict(int)
    stats = defaultdict(int)
    llm_calls = 0
    budget = args.max_llm if args.mode != 'detection-only' else 0
    for tick in sorted(by_tick, key=parse_utc):
        for candidate in sorted(by_tick[tick], key=lambda c: c['candidate_id']):
            cid = candidate['candidate_id']
            if connection.execute('SELECT 1 FROM candidates WHERE candidate_id = ?', (cid,)).fetchone():
                stats['duplicate_ignored'] += 1
                log(connection, tick, cid, 'DUPLICATE_IGNORED')
                continue
            versions[candidate['incident_id']] += 1
            eligible = candidate['requires_llm_review'] and (not selected or cid in selected) and (
                not sources or set(candidate['sources']) & sources)
            connection.execute('''INSERT INTO candidates (candidate_id, incident_id, version, supersedes,
                detected_at, as_of, host, sources, requires_review, status, created_at, updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)''', (
                cid, candidate['incident_id'], versions[candidate['incident_id']], candidate.get('supersedes'),
                candidate['detected_at'], candidate['as_of'], candidate['host'],
                '+'.join(candidate['sources']), int(candidate['requires_llm_review']), 'new', now(), now()))
            # 이전 사건 버전 보존
            for old in connection.execute(
                    "SELECT candidate_id FROM candidates WHERE incident_id = ? AND candidate_id != ? "
                    "AND status IN ('pending','error','detected')", (candidate['incident_id'], cid)).fetchall():
                set_status(connection, old[0], 'superseded')
                log(connection, tick, old[0], 'SUPERSEDED', {'by': cid})
            if not candidate['requires_llm_review']:
                set_status(connection, cid, 'not_queued_unknown_only')
                stats['not_queued_unknown_only'] += 1
                continue
            if not eligible:
                set_status(connection, cid, 'filtered_out')
                stats['filtered_out'] += 1
                continue
            try:
                alert, resolution = build_alert(candidate, es_auth, cache, search)
            except Exception as error:
                set_status(connection, cid, 'build_error', error=str(error)[:1000])
                log(connection, tick, cid, 'BUILD_ERROR', str(error)[:300])
                stats['build_error'] += 1
                continue
            stats['resolution_' + resolution['status']] += 1
            for state, count in resolution['counts'].items():
                stats['evidence_' + state] += count
            if alert is None:
                set_status(connection, cid, 'unresolved', resolution_json=json.dumps(resolution, ensure_ascii=False))
                log(connection, tick, cid, 'UNRESOLVED', resolution['counts'])
                continue
            key = reuse_key(alert, config)
            suppressed_by = suppression_match(candidate, alert, resolution, suppressions)
            alerts_out.write(json.dumps({'tick': tick, 'candidate_id': cid, 'reuse_key': key,
                                         'alert': alert, 'resolution': resolution,
                                         'suppressed_by': suppressed_by}, ensure_ascii=False) + '\n')
            if suppressed_by:
                set_status(connection, cid, 'suppressed_policy', reuse_key=key,
                           alert_json=json.dumps(alert, ensure_ascii=False),
                           resolution_json=json.dumps(resolution, ensure_ascii=False),
                           result_origin='suppressed:' + suppressed_by)
                log(connection, tick, cid, 'SUPPRESSED', {'policy': suppressed_by})
                stats['suppressed_policy'] += 1
                continue
            status = 'detected' if args.mode == 'detection-only' else 'pending'
            set_status(connection, cid, status, reuse_key=key,
                       alert_json=json.dumps(alert, ensure_ascii=False),
                       resolution_json=json.dumps(resolution, ensure_ascii=False))
            log(connection, tick, cid, 'ALERT_BUILT', {'representative': resolution['representative']})
        connection.commit()
        if args.mode == 'detection-only':
            continue
        # 현재 시점 조사 요청
        rows = connection.execute(
            "SELECT * FROM candidates WHERE status IN ('pending','error') AND attempts < ? "
            "ORDER BY detected_at, candidate_id", (args.max_attempts,)).fetchall()
        for row in rows:
            cid = row['candidate_id']
            done = connection.execute('SELECT result_json, first_candidate_id FROM investigations '
                                      'WHERE reuse_key = ?', (row['reuse_key'],)).fetchone()
            if done:
                set_status(connection, cid, 'reused', result_json=done[0],
                           result_origin='reused:' + done[1])
                log(connection, tick, cid, 'REUSED', {'from': done[1]})
                stats['reused'] += 1
                continue
            if llm_calls >= budget:
                continue  # 대기 상태 유지
            alert = json.loads(row['alert_json'])
            llm_calls += 1
            attempts = row['attempts'] + 1
            log(connection, tick, cid, 'INVESTIGATE', {'attempt': attempts, 'mode': args.mode})
            connection.commit()
            print(json.dumps({'tick': tick, 'investigating': cid, 'attempt': attempts,
                              'mode': args.mode}), flush=True)
            try:
                result = annotate_result(investigator(alert), alert)
            except Exception as error:
                state = 'error' if attempts < args.max_attempts else 'failed'
                set_status(connection, cid, state, attempts=attempts, error=str(error)[:1000])
                log(connection, tick, cid, 'INVESTIGATE_ERROR', str(error)[:300])
                stats['investigate_errors'] += 1
                connection.commit()
                continue
            payload = json.dumps(result, ensure_ascii=False)
            connection.execute('INSERT OR IGNORE INTO investigations VALUES (?,?,?,?,?)',
                               (row['reuse_key'], json.dumps(config), cid, payload, now()))
            set_status(connection, cid, 'done', attempts=attempts, result_json=payload,
                       result_origin=f'{args.mode}_model_call', error=None)
            log(connection, tick, cid, 'DONE', {'verdict': result.get('verdict'),
                                                'stop_reason': result.get('stop_reason')})
            stats['investigated'] += 1
            connection.commit()
            print(json.dumps({'tick': tick, 'done': cid, 'verdict': result.get('verdict'),
                              'stages_used': result.get('stages_used'),
                              'stop_reason': result.get('stop_reason')}, ensure_ascii=False), flush=True)
    alerts_out.close()
    connection.commit()
    reports = []
    if args.mode != 'detection-only':
        for row in connection.execute("SELECT * FROM candidates WHERE status IN ('done','reused','failed') "
                                      "ORDER BY detected_at, candidate_id").fetchall():
            reports.append(str(write_report(run_dir, row, args.mode)))
    status_counts = dict(connection.execute('SELECT status, COUNT(*) FROM candidates GROUP BY status').fetchall())
    summary = {'run_dir': str(run_dir), 'mode': args.mode, 'candidates_file': str(candidates_path),
               'detection_run_id': manifest.get('run_id'), 'ticks': len(by_tick),
               'candidate_versions_seen': sum(len(v) for v in by_tick.values()),
               'status_counts': status_counts, 'stats': dict(stats), 'llm_calls': llm_calls,
               'llm_budget': budget, 'config': config, 'reports': reports,
               'suppressions': ({'file': str(args.suppressions), 'sha256': suppressions['sha256'],
                                 'policy_version': suppressions.get('policy_version'),
                                 'policy_ids': [p['id'] for p in suppressions['policies']]}
                                if suppressions else None),
               'ground_truth_used': False, 'test_accessed': False,
               'note': 'mock results are plumbing tests, not verdicts' if args.mode == 'mock' else None,
               'mock_model_stats': dict(MOCK_STATS) if args.mode == 'mock' else None}
    connection.close()
    (run_dir / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding='utf-8')
    os.chmod(run_dir / 'summary.json', 0o600)
    print(json.dumps({k: summary[k] for k in ('mode', 'ticks', 'candidate_versions_seen', 'status_counts',
                                              'llm_calls')} | {'reports': len(reports)}, ensure_ascii=False))
    return summary


def parser():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--candidates', required=True, help='<rule_lab run>/candidates.jsonl')
    ap.add_argument('--run-dir', required=True, help='new output directory (must not exist)')
    ap.add_argument('--mode', choices=('detection-only', 'mock', 'real'), default='detection-only')
    ap.add_argument('--max-llm', type=int, default=0, help='model investigations allowed (mock/real)')
    ap.add_argument('--max-attempts', type=int, default=2, help='attempts per candidate incl. retries')
    ap.add_argument('--only-candidate', action='append', help='restrict investigation to these candidate IDs')
    ap.add_argument('--sources', help='comma list: SIGMA,V3 (candidate must contain one)')
    ap.add_argument('--start', help='first tick to consume (UTC)')
    ap.add_argument('--end', help='stop before this tick (UTC)')
    ap.add_argument('--api-url', default=DEFAULT_API_URL)
    ap.add_argument('--suppressions', help='JSON policy file: matching candidates are recorded as '
                    'suppressed_policy and not sent to the model (detection output is kept)')
    return ap


def main(argv=None):
    ap = parser()
    args = ap.parse_args(argv)
    if args.mode in ('mock', 'real') and args.max_llm < 1:
        ap.error('--max-llm must be >= 1 for mock/real (explicit model-call budget)')
    if args.mode == 'detection-only' and args.max_llm:
        ap.error('--max-llm is not used in detection-only mode')
    run(args)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (RefusedInput, ValueError, RuntimeError, OSError, sqlite3.Error) as error:
        print(f'ERROR: {error}', file=sys.stderr)
        sys.exit(1)
