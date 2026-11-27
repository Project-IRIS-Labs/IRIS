#!/usr/bin/env python3
import argparse
import base64
import hashlib
import html
import json
import os
import sqlite3
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

try:
    import yaml
    from sigma.backends.elasticsearch import LuceneBackend
    from sigma.collection import SigmaCollection
    from sigma.conditions import (ConditionAND, ConditionFieldEqualsValueExpression,
                                  ConditionNOT, ConditionOR)
    from sigma.types import SigmaString
except ModuleNotFoundError:
    # 전용 가상환경 재실행
    venv_python = Path(os.environ.get(
        'IRIS_PYTHON',
        str(Path(__file__).resolve().parents[1] / '.venv/bin/python'),
    ))
    if venv_python.is_file() and Path(sys.executable).absolute() != venv_python.absolute():
        os.execv(str(venv_python), [str(venv_python), __file__, *sys.argv[1:]])
    raise

from sigma_investigation import INDEX as DEFAULT_INDEX, WINDOW_END, WINDOW_START


BASE = Path(os.environ.get('IRIS_RUNTIME_DIR', Path(__file__).resolve().parents[1]))
DEFAULT_RULES = Path(os.environ.get('IRIS_RULES_DIR', BASE / 'rule/sigma'))
DEFAULT_LEDGER = BASE / 'data/sigma_replay.sqlite'
DEFAULT_SPEED_LEDGER = BASE / 'data/sigma_speed.sqlite'
DEFAULT_V3_LEDGER = BASE / 'data/v3_candidate_replay.sqlite'
DEFAULT_OUTPUT_DIR = BASE / 'exports/sigma_reports'
API_URL = os.environ.get('IRIS_INVESTIGATION_URL',
                         'http://127.0.0.1:8766/api/investigate')
ES_URL = os.environ.get('IRIS_ES_URL', 'http://127.0.0.1:9200').rstrip('/')
ES_API_KEY_FILE = Path(os.environ.get(
    'IRIS_ES_API_KEY_FILE', BASE / 'private/mcp_api_key'))
UI_PASSWORD_FILE = Path(os.environ.get(
    'IRIS_UI_PASSWORD_FILE', BASE / 'private/ui_password'))
UI_USERNAME = os.environ.get('IRIS_UI_USERNAME', 'admin')
PAGE_SIZE = 500
MAX_MATCHES_PER_RULE_WINDOW = 5000

# Sigma 필드 변환표
SIGMA_FIELD_MAP = {
    'EventID': 'event.code',
    'Image': 'process.executable.keyword',
    'CommandLine': 'process.command_line.keyword',
    'ParentImage': 'process.parent.executable.keyword',
    'ParentCommandLine': 'process.parent.command_line.keyword',
    'User': 'user.name.keyword',
    'TargetFilename': 'file.path.keyword',
    'ImageLoaded': 'file.path.keyword',
    'QueryName': 'dns.question.name.keyword',
    'ScriptBlockText': 'powershell.file.script_block_text.keyword',
    # Winlog 평면 필드
    'TargetObject': 'winlog.event_data.TargetObject',
    'Details': 'winlog.event_data.Details',
    'TargetImage': 'winlog.event_data.TargetImage',
    'GrantedAccess': 'winlog.event_data.GrantedAccess',
    'OriginalFileName': 'winlog.event_data.OriginalFileName',
    'Company': 'winlog.event_data.Company',
    'IntegrityLevel': 'winlog.event_data.IntegrityLevel',
    'ServiceName': 'winlog.event_data.ServiceName',
    'ServiceFileName': 'winlog.event_data.ServiceFileName',
    'TaskName': 'winlog.event_data.TaskName',
    'TaskContent': 'winlog.event_data.TaskContent',
    'TargetUserName': 'winlog.event_data.TargetUserName',
    'TargetDomainName': 'winlog.event_data.TargetDomainName',
    'TargetSid': 'winlog.event_data.TargetSid',
    'MemberName': 'winlog.event_data.MemberName',
    'MemberSid': 'winlog.event_data.MemberSid',
    'SubjectUserName': 'winlog.event_data.SubjectUserName',
    'LogonType': 'winlog.event_data.LogonType',
    'IpAddress': 'winlog.event_data.IpAddress',
    # Sysmon 원본 프로세스 필드
    'SourceImage': 'process.executable.keyword',
    'StartModule': 'winlog.event_data.StartModule',
    'StartFunction': 'winlog.event_data.StartFunction',
    'Signed': 'winlog.event_data.Signed',
    'SignatureStatus': 'winlog.event_data.SignatureStatus',
}

# 긴 문자열 검색 보완
LONG_TEXT_FALLBACKS = {
    'process.command_line.keyword': 'process.command_line',
    'process.parent.command_line.keyword': 'process.parent.command_line',
    'powershell.file.script_block_text.keyword': 'powershell.file.script_block_text',
}

# 와일드카드 제한 필드
FLATTENED_FIELDS = {
    field for field in SIGMA_FIELD_MAP.values()
    if field.startswith('winlog.event_data.')
}


@dataclass(frozen=True)
class Rule:
    path: Path
    metadata: dict
    lucene: str
    query: dict

    @property
    def id(self):
        return str(self.metadata['id'])


def utc_string(value):
    return value.astimezone(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def parse_utc(value):
    if not isinstance(value, str) or not value.endswith('Z'):
        raise ValueError('Time must be UTC ISO-8601 and end in Z')
    return datetime.fromisoformat(value.replace('Z', '+00:00'))


def case_insensitive_query(condition):
    # 대소문자 무시 쿼리 변환
    if isinstance(condition, ConditionAND):
        return {'bool': {'filter': [case_insensitive_query(arg) for arg in condition.args]}}
    if isinstance(condition, ConditionOR):
        return {'bool': {'should': [case_insensitive_query(arg) for arg in condition.args],
                         'minimum_should_match': 1}}
    if isinstance(condition, ConditionNOT):
        if len(condition.args) != 1:
            raise ValueError('Unsupported Sigma NOT condition')
        return {'bool': {'must_not': [case_insensitive_query(condition.args[0])]}}
    if isinstance(condition, ConditionFieldEqualsValueExpression):
        if not condition.field or not isinstance(condition.value, SigmaString):
            raise ValueError(f'Unsupported Sigma field/value: {condition!r}')
        field = SIGMA_FIELD_MAP.get(condition.field, condition.field)
        if condition.value.contains_special():
            if field in FLATTENED_FIELDS:
                raise ValueError(
                    f'Wildcard Sigma value is unsupported on flattened field {field}; '
                    'use an exact value or a process-creation rule')
            # Windows 경로 이스케이프
            wildcard_value = condition.value.convert().replace('\\', '\\\\')
            wildcard_query = {'wildcard': {field: {
                'value': wildcard_value, 'case_insensitive': True}}}
            text_field = LONG_TEXT_FALLBACKS.get(field)
            if text_field:
                phrase = condition.value.convert().replace('*', ' ').replace('?', ' ').strip()
                if phrase:
                    return {'bool': {'should': [
                        wildcard_query,
                        {'match_phrase': {text_field: {'query': phrase}}},
                    ], 'minimum_should_match': 1}}
            return wildcard_query
        return {'term': {field: {
            'value': condition.value.to_plain(), 'case_insensitive': True}}}
    raise ValueError(f'Unsupported Sigma condition: {condition!r}')


def load_rules(directory):
    paths = sorted(directory.glob('*.yml')) + sorted(directory.glob('*.yaml'))
    if not paths:
        raise ValueError(f'No Sigma YAML rules found in {directory}')
    backend = LuceneBackend()
    result, seen = [], set()
    for path in paths:
        content = path.read_text(encoding='utf-8')
        metadata = yaml.safe_load(content)
        if not isinstance(metadata, dict) or not all(metadata.get(key) for key in
                                                      ('id', 'title', 'logsource', 'detection')):
            raise ValueError(f'Invalid Sigma rule metadata: {path}')
        if str(metadata['id']) in seen:
            raise ValueError(f'Duplicate Sigma rule ID: {metadata["id"]}')
        seen.add(str(metadata['id']))
        collection = SigmaCollection.from_yaml(content)
        queries = backend.convert(collection)
        if len(queries) != 1 or not isinstance(queries[0], str) or not queries[0]:
            raise ValueError(f'Expected one Lucene query from {path}; got {len(queries)}')
        conditions = collection.rules[0].detection.parsed_condition
        if len(conditions) != 1:
            raise ValueError(f'Expected one Sigma condition from {path}; got {len(conditions)}')
        query = case_insensitive_query(conditions[0].parsed)
        result.append(Rule(path, metadata, queries[0], query))
    return result


def request_json(url, *, method='GET', body=None, authorization=None, timeout=120):
    headers = {'Content-Type': 'application/json'}
    if authorization:
        headers['Authorization'] = authorization
    request = Request(url, data=None if body is None else json.dumps(body, ensure_ascii=False).encode(),
                      method=method, headers=headers)
    try:
        with urlopen(request, timeout=timeout) as response:
            return json.load(response)
    except HTTPError as error:
        raise RuntimeError(f'{url} returned HTTP {error.code}: {error.read(500)!r}') from error
    except URLError as error:
        raise RuntimeError(f'{url} is unavailable: {error.reason}') from error


def read_authorization(path, scheme):
    return scheme + ' ' + path.read_text(encoding='utf-8').strip()


def es_search(query, authorization, index, *, scroll=False):
    suffix = '?scroll=1m' if scroll else ''
    return request_json(f'{ES_URL}/{index}/_search{suffix}', method='POST', body=query,
                        authorization=authorization)


def search_body(rule, start, end, *, size=PAGE_SIZE):
    body = {
        'size': size,
        'track_total_hits': True,
        'query': {'bool': {'filter': [
            {'range': {'@timestamp': {'gte': utc_string(start), 'lt': utc_string(end)}}},
            rule.query,
        ]}},
        'sort': [{'@timestamp': 'asc'}],
    }
    return body


def iter_matches(rule, start, end, authorization, index=DEFAULT_INDEX):
    scroll_id, yielded = None, 0
    try:
        response = es_search(search_body(rule, start, end), authorization, index, scroll=True)
        while True:
            scroll_id = response.get('_scroll_id', scroll_id)
            hits = response['hits']['hits']
            if not hits:
                return
            for hit in hits:
                yielded += 1
                if yielded > MAX_MATCHES_PER_RULE_WINDOW:
                    raise RuntimeError(f'{rule.path.name} matched over '
                                       f'{MAX_MATCHES_PER_RULE_WINDOW} events in one interval')
                yield hit
            if len(hits) < PAGE_SIZE:
                return
            response = request_json(f'{ES_URL}/_search/scroll', method='POST',
                                    body={'scroll': '1m', 'scroll_id': scroll_id},
                                    authorization=authorization)
    finally:
        if scroll_id:
            request_json(f'{ES_URL}/_search/scroll', method='DELETE',
                         body={'scroll_id': [scroll_id]}, authorization=authorization)


def matched_fields(detection):
    fields = []
    for key, selection in detection.items():
        if key == 'condition' or not isinstance(selection, dict):
            continue
        for field in selection:
            field = field.split('|', 1)[0]
            if field not in fields:
                fields.append(field)
    return fields or ['message']


def make_alert(rule, hit, as_of, index=DEFAULT_INDEX,
               window_start=WINDOW_START, window_end=WINDOW_END):
    source = hit['_source']
    host = source.get('host', {}).get('name')
    event_time = source.get('@timestamp')
    if not host or not event_time or not hit.get('_id'):
        raise ValueError('Matched event lacks host.name, @timestamp, or _id')
    if parse_utc(event_time) > as_of:
        raise ValueError('Matched event is after the simulated alert time')
    process = source.get('process', {})
    process_id = process.get('entity_id') if isinstance(process, dict) else None
    # 동일 프로세스 경보 묶음
    identity_source = f'{host}:{process_id}' if process_id else hit['_id']
    identity = hashlib.sha256(f'{rule.id}:{identity_source}'.encode()).hexdigest()[:24]
    fields = {
        'event.code': str(source.get('event', {}).get('code', '')),
        'winlog.channel': source.get('winlog', {}).get('channel', ''),
        'message': str(source.get('message', ''))[:4000],
    }
    if isinstance(process, dict) and process.get('command_line'):
        fields['process.command_line'] = str(process['command_line'])[:4000]
    if process_id:
        fields['process.entity_id'] = str(process_id)
    if isinstance(process, dict):
        for source_key, target_key in (
                ('name', 'process.name'), ('executable', 'process.executable')):
            if process.get(source_key):
                fields[target_key] = str(process[source_key])[:1000]
        parent = process.get('parent') or {}
        if isinstance(parent, dict):
            for source_key, target_key in (
                    ('entity_id', 'process.parent.entity_id'),
                    ('name', 'process.parent.name'),
                    ('executable', 'process.parent.executable'),
                    ('command_line', 'process.parent.command_line')):
                if parent.get(source_key):
                    fields[target_key] = str(parent[source_key])[:4000]
    return {
        'alert_id': 'sigma-' + identity,
        'as_of': utc_string(as_of),
        'scope': {'window_start': utc_string(window_start),
                  'window_end': utc_string(window_end)},
        'rule': {key: rule.metadata[key] for key in ('id', 'title', 'logsource', 'detection')}
                | {'level': rule.metadata.get('level', 'medium'),
                   'falsepositives': rule.metadata.get('falsepositives', [])},
        'event': {'index': index, 'id': hit['_id'], 'timestamp': event_time,
                  'host': host, 'fields': fields},
        'matched_on': matched_fields(rule.metadata['detection']),
    }


def open_ledger(path):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    os.chmod(path, 0o600)
    connection.execute('''CREATE TABLE IF NOT EXISTS investigations (
        alert_id TEXT PRIMARY KEY, rule_id TEXT NOT NULL, document_id TEXT NOT NULL,
        event_time TEXT NOT NULL, status TEXT NOT NULL, alert_json TEXT NOT NULL,
        result_json TEXT, error TEXT, updated_at TEXT NOT NULL)''')
    connection.commit()
    return connection


def save_alert(connection, alert):
    connection.execute('''INSERT OR IGNORE INTO investigations
        (alert_id, rule_id, document_id, event_time, status, alert_json, updated_at)
        VALUES (?, ?, ?, ?, 'pending', ?, ?)''',
        (alert['alert_id'], alert['rule']['id'], alert['event']['id'],
         utc_string(parse_utc(alert['event']['timestamp'])),
         json.dumps(alert, ensure_ascii=False),
         utc_string(datetime.now(timezone.utc))))
    connection.commit()


def pending_alerts(connection, start, end):
    return connection.execute("SELECT alert_id, alert_json FROM investigations "
                              "WHERE status != 'done' AND event_time >= ? AND event_time < ? "
                              "ORDER BY event_time, alert_id",
                              (utc_string(start), utc_string(end))).fetchall()


def investigate_alert(alert, authorization):
    result = request_json(API_URL, method='POST', body=alert,
                          authorization=authorization, timeout=1900)
    if result.get('alert_id') != alert['alert_id'] or result.get('verdict') not in (
            'true_positive', 'false_positive', 'inconclusive'):
        raise RuntimeError('Investigation API returned an invalid response')
    return result


def dispatch_pending(connection, authorization, max_alerts, submitted, start, end):
    for alert_id, alert_json in pending_alerts(connection, start, end):
        if max_alerts is not None and submitted >= max_alerts:
            return submitted, True
        alert = json.loads(alert_json)
        print(json.dumps({'status': 'investigating', 'alert_id': alert_id,
                          'rule': alert['rule']['title'], 'event_time': alert['event']['timestamp']},
                         ensure_ascii=False), flush=True)
        try:
            result = investigate_alert(alert, authorization)
        except Exception as error:
            connection.execute('UPDATE investigations SET status = ?, error = ?, updated_at = ? '
                               'WHERE alert_id = ?',
                               ('error', str(error)[:1000], utc_string(datetime.now(timezone.utc)),
                                alert_id))
            connection.commit()
            raise
        connection.execute('UPDATE investigations SET status = ?, result_json = ?, '
                           'error = NULL, updated_at = ? WHERE alert_id = ?',
                           ('done', json.dumps(result, ensure_ascii=False),
                            utc_string(datetime.now(timezone.utc)), alert_id))
        connection.commit()
        submitted += 1
        print(json.dumps({'status': 'done', 'alert_id': alert_id,
                          'verdict': result['verdict'], 'stages_used': result.get('stages_used')},
                         ensure_ascii=False), flush=True)
    return submitted, False


def show_status(path):
    if not path.is_file():
        print(json.dumps({'ledger': str(path), 'exists': False}, ensure_ascii=False))
        return
    connection = sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)
    try:
        counts = dict(connection.execute('SELECT status, COUNT(*) FROM investigations '
                                         'GROUP BY status').fetchall())
        rows = connection.execute('SELECT alert_id, rule_id, event_time, status, '
                                  'result_json, error FROM investigations '
                                  'ORDER BY event_time, alert_id').fetchall()
        items = []
        for alert_id, rule_id, event_time, status, result_json, error in rows:
            report = json.loads(result_json) if result_json else {}
            items.append({'alert_id': alert_id, 'rule_id': rule_id,
                          'event_time': event_time, 'status': status,
                          'verdict': report.get('verdict'),
                          'summary': report.get('summary'), 'error': error})
        print(json.dumps({'ledger': str(path), 'exists': True, 'counts': counts,
                          'alerts': items}, ensure_ascii=False, indent=2))
    finally:
        connection.close()


def output_file(directory, prefix, suffix):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    path = directory / f'{prefix}_{stamp}{suffix}'
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    return path, os.fdopen(fd, 'w', encoding='utf-8')


def scan_siem(rules, start, end, step, es_authorization, output_dir, index=DEFAULT_INDEX):
    path, output = output_file(output_dir, 'sigma_siem_matches', '.jsonl')
    print(json.dumps({'mode': 'siem', 'full_logs': str(path)}, ensure_ascii=False), flush=True)
    raw_matches, grouped_ids = 0, set()
    per_rule = {rule.id: 0 for rule in rules}
    try:
        with output:
            tick = start
            while tick < end:
                next_tick = min(tick + step, end)
                # SIEM 전용 조회 범위
                as_of = next_tick
                for rule in rules:
                    for hit in iter_matches(rule, tick, next_tick, es_authorization, index):
                        alert = make_alert(rule, hit, as_of, index, start, end)
                        raw_matches += 1
                        per_rule[rule.id] += 1
                        grouped_ids.add(alert['alert_id'])
                        output.write(json.dumps({
                            'rule_id': rule.id, 'rule_title': rule.metadata['title'],
                            'alert_id': alert['alert_id'], 'index': index,
                            'document_id': hit['_id'], 'siem_log': hit['_source'],
                        }, ensure_ascii=False) + '\n')
                        source = hit['_source']
                        print(json.dumps({
                            'rule': rule.metadata['title'],
                            'time': source.get('@timestamp'),
                            'host': source.get('host', {}).get('name'),
                            'event_code': source.get('event', {}).get('code'),
                            'document_id': hit['_id'],
                            'message': str(source.get('message', ''))[:300],
                        }, ensure_ascii=False), flush=True)
                tick = next_tick
    except Exception:
        print(f'Incomplete SIEM log export was retained at {path}', file=sys.stderr)
        raise
    summary = {'mode': 'siem', 'range_start': utc_string(start),
               'range_end': utc_string(end), 'raw_matching_logs': raw_matches,
               'grouped_alerts': len(grouped_ids), 'matches_by_rule': per_rule,
               'full_logs': str(path), 'llm_calls': 0}
    print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)
    return summary


def one_line(value):
    return ' '.join(str(value).split())


def safe_text(value):
    return html.escape(one_line(value), quote=True)


def report_html(alert, result, status, error):
    verdict = result.get('verdict', '미완료')
    verdict_labels = {
        'true_positive': '대응 필요', 'false_positive': '정상 가능성 높음',
        'inconclusive': '추가 확인 필요', '미완료': '분석 미완료',
    }
    timeline = result.get('timeline') if isinstance(result.get('timeline'), list) else []
    if not timeline:
        timeline = [{'timestamp': alert['event']['timestamp'],
                     'event_code': alert['event']['fields'].get('event.code', ''),
                     'description': 'Sigma 룰에 일치해 조사가 시작된 원본 이벤트'}]
    timeline_items = []
    for item in timeline[:8]:
        if not isinstance(item, dict):
            continue
        timestamp = safe_text(item.get('timestamp', '시각 미상'))
        code = safe_text(item.get('event_code', ''))
        description = safe_text(item.get('description', '관련 이벤트'))
        timeline_items.append(
            f'<li class="timeline-item"><time>{timestamp}</time>'
            f'<span class="event-code">Event {code}</span><p>{description}</p></li>')
    evidence = result.get('evidence') if isinstance(result.get('evidence'), list) else []
    limitations = result.get('limitations') if isinstance(result.get('limitations'), list) else []
    recommendations = (result.get('recommendations')
                       if isinstance(result.get('recommendations'), list) else [])[:4]
    fields = alert['event']['fields']
    trigger = fields.get('process.command_line') or fields.get('message') or '원본 로그 내용 없음'
    evidence_html = ''.join(f'<li>{safe_text(item)}</li>' for item in evidence) or '<li>확인된 추가 근거 없음</li>'
    limitations_html = ''.join(f'<li>{safe_text(item)}</li>' for item in limitations)
    recommendations_html = ''.join(f'<li>{safe_text(item)}</li>' for item in recommendations)
    error_html = f'<p class="notice">처리 오류: {safe_text(error)}</p>' if error else ''
    limitation_section = (f'<h3>확인되지 않은 사항</h3><ul>{limitations_html}</ul>'
                          if limitations_html else '')
    investigation = result.get('investigation') or result.get('summary') or '조사 내용 없음'
    return f'''<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>alert 분석 보고서</title>
  <style>
    :root {{ color-scheme: light; --ink:#171717; --muted:#686868; --line:#d8d8d8; --paper:#fff; --soft:#f5f5f5; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; background:#ededed; color:var(--ink); font-family:"Pretendard","Noto Sans KR",Arial,sans-serif; line-height:1.65; }}
    main {{ width:min(1080px,calc(100% - 32px)); margin:32px auto; padding:48px; background:var(--paper); border:1px solid var(--line); }}
    header {{ padding-bottom:24px; border-bottom:2px solid var(--ink); }}
    h1 {{ margin:0 0 16px; font-size:30px; letter-spacing:-.04em; }}
    h2 {{ margin:44px 0 20px; padding-bottom:9px; border-bottom:1px solid var(--line); font-size:21px; }}
    h3 {{ margin:28px 0 10px; font-size:16px; }}
    p {{ margin:10px 0; }}
    ul {{ margin:10px 0; padding-left:21px; }}
    .meta {{ display:flex; flex-wrap:wrap; gap:8px 24px; color:var(--muted); font-size:14px; }}
    .verdict {{ display:inline-block; margin-top:14px; padding:5px 10px; border:1px solid var(--ink); font-weight:700; font-size:13px; }}
    .summary {{ font-size:17px; }}
    .timeline {{ display:flex; gap:30px; margin:22px 0 32px; padding:0; list-style:none; overflow-x:auto; }}
    .timeline-item {{ position:relative; flex:1 0 160px; min-width:160px; padding:14px; border:1px solid var(--line); background:var(--soft); }}
    .timeline-item:not(:last-child)::after {{ content:"→"; position:absolute; right:-24px; top:45%; color:var(--muted); font-size:20px; }}
    time {{ display:block; font-family:Consolas,monospace; font-size:12px; color:var(--muted); }}
    .event-code {{ display:block; margin-top:5px; font-size:12px; font-weight:700; }}
    .timeline-item p {{ margin:9px 0 0; font-size:14px; }}
    .trigger {{ padding:16px; border-left:3px solid var(--ink); background:var(--soft); overflow-wrap:anywhere; }}
    .trigger code {{ font-family:Consolas,monospace; font-size:12px; }}
    .notice {{ padding:12px; border:1px solid var(--line); background:var(--soft); }}
    footer {{ margin-top:44px; padding-top:16px; border-top:1px solid var(--line); color:var(--muted); font-size:12px; }}
    @media (max-width:700px) {{ main {{ margin:0; width:100%; padding:28px 20px; border:0; }} .timeline {{ display:block; overflow:visible; }} .timeline-item {{ margin-bottom:34px; }} .timeline-item:not(:last-child)::after {{ content:"↓"; right:auto; left:50%; top:auto; bottom:-30px; }} }}
  </style>
</head>
<body><main>
  <header>
    <h1>alert 분석 보고서</h1>
    <div class="meta"><span>호스트: {safe_text(alert['event']['host'])}</span><span>Alert: {safe_text(alert['alert_id'])}</span><span>발생 시각: {safe_text(alert['event']['timestamp'])}</span></div>
    <span class="verdict">{safe_text(verdict_labels.get(verdict, verdict))}</span>
  </header>
  <section><h2>1. 요약</h2><p class="summary">{safe_text(result.get('summary', '분석 결과 없음'))}</p>{error_html}</section>
  <section><h2>2. 분석 결과</h2><h3>이벤트 흐름</h3><ol class="timeline">{''.join(timeline_items)}</ol>
    <h3>최초 Alert</h3><div class="trigger"><strong>{safe_text(alert['rule']['title'])}</strong><br><code>{safe_text(trigger)[:4000]}</code></div>
    <h3>조사 경위</h3><p>{safe_text(investigation)}</p>
    <h3>확인 근거</h3><ul>{evidence_html}</ul>{limitation_section}
  </section>
  <section><h2>3. 대응 방안</h2><ul>{recommendations_html}</ul></section>
  <footer>상태: {safe_text(status)} · 분석 단계: {safe_text(result.get('stages_used', 0))} / 10 · 원본 문서 ID: {safe_text(alert['event']['id'])}</footer>
</main></body></html>'''


def write_reports(ledger_path, start, end, output_dir):
    if not ledger_path.is_file():
        raise RuntimeError(f'Investigation ledger does not exist: {ledger_path}')
    connection = sqlite3.connect(ledger_path.resolve().as_uri() + '?mode=ro', uri=True)
    try:
        rows = connection.execute('''SELECT alert_json, result_json, status, error
            FROM investigations WHERE event_time >= ? AND event_time < ?
            ORDER BY event_time, alert_id''',
            (utc_string(start), utc_string(end))).fetchall()
    finally:
        connection.close()
    done = sum(status == 'done' for _, _, status, _ in rows)
    paths = []
    for alert_json, result_json, status, error in rows:
        alert = json.loads(alert_json)
        result = json.loads(result_json) if result_json else {}
        report_dir = output_dir / 'html_reports' / alert['alert_id']
        report_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        timestamp = parse_utc(alert['event']['timestamp'])
        path = report_dir / timestamp.strftime('%Y-%m-%d_%H-%M-%S.html')
        temporary = path.with_suffix('.html.tmp')
        fd = os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as output:
            output.write(report_html(alert, result, status, error))
        os.replace(temporary, path)
        os.chmod(path, 0o600)
        paths.append(path)
    return paths, len(rows), done


def write_report(ledger_path, start, end, output_dir):
    paths, alerts, done = write_reports(ledger_path, start, end, output_dir)
    if not paths:
        raise RuntimeError('No alerts are available for report generation')
    return paths[0], alerts, done


def replay(rules, start, end, step, es_authorization, ui_authorization,
           ledger_path, max_alerts, index=DEFAULT_INDEX):
    connection = open_ledger(ledger_path)
    try:
        submitted = 0
        tick, windows = start, 0
        while tick < end:
            next_tick = min(tick + step, end)
            as_of = min(next_tick, end - timedelta(microseconds=1))
            for rule in rules:
                for hit in iter_matches(rule, tick, next_tick, es_authorization, index):
                    save_alert(connection, make_alert(rule, hit, as_of, index, start, end))
            submitted, limit_reached = dispatch_pending(connection, ui_authorization,
                                                       max_alerts, submitted, tick, next_tick)
            if limit_reached:
                return submitted, False
            tick = next_tick
            windows += 1
            if windows % 30 == 0 or tick == end:
                print(json.dumps({'status': 'progress', 'through': utc_string(tick),
                                  'windows': windows, 'new_investigations': submitted}),
                      flush=True)
        return submitted, True
    finally:
        connection.close()


def speed_replay(rules, start, end, es_authorization, ui_authorization,
                 ledger_path, max_alerts, index=DEFAULT_INDEX,
                 investigation_delay=timedelta(0)):
    # 탐지 후 시간순 조사
    candidates, raw_matches = {}, 0
    for rule in rules:
        for hit in iter_matches(rule, start, end, es_authorization, index):
            event_time = parse_utc(hit['_source'].get('@timestamp'))
            as_of = min(event_time + investigation_delay,
                        end - timedelta(microseconds=1))
            alert = make_alert(rule, hit, as_of, index, start, end)
            raw_matches += 1
            previous = candidates.get(alert['alert_id'])
            if previous is None or event_time < parse_utc(previous['event']['timestamp']):
                candidates[alert['alert_id']] = alert
    ordered = sorted(candidates.values(),
                     key=lambda alert: (alert['event']['timestamp'], alert['alert_id']))
    print(json.dumps({'mode': 'speed', 'raw_matching_logs': raw_matches,
                      'grouped_alerts': len(ordered),
                      'investigation_time': 'event.timestamp+delay',
                      'investigation_delay_seconds': int(investigation_delay.total_seconds())},
                     ensure_ascii=False), flush=True)
    connection = open_ledger(ledger_path)
    try:
        for alert in ordered:
            save_alert(connection, alert)
        submitted, limit_reached = dispatch_pending(
            connection, ui_authorization, max_alerts, 0, start, end)
        return submitted, not limit_reached, raw_matches, len(ordered)
    finally:
        connection.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rules-dir', type=Path, default=DEFAULT_RULES)
    parser.add_argument('--index', default=DEFAULT_INDEX)
    parser.add_argument('--start', default=utc_string(WINDOW_START))
    parser.add_argument('--end', default=utc_string(WINDOW_END))
    parser.add_argument('--step-minutes', type=int, default=1)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--speed', action='store_true',
                      help='Find matches in one sweep and investigate after the configured delay')
    mode.add_argument('--siem', action='store_true',
                      help='Only count matching alerts and export matching SIEM logs; no Qwen call')
    mode.add_argument('--v3', action='store_true',
                      help='Investigate rule_lab V3 candidates through the existing Qwen framework')
    mode.add_argument('--v3-siem', action='store_true',
                      help='Resolve V3 candidates to SIEM logs without calling Qwen')
    mode.add_argument('--status', action='store_true',
                      help='Show saved alerts and verdicts; no ES/LLM call')
    mode.add_argument('--run', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--ledger', type=Path,
                        help='Result database; defaults to a separate file for --speed')
    parser.add_argument('--output-dir', type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument('--max-alerts', type=int, help='Stop after this many new Qwen investigations')
    parser.add_argument('--investigation-delay-seconds', type=int, default=0,
                        help='For --speed, wait this many event-time seconds before investigation')
    parser.add_argument('--refresh-v3', action='store_true',
                        help='Re-run the team V3 rule engine before importing candidates')
    args = parser.parse_args(argv)
    ledger = args.ledger or (DEFAULT_V3_LEDGER if (args.v3 or args.v3_siem)
                             else DEFAULT_SPEED_LEDGER if args.speed else DEFAULT_LEDGER)
    if args.status:
        show_status(ledger)
        return 0
    start, end = parse_utc(args.start), parse_utc(args.end)
    if not start < end:
        parser.error('--start must be earlier than --end')
    if end - start > timedelta(hours=24):
        parser.error('one replay window must be at most 24 hours')
    if args.step_minutes < 1 or args.step_minutes > 60:
        parser.error('--step-minutes must be 1–60')
    if args.max_alerts is not None and args.max_alerts < 1:
        parser.error('--max-alerts must be positive')
    if args.investigation_delay_seconds < 0 or args.investigation_delay_seconds > 3600:
        parser.error('--investigation-delay-seconds must be 0–3600')
    if args.investigation_delay_seconds and not args.speed:
        parser.error('--investigation-delay-seconds requires --speed')
    if (args.siem or args.v3_siem) and args.max_alerts is not None:
        parser.error('--max-alerts applies only to Qwen investigation mode')
    if args.refresh_v3 and not (args.v3 or args.v3_siem):
        parser.error('--refresh-v3 requires --v3 or --v3-siem')
    if args.v3 or args.v3_siem:
        from v3_candidate_adapter import run_v3
        v3_output = args.output_dir / 'v3'
        run_v3(start=start, end=end, ledger=ledger, output_dir=v3_output,
               max_alerts=args.max_alerts, siem_only=args.v3_siem,
               refresh=args.refresh_v3)
        return 0
    rules = load_rules(args.rules_dir)
    es_auth = read_authorization(ES_API_KEY_FILE, 'ApiKey')
    if args.siem:
        scan_siem(rules, start, end, timedelta(minutes=args.step_minutes),
                  es_auth, args.output_dir, args.index)
        return 0
    ui_password = UI_PASSWORD_FILE.read_text(encoding='utf-8').strip()
    ui_auth = 'Basic ' + base64.b64encode(
        f'{UI_USERNAME}:{ui_password}'.encode()).decode()
    if args.speed:
        submitted, complete, raw_matches, grouped_alerts = speed_replay(
            rules, start, end, es_auth, ui_auth, ledger, args.max_alerts, args.index,
            timedelta(seconds=args.investigation_delay_seconds))
    else:
        submitted, complete = replay(rules, start, end, timedelta(minutes=args.step_minutes),
                                     es_auth, ui_auth, ledger, args.max_alerts, args.index)
        raw_matches = grouped_alerts = None
    report_paths, alerts, done = write_reports(ledger, start, end, args.output_dir)
    print(json.dumps({'status': 'complete' if complete else 'limit_reached',
                      'mode': 'speed' if args.speed else 'minute_replay',
                      'raw_matching_logs': raw_matches, 'grouped_alerts': grouped_alerts,
                      'new_investigations': submitted, 'alerts': alerts,
                      'investigations_done': done,
                      'report': str(report_paths[0]) if report_paths else None,
                      'reports': [str(path) for path in report_paths],
                      'ledger': str(ledger)}, ensure_ascii=False), flush=True)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, RuntimeError, OSError, sqlite3.Error) as error:
        print(f'ERROR: {error}', file=sys.stderr)
        sys.exit(1)
