#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import glob
import hashlib
import hmac
import json
import mimetypes
import os
import re
import sqlite3
import threading
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from html import escape as html_escape
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlparse
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


APP_DIR = Path(__file__).resolve().parent
STATIC_DIR = APP_DIR / "static"
ELK_BASE = Path(os.environ.get(
    "SOC_ELK_BASE", str(APP_DIR.parent / "runtime")))
DEFAULT_LEDGERS = [ELK_BASE / "data/perf_54_rule_llm_20261115_1.sqlite"]
FINAL_LEDGER_GLOB = os.environ.get(
    "SOC_FINAL_LEDGER_GLOB",
    str(ELK_BASE / "final_eval/results_fixed_tree10m/set*/rule_plus_llm.sqlite"),
)
BRIDGE_GLOB = os.environ.get(
    "SOC_BRIDGE_GLOB",
    "",
)
STATE_DB = Path(os.environ.get("SOC_STATE_DB", str(ELK_BASE / "data/soc_platform.sqlite")))
AUTH_FILE = Path(os.environ.get("SOC_AUTH_FILE", str(ELK_BASE / "private/ui_password")))
USERNAME = os.environ.get("SOC_USERNAME", "admin")
ES_URL = os.environ.get("SOC_ES_URL", "http://127.0.0.1:9200").rstrip("/")
DATASET_INDEXES = {
    f"set{number:02d}": f"dedale-winlogbeat-final-11pc-5h-set{number:02d}"
    for number in range(1, 7)
}
LOG_INDEX = os.environ.get("SOC_LOG_INDEX", DATASET_INDEXES["set01"])
ES_API_KEY_FILE = Path(os.environ.get(
    "SOC_ES_API_KEY_FILE", str(ELK_BASE / "private/mcp_api_key")))
SESSION_TTL = 12 * 60 * 60
MAX_BODY = 64 * 1024
MAX_LOG_RESULTS = 200
MAX_LOG_SPAN = timedelta(days=7)
REALTIME_LOG_WINDOW = timedelta(hours=1)
VERDICTS = {"true_positive", "false_positive", "inconclusive", "unreviewed"}
WORKFLOW_STATES = {"new", "triage", "escalated", "resolved"}
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
LOG_SOURCE_FIELDS = [
    "@timestamp", "host.name", "event.code", "event.action", "event.provider",
    "winlog.channel", "winlog.provider_name", "winlog.record_id", "process.name",
    "process.executable", "process.command_line", "process.pid", "process.parent",
    "user.name", "file.path", "registry.path", "source.ip", "destination.ip",
    "network.direction", "message",
]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def json_load(value, default=None):
    if not value:
        return default if default is not None else {}
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default if default is not None else {}


def text(value, limit=4000) -> str:
    value = str(value or "").strip()
    return value if len(value) <= limit else value[: limit - 1] + "…"


def list_value(value):
    return value if isinstance(value, list) else []


def dict_value(value):
    return value if isinstance(value, dict) else {}


def parse_time(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def utc_string(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def required_utc(value, name: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ValueError(f"{name}은 UTC ISO-8601 형식이어야 합니다.")
    parsed = parse_time(value)
    if parsed is None or parsed.tzinfo is None:
        raise ValueError(f"{name}이 올바른 시각이 아닙니다.")
    return parsed.astimezone(timezone.utc)


def resolve_log_window(query, now=None):
    mode = str(query.get("mode", ["realtime"])[0])
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if mode == "realtime":
        start, end = current - REALTIME_LOG_WINDOW, current
    elif mode == "range":
        start = required_utc(str(query.get("start", [""])[0]), "시작 시각")
        end = required_utc(str(query.get("end", [""])[0]), "종료 시각")
    elif mode == "duration":
        start = required_utc(str(query.get("start", [""])[0]), "시작 시각")
        try:
            amount = int(str(query.get("amount", [""])[0]))
        except ValueError as exc:
            raise ValueError("기간은 정수로 입력해야 합니다.") from exc
        unit = str(query.get("unit", ["minutes"])[0])
        if amount < 1:
            raise ValueError("기간은 1 이상이어야 합니다.")
        if unit == "minutes":
            end = start + timedelta(minutes=amount)
        elif unit == "hours":
            end = start + timedelta(hours=amount)
        else:
            raise ValueError("기간 단위는 분 또는 시간이어야 합니다.")
    else:
        raise ValueError("지원하지 않는 시간 선택 방식입니다.")
    if end <= start:
        raise ValueError("종료 시각은 시작 시각보다 늦어야 합니다.")
    if end - start > MAX_LOG_SPAN:
        raise ValueError("한 번에 조회할 수 있는 최대 범위는 7일입니다.")
    return mode, start, end


def build_log_query(query, start, end):
    filters = [{"range": {"@timestamp": {
        "gte": utc_string(start), "lte": utc_string(end),
    }}}]
    host = str(query.get("host", [""])[0]).strip()
    event_code = str(query.get("event_code", [""])[0]).strip()
    keyword = str(query.get("q", [""])[0]).strip()
    if len(host) > 255 or any(char in host for char in "*?\\"):
        raise ValueError("호스트는 와일드카드 없는 정확한 이름으로 입력해야 합니다.")
    if len(event_code) > 20 or (event_code and not re.fullmatch(r"[A-Za-z0-9_.-]+", event_code)):
        raise ValueError("Event ID 형식이 올바르지 않습니다.")
    if len(keyword) > 160:
        raise ValueError("검색어는 160자 이하로 입력해야 합니다.")
    if host:
        filters.append({"term": {"host.name": host}})
    if event_code:
        filters.append({"term": {"event.code": event_code}})
    must = []
    if keyword:
        must.append({"multi_match": {
            "query": keyword,
            "fields": ["message", "process.command_line", "process.executable",
                       "file.path", "registry.path"],
            "type": "phrase",
        }})
    try:
        size = int(str(query.get("size", ["100"])[0]))
    except ValueError as exc:
        raise ValueError("표시 개수 형식이 올바르지 않습니다.") from exc
    if size not in (25, 50, 100, 200):
        raise ValueError("표시 개수는 25, 50, 100, 200 중 하나여야 합니다.")
    return {
        "size": min(size, MAX_LOG_RESULTS),
        "track_total_hits": True,
        "_source": LOG_SOURCE_FIELDS,
        "query": {"bool": {"filter": filters, "must": must}},
        "sort": [{"@timestamp": "desc"}],
    }


def es_json(path, body):
    if not ES_API_KEY_FILE.is_file():
        raise RuntimeError("Elasticsearch 읽기 전용 API Key를 찾을 수 없습니다.")
    api_key = ES_API_KEY_FILE.read_text(encoding="utf-8").strip()
    request = Request(
        ES_URL + path,
        data=json.dumps(body, ensure_ascii=False).encode(),
        method="POST",
        headers={"Authorization": "ApiKey " + api_key, "Content-Type": "application/json"},
    )
    try:
        with urlopen(request, timeout=30) as response:
            return json.load(response)
    except HTTPError as error:
        detail = error.read(600).decode("utf-8", "replace")
        raise RuntimeError(f"Elasticsearch 조회 실패(HTTP {error.code}): {detail}") from error
    except URLError as error:
        raise RuntimeError(f"Elasticsearch에 연결할 수 없습니다: {error.reason}") from error


def nested_value(mapping, *keys):
    current = mapping
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def dataset_for_index(index):
    return next((dataset for dataset, value in DATASET_INDEXES.items() if value == index), "unknown")


def dataset_label(dataset):
    match = re.fullmatch(r"set(\d+)", str(dataset or ""), flags=re.IGNORECASE)
    return f"Windows 엔드포인트 {match.group(1)}" if match else "Windows 엔드포인트"


def selected_dataset(query, *, allow_all=True, default="all"):
    dataset = str(query.get("dataset", [default])[0]).casefold().strip()
    if dataset == "all" and allow_all:
        return dataset
    if dataset not in DATASET_INDEXES:
        raise ValueError("관제 환경이 올바르지 않습니다.")
    return dataset


def filter_dataset(incidents, query):
    dataset = selected_dataset(query)
    return incidents if dataset == "all" else [item for item in incidents if item.get("dataset") == dataset]


def dataset_catalog(incidents):
    counts = Counter(item.get("dataset") for item in incidents)
    return [
        {
            "id": dataset,
            "label": dataset_label(dataset),
            "index": index,
            "incidents": counts[dataset],
        }
        for dataset, index in DATASET_INDEXES.items()
    ]


def normalize_log_hit(hit, default_index=LOG_INDEX):
    source = dict_value(hit.get("_source"))
    process = dict_value(source.get("process"))
    event = dict_value(source.get("event"))
    winlog = dict_value(source.get("winlog"))
    host = dict_value(source.get("host"))
    return {
        "id": str(hit.get("_id") or ""),
        "index": str(hit.get("_index") or default_index),
        "timestamp": source.get("@timestamp"),
        "host": host.get("name"),
        "event_code": event.get("code"),
        "action": event.get("action"),
        "channel": winlog.get("channel"),
        "provider": event.get("provider") or winlog.get("provider_name"),
        "record_id": winlog.get("record_id"),
        "process": {
            "name": process.get("name"),
            "executable": process.get("executable"),
            "command_line": text(process.get("command_line"), 6000),
            "entity_id": process.get("entity_id"),
            "pid": process.get("pid"),
            "parent": dict_value(process.get("parent")),
        },
        "user": nested_value(source, "user", "name"),
        "file_path": nested_value(source, "file", "path"),
        "registry_path": nested_value(source, "registry", "path"),
        "source_ip": nested_value(source, "source", "ip"),
        "destination_ip": nested_value(source, "destination", "ip"),
        "message": text(source.get("message"), 12000),
        "raw": source,
    }


def log_bounds(query=None):
    dataset = selected_dataset(query or {}, allow_all=False, default="set01")
    index = DATASET_INDEXES[dataset]
    response = es_json(f"/{quote(index, safe='')}/_search", {
        "size": 0,
        "aggs": {
            "first": {"min": {"field": "@timestamp"}},
            "last": {"max": {"field": "@timestamp"}},
            "hosts": {"terms": {"field": "host.name", "size": 100, "order": {"_key": "asc"}}},
        },
    })
    aggs = dict_value(response.get("aggregations"))
    return {
        "dataset": dataset,
        "index": index,
        "first": nested_value(aggs, "first", "value_as_string"),
        "last": nested_value(aggs, "last", "value_as_string"),
        "hosts": [bucket.get("key") for bucket in list_value(nested_value(aggs, "hosts", "buckets"))],
    }


def search_logs(query, now=None):
    dataset = selected_dataset(query, allow_all=False, default="set01")
    index = DATASET_INDEXES[dataset]
    mode, start, end = resolve_log_window(query, now=now)
    response = es_json(f"/{quote(index, safe='')}/_search", build_log_query(query, start, end))
    hits = dict_value(response.get("hits"))
    total_value = nested_value(hits, "total", "value")
    items = [normalize_log_hit(item, index) for item in list_value(hits.get("hits"))]
    return {
        "dataset": dataset,
        "index": index,
        "mode": mode,
        "start": utc_string(start),
        "end": utc_string(end),
        "total": int(total_value or 0),
        "returned": len(items),
        "took_ms": int(response.get("took") or 0),
        "events": items,
    }


def severity(value) -> str:
    normalized = str(value or "medium").casefold()
    return normalized if normalized in SEVERITY_RANK else "medium"


def best_severity(values) -> str:
    return max((severity(value) for value in values), key=lambda item: SEVERITY_RANK[item], default="medium")


def verdict_rank(value) -> int:
    return {"true_positive": 4, "inconclusive": 3, "false_positive": 2}.get(value, 1)


def get_nested(mapping, *keys, default=None):
    current = mapping
    for key in keys:
        if not isinstance(current, dict):
            return default
        current = current.get(key)
    return default if current is None else current


def stable_incident_id(group_key: str) -> str:
    digest = hashlib.sha256(group_key.encode()).hexdigest()[:10].upper()
    return f"INC-{digest}"


def sqlite_ro(path: Path):
    encoded = quote(path.resolve().as_posix(), safe="/:")
    return sqlite3.connect(f"file:{encoded}?mode=ro", uri=True, timeout=2)


def ledger_paths():
    configured = os.environ.get("SOC_LEDGER_PATHS", "").strip()
    if configured:
        paths = [Path(item) for item in configured.split(os.pathsep) if item]
    else:
        final_paths = [Path(item) for item in glob.glob(FINAL_LEDGER_GLOB)]
        paths = final_paths or list(DEFAULT_LEDGERS)
    if BRIDGE_GLOB:
        paths.extend(Path(item) for item in glob.glob(BRIDGE_GLOB))
    unique = []
    seen = set()
    for path in paths:
        try:
            resolved = path.resolve()
        except OSError:
            resolved = path
        if resolved not in seen and path.is_file():
            seen.add(resolved)
            unique.append(path)
    return unique


def load_standard_ledger(path: Path):
    records = []
    connection = sqlite_ro(path)
    try:
        rows = connection.execute(
            "SELECT alert_id, rule_id, document_id, event_time, status, alert_json, "
            "result_json, error, updated_at FROM investigations"
        ).fetchall()
    finally:
        connection.close()
    for row in rows:
        alert = json_load(row[5])
        result = json_load(row[6], None)
        index = get_nested(alert, "event", "index", default="unknown")
        records.append({
            "source": "sigma",
            "source_file": str(path),
            "record_id": row[0],
            "status": row[4],
            "alert": alert,
            "result": result,
            "error": row[7],
            "updated_at": row[8],
            "group_key": f"document:{index}:{row[2] or row[0]}",
        })
    return records


def load_bridge_ledger(path: Path):
    records = []
    connection = sqlite_ro(path)
    try:
        rows = connection.execute(
            "SELECT candidate_id, incident_id, status, alert_json, result_json, "
            "result_origin, error, detected_at, updated_at FROM candidates "
            "WHERE alert_json IS NOT NULL AND status != 'filtered_out'"
        ).fetchall()
    finally:
        connection.close()
    for row in rows:
        alert = json_load(row[3])
        result = json_load(row[4], None)
        records.append({
            "source": "bridge",
            "source_file": str(path),
            "record_id": row[0],
            "status": row[2],
            "alert": alert,
            "result": result,
            "result_origin": row[5],
            "error": row[6],
            "updated_at": row[8] or row[7],
            "group_key": f"bridge:{row[1] or row[0]}",
        })
    return records


def load_records():
    records = {}
    errors = []
    for path in ledger_paths():
        try:
            connection = sqlite_ro(path)
            try:
                columns = {row[1] for row in connection.execute("PRAGMA table_info(investigations)")}
                has_candidates = connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='candidates'"
                ).fetchone()
            finally:
                connection.close()
            loaded = load_bridge_ledger(path) if has_candidates else load_standard_ledger(path)
            for record in loaded:
                key = f"{record['source']}:{record['source_file']}:{record['record_id']}"
                previous = records.get(key)
                if previous is None or str(record.get("updated_at") or "") >= str(previous.get("updated_at") or ""):
                    records[key] = record
        except (OSError, sqlite3.Error) as exc:
            errors.append({"path": str(path), "error": str(exc)})
    return list(records.values()), errors


def event_summary(alert):
    event = dict_value(alert.get("event"))
    fields = dict_value(event.get("fields"))
    return {
        "index": event.get("index"),
        "document_id": event.get("id"),
        "timestamp": event.get("timestamp"),
        "host": event.get("host"),
        "event_code": fields.get("event.code"),
        "channel": fields.get("winlog.channel"),
        "message": text(fields.get("message"), 12000),
    }


def rule_summary(alert):
    rule = dict_value(alert.get("rule"))
    detection = dict_value(rule.get("detection"))
    bridge = dict_value(detection.get("bridge_candidate"))
    techniques = list_value(bridge.get("attack_techniques"))
    if not techniques:
        techniques = [str(item).split("attack.")[-1].upper() for item in list_value(rule.get("tags")) if "attack." in str(item)]
    return {
        "id": rule.get("id") or "unknown",
        "title": rule.get("title") or "제목 없는 탐지 룰",
        "level": severity(rule.get("level")),
        "falsepositives": list_value(rule.get("falsepositives")),
        "techniques": list(dict.fromkeys(techniques)),
        "bridge_candidate": bridge,
    }


def normalize_evidence(event, index):
    process = dict_value(event.get("process"))
    file_info = dict_value(event.get("file"))
    registry = dict_value(event.get("registry"))
    return {
        "index": event.get("event_index") or index,
        "document_id": event.get("document_id") or event.get("id"),
        "index_name": event.get("index") or event.get("_index"),
        "timestamp": event.get("timestamp") or event.get("time"),
        "event_code": str(event.get("event_code") or event.get("code") or ""),
        "action": event.get("event_action") or event.get("action"),
        "channel": event.get("channel"),
        "host": event.get("host"),
        "process": {
            "name": process.get("name"),
            "executable": process.get("executable"),
            "command_line": text(process.get("command_line"), 8000),
            "entity_id": process.get("entity_id") or process.get("guid"),
            "parent_name": process.get("parent_name"),
            "parent_executable": process.get("parent_executable"),
            "parent_entity_id": process.get("parent_entity_id"),
        },
        "file": file_info,
        "registry": registry,
        "message": text(event.get("message"), 10000),
        "description": event.get("description"),
    }


def record_evidence(record):
    result = dict_value(record.get("result"))
    evidence = [normalize_evidence(item, index + 1) for index, item in enumerate(list_value(result.get("evidence_events")))]
    if evidence:
        return evidence
    fields = get_nested(record.get("alert"), "event", "fields", default={}) or {}
    bridge_evidence = list_value(fields.get("v3.evidence"))
    output = []
    for index, item in enumerate(bridge_evidence):
        process = dict_value(item.get("process"))
        linked = dict_value(item.get("linked_process"))
        output.append({
            "index": item.get("evidence_index") or index + 1,
            "timestamp": item.get("timestamp"),
            "event_code": str(item.get("event_code") or ""),
            "action": item.get("event_type"),
            "channel": None,
            "host": get_nested(record.get("alert"), "event", "host"),
            "process": {
                "name": re.split(r"[\\/]", str(process.get("image") or linked.get("image") or ""))[-1] or None,
                "executable": process.get("image") or linked.get("image"),
                "command_line": None,
                "entity_id": process.get("guid") or linked.get("guid"),
                "parent_name": None,
                "parent_executable": None,
                "parent_entity_id": None,
            },
            "file": {"path": item.get("file_path")} if item.get("file_path") else {},
            "registry": {},
            "message": None,
            "description": ", ".join(list_value(item.get("roles"))) or item.get("resolution"),
        })
    return output


def clean_summary(value, analysis_status="complete"):
    # 관제 화면용 요약 정리
    raw = text(value, 12000).strip()
    if not raw:
        return "AI 분석 진행 중" if analysis_status == "analyzing" else "분석 결과 없음"
    if "Stage analysis did not return valid JSON" in raw:
        match = re.search(r'"summary"\s*:\s*"((?:\\.|[^"\\])*)"', raw, re.DOTALL)
        if match:
            try:
                raw = json.loads(f'"{match.group(1)}"')
            except json.JSONDecodeError:
                raw = match.group(1)
        else:
            return "AI 분석 응답 형식 오류로 판단 보류"
    raw = re.sub(r"\s*\[코드 보정\]\s*", " ", raw).strip()
    replacements = (
        (r"판단하기 어렵습니다[.!]?$", "판단 보류"),
        (r"확인되지 않았습니다[.!]?$", "확인 불가"),
        (r"확인되지 않음[.!]?$", "확인 불가"),
        (r"정상적인 동작입니다[.!]?$", "정상 동작"),
        (r"정상적인 개발 활동으로 판단된다[.!]?$", "정상 개발 활동"),
        (r"정상적인 동작으로 판단된다[.!]?$", "정상 동작"),
        (r"정상적인 동작으로 판단됩니다[.!]?$", "정상 동작"),
        (r"악성 활동으로 판단된다[.!]?$", "악성 활동 판단"),
        (r"악성 활동으로 판단됨[.!]?$", "악성 활동 판단"),
        (r"침해 행위로 판단됩니다[.!]?$", "침해 행위 판단"),
        (r"판단됩니다[.!]?$", "판단"),
        (r"판단된다[.!]?$", "판단"),
        (r"판단됨[.!]?$", "판단"),
        (r"확인되었습니다[.!]?$", "확인"),
        (r"확인되었다[.!]?$", "확인"),
        (r"확인됨[.!]?$", "확인"),
        (r"설정했습니다[.!]?$", "설정 탐지"),
        (r"시도했습니다[.!]?$", "시도 탐지"),
        (r"실행했습니다[.!]?$", "실행 탐지"),
        (r"일치합니다[.!]?$", "일치"),
        (r"입니다[.!]?$", ""),
    )
    for pattern, replacement in replacements:
        updated = re.sub(pattern, replacement, raw)
        if updated != raw:
            raw = updated.strip()
            break
    return raw.rstrip(".!? ")


def clean_operator_items(values):
    output = []
    for value in list_value(values):
        content = value.get("description") if isinstance(value, dict) else value
        if "Stage analysis did not return valid JSON" in str(content or ""):
            continue
        output.append(value)
    return output


def init_state_db():
    STATE_DB.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(STATE_DB)
    try:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS reviews (
                incident_id TEXT PRIMARY KEY,
                workflow_status TEXT NOT NULL DEFAULT 'new',
                analyst_verdict TEXT NOT NULL DEFAULT 'unreviewed',
                assignee TEXT NOT NULL DEFAULT '',
                note TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                detail TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )
        connection.commit()
    finally:
        connection.close()
    try:
        os.chmod(STATE_DB, 0o600)
    except OSError:
        pass


def load_reviews():
    connection = sqlite3.connect(STATE_DB)
    try:
        rows = connection.execute(
            "SELECT incident_id, workflow_status, analyst_verdict, assignee, note, updated_at FROM reviews"
        ).fetchall()
    finally:
        connection.close()
    return {
        row[0]: {
            "workflow_status": row[1],
            "analyst_verdict": row[2],
            "assignee": row[3],
            "note": row[4],
            "updated_at": row[5],
        }
        for row in rows
    }


def save_review(incident_id, payload, actor):
    workflow = str(payload.get("workflow_status") or "new")
    analyst_verdict = str(payload.get("analyst_verdict") or "unreviewed")
    assignee = text(payload.get("assignee"), 100)
    note = text(payload.get("note"), 5000)
    if workflow not in WORKFLOW_STATES:
        raise ValueError("지원하지 않는 처리 상태입니다.")
    if analyst_verdict not in VERDICTS:
        raise ValueError("지원하지 않는 담당자 판정입니다.")
    updated_at = utc_now()
    connection = sqlite3.connect(STATE_DB)
    try:
        before = connection.execute(
            "SELECT workflow_status, analyst_verdict, assignee, note FROM reviews WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()
        connection.execute(
            """INSERT INTO reviews
               (incident_id, workflow_status, analyst_verdict, assignee, note, updated_at)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(incident_id) DO UPDATE SET
               workflow_status=excluded.workflow_status,
               analyst_verdict=excluded.analyst_verdict,
               assignee=excluded.assignee,
               note=excluded.note,
               updated_at=excluded.updated_at""",
            (incident_id, workflow, analyst_verdict, assignee, note, updated_at),
        )
        detail = json.dumps({
            "before": before,
            "after": [workflow, analyst_verdict, assignee, note],
        }, ensure_ascii=False)
        connection.execute(
            "INSERT INTO audit_log (incident_id, actor, action, detail, created_at) VALUES (?, ?, ?, ?, ?)",
            (incident_id, actor, "review_updated", detail, updated_at),
        )
        connection.commit()
    finally:
        connection.close()
    return {
        "workflow_status": workflow,
        "analyst_verdict": analyst_verdict,
        "assignee": assignee,
        "note": note,
        "updated_at": updated_at,
    }


def audit_entries(incident_id):
    connection = sqlite3.connect(STATE_DB)
    try:
        rows = connection.execute(
            "SELECT actor, action, detail, created_at FROM audit_log WHERE incident_id = ? ORDER BY id DESC LIMIT 50",
            (incident_id,),
        ).fetchall()
    finally:
        connection.close()
    return [{"actor": row[0], "action": row[1], "detail": json_load(row[2]), "created_at": row[3]} for row in rows]


def build_incidents(records, reviews):
    grouped = defaultdict(list)
    for record in records:
        grouped[record["group_key"]].append(record)
    incidents = []
    for group_key, items in grouped.items():
        items.sort(key=lambda item: get_nested(item, "alert", "event", "timestamp", default=""))
        rules = []
        seen_rules = set()
        for item in items:
            rule = rule_summary(item["alert"])
            if rule["id"] not in seen_rules:
                seen_rules.add(rule["id"])
                rules.append(rule)
        result_items = [item for item in items if isinstance(item.get("result"), dict)]
        selected = max(result_items, key=lambda item: (verdict_rank(item["result"].get("verdict")), item.get("updated_at") or ""), default=None)
        result = dict_value(selected.get("result")) if selected else {}
        primary = items[0]
        event = event_summary(primary["alert"])
        incident_id = stable_incident_id(group_key)
        review = reviews.get(incident_id, {
            "workflow_status": "new",
            "analyst_verdict": "unreviewed",
            "assignee": "",
            "note": "",
            "updated_at": None,
        })
        ai_verdicts = [
            dict_value(item.get("result")).get("verdict")
            for item in items
            if dict_value(item.get("result")).get("verdict") in {
                "true_positive", "false_positive", "inconclusive"
            }
        ]
        ai_verdict = max(ai_verdicts, key=verdict_rank, default="inconclusive" if any(item["status"] == "done" for item in items) else "pending")
        statuses = {item.get("status") for item in items}
        analysis_status = "failed" if "error" in statuses else ("complete" if all(state == "done" for state in statuses) else "analyzing")
        evidence_map = {}
        for item in items:
            for evidence in record_evidence(item):
                key = (evidence.get("timestamp"), evidence.get("event_code"), get_nested(evidence, "process", "entity_id"), get_nested(evidence, "file", "path"))
                evidence_map[key] = evidence
        evidence = sorted(evidence_map.values(), key=lambda item: (item.get("timestamp") or "", int(item.get("index") or 0)))
        techniques = list(dict.fromkeys(technique for rule in rules for technique in rule["techniques"]))
        level = best_severity(rule["level"] for rule in rules)
        base_score = {"critical": 90, "high": 76, "medium": 54, "low": 31, "info": 15}[level]
        risk_score = min(99, base_score + (12 if ai_verdict == "true_positive" else 0) + min(len(evidence), 5))
        summary = clean_summary(result.get("summary"), analysis_status)
        timestamps = [event_summary(item["alert"]).get("timestamp") for item in items]
        incident = {
            "id": incident_id,
            "group_key": group_key,
            "title": rules[0]["title"] if len(rules) == 1 else f"{rules[0]['title']} 외 {len(rules) - 1}개 탐지",
            "timestamp": min((value for value in timestamps if value), default=None),
            "updated_at": max((item.get("updated_at") or "" for item in items), default=""),
            "host": event.get("host") or "알 수 없는 호스트",
            "dataset": dataset_for_index(event.get("index")),
            "index": event.get("index"),
            "severity": level,
            "risk_score": risk_score,
            "ai_verdict": ai_verdict,
            "analysis_status": analysis_status,
            "workflow_status": review["workflow_status"],
            "analyst_verdict": review["analyst_verdict"],
            "assignee": review["assignee"],
            "note": review["note"],
            "review_updated_at": review["updated_at"],
            "summary": text(summary, 3000),
            "source": "V3 + Sigma" if any(item["source"] == "bridge" for item in items) else "Sigma",
            "alert_count": len(items),
            "alert_ids": [get_nested(item, "alert", "alert_id", default=item["record_id"]) for item in items],
            "rules": rules,
            "techniques": techniques,
            "event": event,
            "raw_alert": primary["alert"],
            "evidence": evidence,
            "timeline": list_value(result.get("timeline")),
            "findings": list_value(result.get("findings")) or list_value(result.get("evidence")),
            "limitations": clean_operator_items(result.get("limitations")),
            "recommendations": list_value(result.get("recommendations")),
            "investigation": text(result.get("investigation"), 12000),
            "stop_reason": result.get("stop_reason"),
            "stages_used": result.get("stages_used"),
            "errors": [text(item.get("error"), 1000) for item in items if item.get("error")],
            "result_origin": selected.get("result_origin") if selected else None,
            "source_files": list(dict.fromkeys(item["source_file"] for item in items)),
        }
        incidents.append(incident)
    alert_events = {}
    for incident in incidents:
        event = dict_value(incident.get("event"))
        key = (
            incident.get("index"),
            event.get("timestamp"),
            event.get("host"),
            str(event.get("event_code") or ""),
        )
        alert_events[key] = incident["id"]
    for incident in incidents:
        for evidence in list_value(incident.get("evidence")):
            key = (
                incident.get("index"),
                evidence.get("timestamp"),
                evidence.get("host") or incident.get("host"),
                str(evidence.get("event_code") or ""),
            )
            linked_incident = alert_events.get(key)
            if linked_incident and linked_incident != incident["id"]:
                evidence["linked_incident_id"] = linked_incident
    incidents.sort(key=lambda item: (item.get("timestamp") or "", item["id"]), reverse=True)
    return incidents


class DataStore:
    def __init__(self):
        self.lock = threading.Lock()
        self.cached_at = 0.0
        self.incidents = []
        self.load_errors = []

    def refresh(self, force=False):
        with self.lock:
            if not force and time.monotonic() - self.cached_at < 2:
                return
            records, errors = load_records()
            self.incidents = build_incidents(records, load_reviews())
            self.load_errors = errors
            self.cached_at = time.monotonic()

    def all(self):
        self.refresh()
        return list(self.incidents)

    def one(self, incident_id):
        return next((item for item in self.all() if item["id"] == incident_id), None)


STORE = DataStore()


def incident_summary(incident):
    keys = (
        "id", "title", "timestamp", "updated_at", "host", "severity", "risk_score",
        "ai_verdict", "analysis_status", "workflow_status", "analyst_verdict",
        "assignee", "summary", "source", "alert_count", "techniques", "dataset", "index",
    )
    return {key: incident.get(key) for key in keys}


def build_trend(incidents, start=None, end=None):
    parsed_items = [
        (item, parse_time(item.get("timestamp")))
        for item in incidents
    ]
    parsed_items = [
        (item, stamp.astimezone(timezone.utc))
        for item, stamp in parsed_items
        if stamp is not None and stamp.tzinfo is not None
    ]
    if not parsed_items:
        return []
    first = start or min(stamp for _, stamp in parsed_items)
    last = end or max(stamp for _, stamp in parsed_items)
    span = max((last - first).total_seconds(), 60)
    bucket_seconds = 86400
    for candidate in (300, 900, 1800, 3600, 10800, 21600, 43200, 86400):
        if span / candidate <= 12:
            bucket_seconds = candidate
            break
    trend = defaultdict(Counter)
    for item, stamp in parsed_items:
        bucket_epoch = int(stamp.timestamp()) // bucket_seconds * bucket_seconds
        trend[bucket_epoch][item["ai_verdict"]] += 1
    include_date = first.date() != last.date()
    return [
        {
            "time": datetime.fromtimestamp(bucket, timezone.utc).strftime(
                "%m-%d %H:%M" if include_date else "%H:%M"
            ),
            **dict(values),
        }
        for bucket, values in sorted(trend.items())
    ]


def incident_window(incidents, query, now=None):
    mode = str(query.get("mode", ["realtime"])[0])
    parsed_items = [(item, parse_time(item.get("timestamp"))) for item in incidents]
    parsed_items = [(item, stamp.astimezone(timezone.utc)) for item, stamp in parsed_items
                    if stamp is not None and stamp.tzinfo is not None]
    if mode == "all":
        selected = [item for item, _ in parsed_items]
        start = min((stamp for _, stamp in parsed_items), default=None)
        end = max((stamp for _, stamp in parsed_items), default=None)
    else:
        mode, start, end = resolve_log_window(query, now=now)
        selected = [item for item, stamp in parsed_items if start <= stamp <= end]
    return mode, start, end, selected


def trend_window(incidents, query, now=None):
    mode, start, end, selected = incident_window(incidents, query, now=now)
    return {
        "mode": mode,
        "start": utc_string(start) if start else None,
        "end": utc_string(end) if end else None,
        "total": len(selected),
        "trend": build_trend(selected, start=start, end=end),
    }


def overview(incidents, mode="all", start=None, end=None):
    counts = Counter(item["ai_verdict"] for item in incidents)
    severities = Counter(item["severity"] for item in incidents)
    workflows = Counter(item["workflow_status"] for item in incidents)
    hosts = Counter(item["host"] for item in incidents)
    rules = Counter(rule["title"] for item in incidents for rule in item["rules"])
    return {
        "generated_at": utc_now(),
        "total": len(incidents),
        "unreviewed": sum(item["analyst_verdict"] == "unreviewed" for item in incidents),
        "true_positive": counts["true_positive"],
        "inconclusive": counts["inconclusive"],
        "false_positive": counts["false_positive"],
        "analyzing": sum(item["analysis_status"] == "analyzing" for item in incidents),
        "resolved": workflows["resolved"],
        "affected_hosts": len(hosts),
        "severity": dict(severities),
        "workflow": dict(workflows),
        "top_hosts": [{"name": name, "count": count} for name, count in hosts.most_common(5)],
        "top_rules": [{"name": name, "count": count} for name, count in rules.most_common(5)],
        "mode": mode,
        "start": utc_string(start) if start else None,
        "end": utc_string(end) if end else None,
        "trend": build_trend(incidents, start=start, end=end),
        "recent": [incident_summary(item) for item in incidents[:6]],
        "load_errors": STORE.load_errors,
    }


def overview_window(incidents, query, now=None):
    mode, start, end, selected = incident_window(incidents, query, now=now)
    return overview(selected, mode=mode, start=start, end=end)


def password_value():
    if os.environ.get("SOC_NO_AUTH") == "1":
        return ""
    try:
        return AUTH_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return os.environ.get("SOC_PASSWORD", "")


def sign(value: str) -> str:
    secret = hashlib.sha256((password_value() + "|iris-soc-session-v1").encode()).digest()
    return hmac.new(secret, value.encode(), hashlib.sha256).hexdigest()


def make_session(username: str):
    expiry = int(time.time()) + SESSION_TTL
    body = f"{username}|{expiry}"
    token = base64.urlsafe_b64encode(f"{body}|{sign(body)}".encode()).decode().rstrip("=")
    csrf = sign("csrf|" + token)
    return token, csrf


def validate_session(token: str):
    try:
        padded = token + "=" * (-len(token) % 4)
        username, expiry, signature = base64.urlsafe_b64decode(padded).decode().split("|", 2)
        body = f"{username}|{expiry}"
        if not hmac.compare_digest(signature, sign(body)) or int(expiry) < int(time.time()):
            return None
        return username
    except (ValueError, UnicodeDecodeError):
        return None


class AppHandler(BaseHTTPRequestHandler):
    server_version = "IRIS-SOC/1.0"

    def log_message(self, fmt, *args):
        print(f"{self.address_string()} - {fmt % args}")

    def send_bytes(self, body, content_type, status=200, headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, payload, status=200, headers=None):
        self.send_bytes(json.dumps(payload, ensure_ascii=False).encode(), "application/json; charset=utf-8", status, headers)

    def error_json(self, message, status=400):
        self.send_json({"error": message}, status)

    def cookies(self):
        cookie = SimpleCookie()
        cookie.load(self.headers.get("Cookie", ""))
        return cookie

    def authenticated_user(self):
        if os.environ.get("SOC_NO_AUTH") == "1":
            return USERNAME
        authorization = self.headers.get("Authorization", "")
        if authorization.startswith("Basic "):
            try:
                username, password = base64.b64decode(authorization[6:]).decode().split(":", 1)
                if hmac.compare_digest(username, USERNAME) and hmac.compare_digest(password, password_value()):
                    return username
            except (ValueError, UnicodeDecodeError):
                pass
        morsel = self.cookies().get("soc_session")
        return validate_session(morsel.value) if morsel else None

    def require_auth(self):
        user = self.authenticated_user()
        if not user:
            self.error_json("로그인이 필요합니다.", 401)
            return None
        return user

    def require_csrf(self):
        if os.environ.get("SOC_NO_AUTH") == "1" or self.headers.get("Authorization", "").startswith("Basic "):
            return True
        token = self.cookies().get("soc_session")
        supplied = self.headers.get("X-CSRF-Token", "")
        return bool(token and supplied and hmac.compare_digest(supplied, sign("csrf|" + token.value)))

    def body_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("잘못된 요청 크기입니다.")
        if length < 0 or length > MAX_BODY:
            raise ValueError("요청이 너무 큽니다.")
        try:
            return json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            raise ValueError("JSON 요청 형식이 올바르지 않습니다.")

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/api/health":
            STORE.refresh(force=True)
            return self.send_json({
                "status": "ok",
                "incidents": len(STORE.incidents),
                "datasets": dataset_catalog(STORE.incidents),
                "time": utc_now(),
            })
        if path == "/api/session":
            user = self.authenticated_user()
            if not user:
                return self.error_json("로그인이 필요합니다.", 401)
            token = self.cookies().get("soc_session")
            csrf = sign("csrf|" + token.value) if token else ""
            return self.send_json({"authenticated": True, "username": user, "csrf": csrf})
        if path.startswith("/api/"):
            user = self.require_auth()
            if not user:
                return
            if path == "/api/overview":
                try:
                    query = parse_qs(parsed.query)
                    incidents = filter_dataset(STORE.all(), query)
                    return self.send_json(overview_window(incidents, query))
                except ValueError as exc:
                    return self.error_json(str(exc), 400)
            if path == "/api/datasets":
                return self.send_json({"items": dataset_catalog(STORE.all())})
            if path == "/api/trend":
                try:
                    query = parse_qs(parsed.query)
                    return self.send_json(trend_window(filter_dataset(STORE.all(), query), query))
                except ValueError as exc:
                    return self.error_json(str(exc), 400)
            if path == "/api/logs/meta":
                try:
                    return self.send_json(log_bounds(parse_qs(parsed.query)))
                except ValueError as exc:
                    return self.error_json(str(exc), 400)
                except RuntimeError as exc:
                    return self.error_json(str(exc), 502)
            if path == "/api/logs":
                try:
                    return self.send_json(search_logs(parse_qs(parsed.query)))
                except ValueError as exc:
                    return self.error_json(str(exc), 400)
                except RuntimeError as exc:
                    return self.error_json(str(exc), 502)
            if path == "/api/incidents":
                return self.handle_incident_list(parse_qs(parsed.query))
            report_match = re.fullmatch(r"/api/incidents/(INC-[A-F0-9]{10})/report\.html", path)
            if report_match:
                incident = STORE.one(report_match.group(1))
                if not incident:
                    return self.error_json("사건을 찾을 수 없습니다.", 404)
                return self.export_incident_report(incident)
            if path.startswith("/api/incidents/"):
                incident_id = path.rsplit("/", 1)[-1]
                incident = STORE.one(incident_id)
                if not incident:
                    return self.error_json("사건을 찾을 수 없습니다.", 404)
                incident["audit"] = audit_entries(incident_id)
                return self.send_json(incident)
            return self.error_json("API 경로를 찾을 수 없습니다.", 404)
        return self.serve_static(path)

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/login":
            try:
                payload = self.body_json()
            except ValueError as exc:
                return self.error_json(str(exc), 400)
            username = str(payload.get("username") or "")
            password = str(payload.get("password") or "")
            if not (hmac.compare_digest(username, USERNAME) and hmac.compare_digest(password, password_value())):
                time.sleep(0.3)
                return self.error_json("아이디 또는 비밀번호가 올바르지 않습니다.", 401)
            token, csrf = make_session(username)
            headers = {"Set-Cookie": f"soc_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL}"}
            return self.send_json({"authenticated": True, "username": username, "csrf": csrf}, headers=headers)
        if parsed.path == "/api/logout":
            headers = {"Set-Cookie": "soc_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"}
            return self.send_json({"ok": True}, headers=headers)
        return self.error_json("API 경로를 찾을 수 없습니다.", 404)

    def do_PATCH(self):
        path = urlparse(self.path).path
        match = re.fullmatch(r"/api/incidents/(INC-[A-F0-9]{10})/review", path)
        user = self.require_auth()
        if not user:
            return
        if not match:
            return self.error_json("API 경로를 찾을 수 없습니다.", 404)
        if not self.require_csrf():
            return self.error_json("요청 검증에 실패했습니다. 다시 로그인해 주세요.", 403)
        incident_id = match.group(1)
        if not STORE.one(incident_id):
            return self.error_json("사건을 찾을 수 없습니다.", 404)
        try:
            review = save_review(incident_id, self.body_json(), user)
        except ValueError as exc:
            return self.error_json(str(exc), 400)
        STORE.refresh(force=True)
        return self.send_json({"ok": True, "review": review})

    def handle_incident_list(self, query):
        try:
            incidents = filter_dataset(STORE.all(), query)
        except ValueError as exc:
            return self.error_json(str(exc), 400)
        search = str(query.get("q", [""])[0]).casefold().strip()
        verdict = str(query.get("verdict", ["all"])[0])
        level = str(query.get("severity", ["all"])[0])
        workflow = str(query.get("workflow", ["all"])[0])
        if search:
            incidents = [item for item in incidents if search in " ".join([
                item["id"], item["title"], item["host"], item["summary"],
                " ".join(rule["title"] for rule in item["rules"]),
            ]).casefold()]
        if verdict != "all":
            incidents = [item for item in incidents if item["ai_verdict"] == verdict]
        if level != "all":
            incidents = [item for item in incidents if item["severity"] == level]
        if workflow != "all":
            incidents = [item for item in incidents if item["workflow_status"] == workflow]
        try:
            page = max(1, int(query.get("page", ["1"])[0]))
            page_size = min(100, max(1, int(query.get("page_size", ["25"])[0])))
        except ValueError:
            return self.error_json("페이지 값이 올바르지 않습니다.", 400)
        start = (page - 1) * page_size
        return self.send_json({
            "items": [incident_summary(item) for item in incidents[start:start + page_size]],
            "total": len(incidents),
            "page": page,
            "page_size": page_size,
        })

    def export_incident_report(self, incident):
        def safe(value, fallback="—"):
            return html_escape(str(value if value not in (None, "") else fallback))

        def item_text(value):
            return value.get("description") if isinstance(value, dict) else value

        def list_html(values, empty="없음"):
            items = "".join(f"<li>{safe(text(item_text(value), 5000))}</li>" for value in values)
            return f'<ul class="evidence-list">{items}</ul>' if items else f'<p class="empty">{safe(empty)}</p>'

        verdict_labels = {
            "true_positive": "악성", "false_positive": "정상", "inconclusive": "판단 보류",
            "pending": "분석 중", "unreviewed": "미검토",
        }
        workflow_labels = {"new": "신규", "triage": "검토 중", "escalated": "에스컬레이션", "resolved": "처리 완료"}
        rules = "".join(
            f'<div class="rule"><div><strong>{safe(rule["title"])}</strong><code>{safe(rule["id"])}</code></div>'
            f'<span class="level {safe(rule["level"]).lower()}">{safe(rule["level"])}</span></div>'
            for rule in incident["rules"]
        ) or '<p class="empty">탐지 룰 정보가 없습니다.</p>'
        timeline = "".join(
            f'<div class="timeline-item"><i></i><div><time>{safe(item.get("timestamp"), "시각 미상")} · Event {safe(item.get("event_code"))}</time>'
            f'<strong>{safe(item.get("process", {}).get("name") or item.get("action") or item.get("description"), "관련 이벤트")}</strong>'
            f'<p>{safe(item.get("process", {}).get("command_line") or item.get("description") or item.get("message"), "상세 정보 없음")}</p></div></div>'
            for item in incident.get("evidence", [])
        ) or '<p class="empty">관련 로그가 없습니다.</p>'
        event_json = html_escape(json.dumps(incident.get("raw_alert") or incident.get("event", {}), ensure_ascii=False, indent=2))
        report = f"""<!doctype html>
<html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>IRIS 사건 보고서 · {safe(incident['id'])}</title>
<style>
:root{{--ink:#183038;--sub:#667b83;--line:#dce5e7;--nav:#17383d;--teal:#176b66;--paper:#fff;--bg:#f2f6f7;--red:#a63d48;--amber:#a36b10;}}
*{{box-sizing:border-box}} body{{margin:0;color:var(--ink);background:var(--bg);font:15px/1.65 Inter,Pretendard,"Noto Sans KR",Arial,sans-serif}} .page{{width:min(980px,calc(100% - 32px));margin:32px auto;padding:48px 54px;background:var(--paper);box-shadow:0 18px 60px rgba(19,48,56,.12)}}
.masthead{{display:flex;justify-content:space-between;gap:24px;padding-bottom:26px;border-bottom:2px solid var(--nav)}} .brand{{font-weight:900;letter-spacing:.14em}} .brand i{{display:inline-grid;width:34px;height:34px;margin-right:10px;place-items:center;color:white;border-radius:9px;background:var(--nav);font-style:normal}} .masthead small{{display:block;margin-top:8px;color:var(--sub)}}
.print{{height:40px;padding:0 15px;color:white;border:0;border-radius:8px;background:var(--teal);font-weight:750;cursor:pointer}} h1{{margin:30px 0 8px;font-size:30px;line-height:1.3}} .incident-id{{color:var(--teal);font:700 13px/1.4 Consolas,monospace;letter-spacing:.08em}} .summary{{margin:22px 0;padding:22px;color:white;border-radius:12px;background:linear-gradient(135deg,#173a3f,#21575a)}} .summary-top{{display:flex;justify-content:space-between;gap:20px}} .summary h2{{margin:10px 0 7px;font-size:20px}} .summary p{{margin:0;color:#c8dddd}} .score{{min-width:95px;text-align:right}} .score strong{{display:block;font-size:38px;line-height:1}} .score span{{font-size:11px;color:#a9c7c5}}
.badge{{display:inline-block;padding:5px 10px;border-radius:99px;background:#fff1d7;color:#7c520c;font-size:12px;font-weight:800}} .meta{{display:grid;grid-template-columns:repeat(5,1fr);margin:20px 0;border:1px solid var(--line);border-radius:10px;overflow:hidden}} .meta div{{padding:13px 15px;border-right:1px solid var(--line)}} .meta div:last-child{{border:0}} .meta span,.review-grid span{{display:block;color:var(--sub);font-size:11px;font-weight:750}} .meta strong,.review-grid strong{{display:block;margin-top:4px;font-size:13px;word-break:break-word}}
section{{margin-top:30px}} h3{{margin:0 0 14px;padding-bottom:9px;border-bottom:1px solid var(--line);font-size:17px}} .rule{{display:flex;align-items:center;justify-content:space-between;gap:15px;margin:8px 0;padding:12px 14px;border:1px solid var(--line);border-radius:9px;background:#f9fbfb}} .rule strong,.rule code{{display:block}} .rule code{{margin-top:3px;color:var(--sub);font-size:11px}} .level{{padding:4px 9px;border-radius:99px;background:#eef4f4;font-size:11px;font-weight:800}} .level.high,.level.critical{{color:var(--red);background:#faecee}} .evidence-list{{display:grid;gap:8px;margin:0;padding:0;list-style:none}} .evidence-list li{{position:relative;padding:11px 13px 11px 32px;border-radius:8px;background:#f5f8f8}} .evidence-list li:before{{content:"";position:absolute;top:17px;left:14px;width:7px;height:7px;border-radius:50%;background:var(--teal)}}
.timeline{{position:relative}} .timeline-item{{display:grid;grid-template-columns:18px 1fr;gap:11px;padding-bottom:14px}} .timeline-item i{{width:12px;height:12px;margin-top:5px;border:3px solid white;border-radius:50%;background:var(--teal);box-shadow:0 0 0 1px #91bdb9}} .timeline-item>div{{padding:11px 13px;border:1px solid var(--line);border-radius:9px}} .timeline-item time{{color:var(--sub);font-size:11px}} .timeline-item strong{{display:block;margin:4px 0}} .timeline-item p{{margin:0;color:#405860;font:12px/1.55 Consolas,monospace;word-break:break-word}} .review-grid{{display:grid;grid-template-columns:1fr 1fr;gap:10px}} .review-grid div{{padding:13px;border:1px solid var(--line);border-radius:9px}} .review-grid .wide{{grid-column:1/-1}} details{{margin-top:30px}} summary{{padding:12px 0;border-bottom:1px solid var(--line);font-weight:800;cursor:pointer}} pre{{overflow:auto;max-height:520px;padding:18px;color:#d8e5e5;border-radius:10px;background:#172b30;font:12px/1.6 Consolas,monospace;white-space:pre-wrap;word-break:break-word}} .empty{{color:var(--sub)}} footer{{margin-top:38px;padding-top:18px;color:var(--sub);border-top:1px solid var(--line);font-size:11px;text-align:center}}
@media(max-width:700px){{.page{{width:100%;margin:0;padding:28px 20px}}.masthead,.summary-top{{flex-direction:column}}.meta{{grid-template-columns:1fr 1fr}}.meta div:nth-child(2){{border-right:0}}.review-grid{{grid-template-columns:1fr}}.review-grid .wide{{grid-column:1}}}}
@media print{{body{{background:white}}.page{{width:100%;margin:0;padding:20px;box-shadow:none}}.print{{display:none}}details{{break-inside:avoid}}section{{break-inside:avoid}}}}
</style></head><body><main class="page">
<header class="masthead"><div><div class="brand"><i>I</i>IRIS SECURITY OPERATIONS</div><small>보안 사건 분석 보고서</small></div><button class="print" onclick="window.print()">인쇄 · PDF 저장</button></header>
<div class="incident-id">{safe(incident['id'])}</div><h1>{safe(incident['title'])}</h1>
<div class="summary"><div class="summary-top"><div><span class="badge">{safe(verdict_labels.get(incident['ai_verdict'], incident['ai_verdict']))}</span><h2>{safe(incident.get('summary'), '분석 결과 없음')}</h2><p>{safe(incident.get('investigation'), 'Sigma 탐지 결과와 관련 로그를 기반으로 생성된 조사 결과입니다.')}</p></div><div class="score"><strong>{safe(incident['risk_score'])}</strong><span>RISK SCORE</span></div></div></div>
<div class="meta"><div><span>관제 환경</span><strong>{safe(dataset_label(incident.get('dataset')))}</strong></div><div><span>호스트</span><strong>{safe(incident.get('host'))}</strong></div><div><span>발생 시각</span><strong>{safe(incident.get('timestamp'))}</strong></div><div><span>위험도</span><strong>{safe(incident['severity']).title()}</strong></div><div><span>처리 상태</span><strong>{safe(workflow_labels.get(incident['workflow_status'], incident['workflow_status']))}</strong></div></div>
<section><h3>탐지 정보</h3>{rules}</section>
<section><h3>확인된 근거</h3>{list_html(incident.get('findings', []))}</section>
<section><h3>관련 로그 타임라인</h3><div class="timeline">{timeline}</div></section>
<section><h3>분석 한계</h3>{list_html(incident.get('limitations', []))}</section>
<section><h3>권고 대응</h3>{list_html(incident.get('recommendations', []))}</section>
<section><h3>담당자 검토</h3><div class="review-grid"><div><span>담당자 판정</span><strong>{safe(verdict_labels.get(incident['analyst_verdict'], incident['analyst_verdict']))}</strong></div><div><span>담당자</span><strong>{safe(incident.get('assignee'), '미지정')}</strong></div><div class="wide"><span>분석 메모</span><strong>{safe(incident.get('note'), '없음')}</strong></div></div></section>
<details><summary>원본 Alert JSON</summary><pre>{event_json}</pre></details>
<footer>IRIS Security Operations · {safe(incident['id'])} · 자동 생성 보고서</footer>
</main></body></html>"""
        return self.send_bytes(
            report.encode("utf-8"),
            "text/html; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="IRIS_{incident["id"]}_report.html"'},
        )

    def serve_static(self, path):
        relative = "index.html" if path in {"/", ""} else path.lstrip("/")
        target = (STATIC_DIR / relative).resolve()
        try:
            target.relative_to(STATIC_DIR.resolve())
        except ValueError:
            return self.error_json("파일을 찾을 수 없습니다.", 404)
        if not target.is_file():
            target = STATIC_DIR / "index.html"
        content_type = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        cache = "no-store" if target.name == "index.html" else "public, max-age=3600"
        return self.send_bytes(target.read_bytes(), content_type, headers={"Cache-Control": cache})


def main():
    parser = argparse.ArgumentParser(description="IRIS SOC analyst console")
    parser.add_argument("--host", default=os.environ.get("SOC_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("SOC_PORT", "8770")))
    args = parser.parse_args()
    if os.environ.get("SOC_NO_AUTH") != "1" and not password_value():
        raise SystemExit(
            "IRIS authentication is not configured. Set SOC_AUTH_FILE or SOC_PASSWORD.")
    init_state_db()
    STORE.refresh(force=True)
    server = ThreadingHTTPServer((args.host, args.port), AppHandler)
    print(f"IRIS SOC listening on http://{args.host}:{args.port} with {len(STORE.incidents)} incidents", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
