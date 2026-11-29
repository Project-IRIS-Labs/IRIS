import json
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import server


def sample_alert(alert_id, rule_id, title, document_id, level="high", dataset="set01"):
    return {
        "alert_id": alert_id,
        "rule": {"id": rule_id, "title": title, "level": level, "falsepositives": []},
        "event": {
            "index": server.DATASET_INDEXES[dataset],
            "id": document_id,
            "timestamp": "2025-01-06T10:03:44.504Z",
            "host": "CLIENT2.breach.local",
            "fields": {
                "event.code": "1",
                "winlog.channel": "Microsoft-Windows-Sysmon/Operational",
                "message": "Process Create",
            },
        },
    }


def sample_result(verdict="true_positive"):
    return {
        "verdict": verdict,
        "summary": "사용자 쓰기 경로에서 실행된 의심 프로세스가 확인되었습니다.",
        "investigation": "부모 프로세스와 명령행을 확인했습니다.",
        "findings": ["의심 실행 파일 확인"],
        "limitations": [],
        "recommendations": ["호스트 격리 검토"],
        "stages_used": 1,
        "stop_reason": "sufficient_evidence",
        "evidence_events": [{
            "event_index": 1,
            "timestamp": "2025-01-06T10:03:44.504Z",
            "host": "CLIENT2.breach.local",
            "event_code": "1",
            "process": {"name": "scvhost.exe", "entity_id": "{guid-1}"},
        }],
    }


class PlatformTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.ledger = self.root / "ledger.sqlite"
        self.state = self.root / "state.sqlite"
        self.auth = self.root / "password"
        self.auth.write_text("test-password", encoding="utf-8")
        connection = sqlite3.connect(self.ledger)
        connection.execute("""CREATE TABLE investigations (
            alert_id TEXT PRIMARY KEY, rule_id TEXT, document_id TEXT, event_time TEXT,
            status TEXT, alert_json TEXT, result_json TEXT, error TEXT, updated_at TEXT)""")
        for alert_id, rule_id, title in (
            ("alert-1", "rule-1", "의심 실행 파일"),
            ("alert-2", "rule-2", "비정상 경로 실행"),
        ):
            alert = sample_alert(alert_id, rule_id, title, "same-document")
            connection.execute(
                "INSERT INTO investigations VALUES (?,?,?,?,?,?,?,?,?)",
                (alert_id, rule_id, "same-document", alert["event"]["timestamp"], "done",
                 json.dumps(alert), json.dumps(sample_result()), None, "2026-11-20T10:00:00Z"),
            )
        connection.commit()
        connection.close()
        server.DEFAULT_LEDGERS = [self.ledger]
        server.FINAL_LEDGER_GLOB = str(self.root / "no-final-*.sqlite")
        server.BRIDGE_GLOB = str(self.root / "no-bridge-*.sqlite")
        server.STATE_DB = self.state
        server.AUTH_FILE = self.auth
        server.init_state_db()

    def tearDown(self):
        self.temp.cleanup()

    def test_groups_duplicate_alerts_into_one_incident(self):
        records, errors = server.load_records()
        incidents = server.build_incidents(records, {})
        self.assertEqual(errors, [])
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["alert_count"], 2)
        self.assertEqual(len(incidents[0]["rules"]), 2)
        self.assertEqual(incidents[0]["ai_verdict"], "true_positive")
        self.assertEqual(len(incidents[0]["evidence"]), 1)
        self.assertEqual(incidents[0]["raw_alert"]["event"]["id"], "same-document")

    def test_same_document_id_in_another_dataset_stays_separate(self):
        alert = sample_alert("alert-3", "rule-3", "다른 평가 세트", "same-document",
                             dataset="set02")
        connection = sqlite3.connect(self.ledger)
        connection.execute(
            "INSERT INTO investigations VALUES (?,?,?,?,?,?,?,?,?)",
            ("alert-3", "rule-3", "same-document", alert["event"]["timestamp"], "done",
             json.dumps(alert), json.dumps(sample_result()), None, "2026-11-20T10:00:00Z"),
        )
        connection.commit()
        connection.close()
        records, _ = server.load_records()
        incidents = server.build_incidents(records, {})
        self.assertEqual(len(incidents), 2)
        self.assertEqual({item["dataset"] for item in incidents}, {"set01", "set02"})

    def test_evidence_links_to_matching_alert_incident(self):
        linked_time = "2025-01-06T10:03:45.018Z"
        result = sample_result()
        result["evidence_events"].append({
            "event_index": 2,
            "timestamp": linked_time,
            "host": "CLIENT2.breach.local",
            "event_code": "3",
            "process": {"name": "scvhost.exe", "entity_id": "{guid-1}"},
        })
        alert = sample_alert("alert-3", "rule-3", "네트워크 연결", "other-document")
        alert["event"]["timestamp"] = linked_time
        alert["event"]["fields"]["event.code"] = "3"
        connection = sqlite3.connect(self.ledger)
        connection.execute(
            "UPDATE investigations SET result_json = ? WHERE alert_id = ?",
            (json.dumps(result), "alert-1"),
        )
        connection.execute(
            "INSERT INTO investigations VALUES (?,?,?,?,?,?,?,?,?)",
            ("alert-3", "rule-3", "other-document", linked_time, "done",
             json.dumps(alert), json.dumps(sample_result()), None, "2026-11-20T10:00:00Z"),
        )
        connection.commit()
        connection.close()
        records, _ = server.load_records()
        incidents = server.build_incidents(records, {})
        source = next(item for item in incidents if item["alert_count"] == 2)
        target = next(item for item in incidents if item["alert_count"] == 1)
        linked = {item.get("linked_incident_id") for item in source["evidence"]}
        self.assertIn(target["id"], linked)

    def test_review_is_saved_separately(self):
        incident_id = "INC-0123456789"
        result = server.save_review(incident_id, {
            "workflow_status": "triage",
            "analyst_verdict": "true_positive",
            "assignee": "반영진",
            "note": "호스트 격리 검토",
        }, "admin")
        self.assertEqual(result["workflow_status"], "triage")
        review = server.load_reviews()[incident_id]
        self.assertEqual(review["analyst_verdict"], "true_positive")
        self.assertEqual(len(server.audit_entries(incident_id)), 1)

    def test_session_signature_rejects_tampering(self):
        token, csrf = server.make_session("admin")
        self.assertEqual(server.validate_session(token), "admin")
        self.assertTrue(csrf)
        self.assertIsNone(server.validate_session(token[:-2] + "zz"))

    def test_summary_recovers_embedded_json_and_uses_noun_ending(self):
        failed = ('분석 호출 실패: Stage analysis did not return valid JSON: '
                  '{ "decision": "stop", "summary": "Run 키를 통한 지속성 확보 활동으로 판단됨.", '
                  '"findings": [')
        self.assertEqual(server.clean_summary(failed), "Run 키를 통한 지속성 확보 활동으로 판단")
        self.assertEqual(server.clean_summary("의심 프로세스 실행이 확인되었습니다."), "의심 프로세스 실행이 확인")
        self.assertEqual(server.clean_summary("상위 프로세스가 불분명하여 판단하기 어렵습니다."),
                         "상위 프로세스가 불분명하여 판단 보류")

    def test_parser_error_is_hidden_from_operator_limitations(self):
        values = ["Stage analysis did not return valid JSON: {...}", "네트워크 이벤트 미확인"]
        self.assertEqual(server.clean_operator_items(values), ["네트워크 이벤트 미확인"])

    def test_realtime_log_window_uses_latest_hour(self):
        now = datetime(2026, 11, 24, 1, 30, tzinfo=timezone.utc)
        mode, start, end = server.resolve_log_window({"mode": ["realtime"]}, now=now)
        self.assertEqual(mode, "realtime")
        self.assertEqual(server.utc_string(start), "2026-11-24T00:30:00.000Z")
        self.assertEqual(server.utc_string(end), "2026-11-24T01:30:00.000Z")

    def test_fixed_range_and_start_duration_windows(self):
        _, start, end = server.resolve_log_window({
            "mode": ["range"],
            "start": ["2025-01-06T09:00:00Z"],
            "end": ["2025-01-06T10:00:00Z"],
        })
        self.assertEqual((end - start).total_seconds(), 3600)
        _, start, end = server.resolve_log_window({
            "mode": ["duration"],
            "start": ["2025-01-06T10:00:00Z"],
            "amount": ["90"],
            "unit": ["minutes"],
        })
        self.assertEqual((end - start).total_seconds(), 5400)

    def test_log_query_applies_filters_and_bounds_result_size(self):
        _, start, end = server.resolve_log_window({
            "mode": ["range"], "start": ["2025-01-06T09:00:00Z"],
            "end": ["2025-01-06T10:00:00Z"],
        })
        body = server.build_log_query({
            "host": ["CLIENT2.breach.local"], "event_code": ["1"],
            "q": ["powershell"], "size": ["200"],
        }, start, end)
        self.assertEqual(body["size"], 200)
        filters = body["query"]["bool"]["filter"]
        self.assertIn({"term": {"host.name": "CLIENT2.breach.local"}}, filters)
        self.assertIn({"term": {"event.code": "1"}}, filters)
        self.assertEqual(body["query"]["bool"]["must"][0]["multi_match"]["query"],
                         "powershell")

    def test_search_logs_returns_operator_friendly_event(self):
        response = {
            "took": 7,
            "hits": {
                "total": {"value": 1, "relation": "eq"},
                "hits": [{
                    "_id": "doc-1", "_index": "dedale-test",
                    "_source": {
                        "@timestamp": "2025-01-06T10:03:44.504Z",
                        "host": {"name": "CLIENT2.breach.local"},
                        "event": {"code": "1", "action": "Process Create"},
                        "winlog": {"channel": "Microsoft-Windows-Sysmon/Operational"},
                        "process": {"name": "scvhost.exe", "command_line": "scvhost.exe --run"},
                        "message": "Process Create",
                    },
                }],
            },
        }
        query = {
            "mode": ["range"], "start": ["2025-01-06T10:00:00Z"],
            "end": ["2025-01-06T10:10:00Z"], "size": ["25"], "dataset": ["set01"],
        }
        with patch.object(server, "es_json", return_value=response):
            result = server.search_logs(query)
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["events"][0]["process"]["name"], "scvhost.exe")
        self.assertEqual(result["events"][0]["event_code"], "1")
        self.assertEqual(result["dataset"], "set01")

    def test_dataset_filter_and_index_validation(self):
        incidents = [
            {"dataset": "set01"},
            {"dataset": "set02"},
        ]
        self.assertEqual(len(server.filter_dataset(incidents, {"dataset": ["all"]})), 2)
        self.assertEqual(server.filter_dataset(incidents, {"dataset": ["set02"]}),
                         [{"dataset": "set02"}])
        with self.assertRaises(ValueError):
            server.selected_dataset({"dataset": ["dedale-unknown"]})

    def test_trend_window_supports_all_range_and_duration(self):
        incidents = [
            {"timestamp": "2025-01-06T09:10:00Z", "ai_verdict": "true_positive"},
            {"timestamp": "2025-01-06T10:10:00Z", "ai_verdict": "inconclusive"},
            {"timestamp": "2025-01-06T11:10:00Z", "ai_verdict": "false_positive"},
        ]
        all_result = server.trend_window(incidents, {"mode": ["all"]})
        self.assertEqual(all_result["total"], 3)
        range_result = server.trend_window(incidents, {
            "mode": ["range"], "start": ["2025-01-06T09:00:00Z"],
            "end": ["2025-01-06T10:30:00Z"],
        })
        self.assertEqual(range_result["total"], 2)
        duration_result = server.trend_window(incidents, {
            "mode": ["duration"], "start": ["2025-01-06T10:00:00Z"],
            "amount": ["30"], "unit": ["minutes"],
        })
        self.assertEqual(duration_result["total"], 1)
        self.assertEqual(duration_result["trend"][0]["inconclusive"], 1)

    def test_overview_defaults_to_current_live_hour(self):
        incidents = [
            {"timestamp": "2026-11-24T00:45:00Z", "ai_verdict": "true_positive",
             "severity": "high", "workflow_status": "new", "host": "CLIENT1",
             "analyst_verdict": "unreviewed", "analysis_status": "complete",
             "rules": [], "id": "INC-1", "title": "최근 사건", "risk_score": 80,
             "updated_at": "", "assignee": "", "summary": "", "source": "Sigma",
             "alert_count": 1, "techniques": [], "dataset": "set01", "index": "idx"},
            {"timestamp": "2025-01-06T10:00:00Z", "ai_verdict": "true_positive",
             "severity": "high", "workflow_status": "new", "host": "CLIENT2",
             "analyst_verdict": "unreviewed", "analysis_status": "complete",
             "rules": [], "id": "INC-2", "title": "과거 사건", "risk_score": 80,
             "updated_at": "", "assignee": "", "summary": "", "source": "Sigma",
             "alert_count": 1, "techniques": [], "dataset": "set01", "index": "idx"},
        ]
        result = server.overview_window(
            incidents, {}, now=datetime(2026, 11, 24, 1, 30, tzinfo=timezone.utc)
        )
        self.assertEqual(result["mode"], "realtime")
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["recent"][0]["id"], "INC-1")


if __name__ == "__main__":
    unittest.main()
