import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sigma_replay_detector import (DEFAULT_RULES, Rule, load_rules, make_alert, open_ledger,
                                   pending_alerts, save_alert, scan_siem,
                                   search_body, speed_replay, write_report)


class SigmaReplayDetectorTests(unittest.TestCase):
    def setUp(self):
        self.rule = Rule(Path('test.yml'), {
            'id': 'test-rule', 'title': 'Test rule', 'level': 'high',
            'logsource': {'product': 'windows'},
            'detection': {'selection': {'event.code': '600',
                                        'process.args.keyword': 'Invoke-WebRequest'},
                          'condition': 'selection'},
            'falsepositives': ['Authorized task'],
        }, 'event.code:600 AND process.args.keyword:Invoke\\-WebRequest',
            {'term': {'process.args.keyword': {
                'value': 'Invoke-WebRequest', 'case_insensitive': True}}})
        self.hit = {'_id': 'abc123', '_source': {
            '@timestamp': '2025-01-06T10:01:05.579Z',
            'host': {'name': 'CLIENT2.breach.local'},
            'event': {'code': 600}, 'winlog': {'channel': 'Windows PowerShell'},
            'message': 'PowerShell command',
            'process': {
                'command_line': 'Invoke-WebRequest', 'entity_id': 'one-process',
                'name': 'powershell.exe', 'executable': r'C:\Windows\powershell.exe',
                'parent': {'entity_id': 'parent-process', 'name': 'cmd.exe',
                           'executable': r'C:\Windows\cmd.exe'},
            },
        }}
        self.as_of = datetime(2025, 1, 6, 10, 2, tzinfo=timezone.utc)

    def test_alert_contains_real_document_and_rule(self):
        alert = make_alert(self.rule, self.hit, self.as_of)
        self.assertEqual(alert['event']['id'], 'abc123')
        self.assertEqual(alert['event']['index'], 'dedale-winlogbeat-6pc-5h-20250106')
        self.assertEqual(alert['as_of'], '2025-01-06T10:02:00.000Z')
        self.assertEqual(alert['scope'], {
            'window_start': '2025-01-06T09:00:00.000Z',
            'window_end': '2025-01-06T14:00:00.000Z',
        })
        self.assertEqual(alert['matched_on'], ['event.code', 'process.args.keyword'])
        self.assertEqual(alert['rule']['id'], 'test-rule')
        self.assertEqual(alert['event']['fields']['process.parent.entity_id'],
                         'parent-process')

    def test_same_process_is_one_alert_for_same_rule(self):
        first = make_alert(self.rule, self.hit, self.as_of)
        another = {'_id': 'different-doc', '_source': dict(self.hit['_source'])}
        second = make_alert(self.rule, another, self.as_of)
        self.assertEqual(first['alert_id'], second['alert_id'])

    def test_future_event_is_rejected(self):
        with self.assertRaises(ValueError):
            make_alert(self.rule, self.hit,
                       datetime(2025, 1, 6, 10, 1, tzinfo=timezone.utc))

    def test_search_is_bounded_to_interval(self):
        body = search_body(self.rule, datetime(2025, 1, 6, 10, tzinfo=timezone.utc),
                           self.as_of, size=3)
        self.assertEqual(body['query']['bool']['filter'][0]['range']['@timestamp'],
                         {'gte': '2025-01-06T10:00:00.000Z',
                          'lt': '2025-01-06T10:02:00.000Z'})
        self.assertEqual(body['query']['bool']['filter'][1], self.rule.query)

    def test_shipped_sigma_rules_ignore_case_for_exact_and_contains(self):
        rules = load_rules(DEFAULT_RULES)
        self.assertEqual(len(rules), 54)
        for rule in rules:
            self.assertIn('"case_insensitive": true', json.dumps(rule.query))

    def test_duplicate_alert_is_only_queued_once(self):
        alert = make_alert(self.rule, self.hit, self.as_of)
        with tempfile.TemporaryDirectory() as temp:
            conn = open_ledger(Path(temp) / 'ledger.sqlite')
            try:
                save_alert(conn, alert)
                save_alert(conn, alert)
                rows = pending_alerts(conn,
                                      datetime(2025, 1, 6, 10, 1, tzinfo=timezone.utc),
                                      self.as_of)
                self.assertEqual(len(rows), 1)
                conn.execute("UPDATE investigations SET status = 'done' WHERE alert_id = ?",
                             (alert['alert_id'],))
                conn.commit()
                self.assertEqual(pending_alerts(conn,
                                 datetime(2025, 1, 6, 10, 1, tzinfo=timezone.utc),
                                 self.as_of), [])
            finally:
                conn.close()

    def test_siem_mode_exports_original_log_without_llm(self):
        start = datetime(2025, 1, 6, 10, 1, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as temp:
            with patch('sigma_replay_detector.iter_matches', return_value=iter([self.hit])):
                summary = scan_siem([self.rule], start, self.as_of,
                                    self.as_of - start, 'ApiKey test', Path(temp))
            self.assertEqual(summary['raw_matching_logs'], 1)
            self.assertEqual(summary['grouped_alerts'], 1)
            self.assertEqual(summary['llm_calls'], 0)
            exported = json.loads(Path(summary['full_logs']).read_text(encoding='utf-8'))
            self.assertEqual(exported['siem_log'], self.hit['_source'])

    def test_report_contains_persisted_judgment(self):
        alert = make_alert(self.rule, self.hit, self.as_of)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            ledger = root / 'ledger.sqlite'
            connection = open_ledger(ledger)
            save_alert(connection, alert)
            connection.execute('UPDATE investigations SET status = ?, result_json = ? '
                               'WHERE alert_id = ?',
                               ('done', json.dumps({'verdict': 'true_positive',
                                                    'summary': '조사 완료', 'stages_used': 2,
                                                    'timeline': [{
                                                        'timestamp': '2025-01-06T10:01:05.579Z',
                                                        'event_code': '600',
                                                        'description': 'PowerShell 경고 발생'}],
                                                    'investigation': '원본 경고를 확인한 뒤 관련 프로세스를 조회했다.',
                                                    'evidence': ['근거 1'],
                                                    'limitations': ['한계 1'],
                                                    'recommendations': ['호스트를 격리한다.']}),
                                alert['alert_id']))
            connection.commit()
            connection.close()
            path, alerts, done = write_report(
                ledger, datetime(2025, 1, 6, 10, 1, tzinfo=timezone.utc),
                self.as_of, root)
            report = path.read_text(encoding='utf-8')
            self.assertEqual((alerts, done), (1, 1))
            self.assertEqual(path.name, '2025-01-06_10-01-05.html')
            self.assertIn('<title>alert 분석 보고서</title>', report)
            self.assertIn('1. 요약', report)
            self.assertIn('2. 분석 결과', report)
            self.assertIn('3. 대응 방안', report)
            self.assertIn('PowerShell 경고 발생', report)
            self.assertIn('근거 1', report)
            self.assertIn('분석 단계: 2 / 10', report)

    def test_speed_mode_calls_qwen_once_at_first_event_time(self):
        later = {'_id': 'second-doc', '_source': dict(self.hit['_source'])}
        later['_source']['@timestamp'] = '2025-01-06T10:01:06.000Z'
        start = datetime(2025, 1, 6, 10, 1, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as temp:
            ledger = Path(temp) / 'speed.sqlite'
            with patch('sigma_replay_detector.iter_matches',
                       return_value=iter([later, self.hit])):
                with patch('sigma_replay_detector.investigate_alert',
                           side_effect=lambda alert, _: {
                               'alert_id': alert['alert_id'], 'verdict': 'inconclusive',
                               'summary': '조사', 'evidence': [], 'limitations': [],
                               'stages_used': 1, 'stage_trace': [],
                           }) as investigate:
                    submitted, complete, raw, grouped = speed_replay(
                        [self.rule], start, self.as_of, 'ApiKey test', 'Basic test',
                        ledger, None)
            self.assertEqual((submitted, complete, raw, grouped), (1, True, 2, 1))
            self.assertEqual(investigate.call_count, 1)
            self.assertEqual(investigate.call_args.args[0]['as_of'],
                             '2025-01-06T10:01:05.579Z')

    def test_speed_mode_can_delay_investigation_for_followup_telemetry(self):
        start = datetime(2025, 1, 6, 10, 1, tzinfo=timezone.utc)
        end = datetime(2025, 1, 6, 10, 30, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as temp:
            ledger = Path(temp) / 'speed.sqlite'
            with patch('sigma_replay_detector.iter_matches',
                       return_value=iter([self.hit])):
                with patch('sigma_replay_detector.investigate_alert',
                           side_effect=lambda alert, _: {
                               'alert_id': alert['alert_id'], 'verdict': 'inconclusive',
                               'summary': '조사', 'evidence': [], 'limitations': [],
                               'stages_used': 1, 'stage_trace': [],
                           }) as investigate:
                    speed_replay(
                        [self.rule], start, end, 'ApiKey test', 'Basic test',
                        ledger, None, investigation_delay=timedelta(minutes=10))
            self.assertEqual(investigate.call_args.args[0]['as_of'],
                             '2025-01-06T10:11:05.579Z')

    def test_custom_experiment_scope_is_carried_to_qwen(self):
        start = datetime(2025, 1, 7, 8, tzinfo=timezone.utc)
        end = datetime(2025, 1, 7, 13, tzinfo=timezone.utc)
        hit = {'_id': 'custom-doc', '_source': dict(self.hit['_source'])}
        hit['_source']['@timestamp'] = '2025-01-07T08:23:26.508Z'
        alert = make_alert(self.rule, hit, datetime(2025, 1, 7, 9, tzinfo=timezone.utc),
                           'dedale-winlogbeat-final-set02', start, end)
        self.assertEqual(alert['event']['index'], 'dedale-winlogbeat-final-set02')
        self.assertEqual(alert['scope']['window_start'], '2025-01-07T08:00:00.000Z')
        self.assertEqual(alert['scope']['window_end'], '2025-01-07T13:00:00.000Z')


if __name__ == '__main__':
    unittest.main()
