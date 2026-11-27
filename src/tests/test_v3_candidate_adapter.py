import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import sigma_investigation as harness
from v3_candidate_adapter import (build_v3_alert, channel_matches,
                                  evidence_search_body, load_v3_alerts,
                                  parse_event_ref)


def candidate():
    return {
        'schema_version': '1.0',
        'candidate_id': 'a74a092157243135c4db',
        'split': 'DEV',
        'host_id': 'host-281855338a93',
        'time_range_utc': {
            'start': '2025-01-06T10:01:08.786Z',
            'end': '2025-01-06T10:03:44.504Z',
        },
        'rule_ids': ['V3-ATT-EXEC-PS-SCRIPT', 'V3-ATT-TRANSFER-TOOL-DROP'],
        'attack_techniques': ['T1059.001', 'T1105'],
        'unit_statuses': ['MATCH'],
        'behavior_summary': 'PowerShell 스크립트 실행 | 다운로드 후 실행',
        'execution_success': 'NOT_DEFINED_FOR_RULE',
        'missing_telemetry': [],
        'join_quality': 'PID_TIME_RECOVERED_NO_EVENT1',
        'requires_llm_review': True,
        'analysis_status': 'PENDING_LLM_REVIEW',
        'observed_evidence': [
            {'event_ref': 'host-281855338a93/ps_op/12656',
             'timestamp': '2025-01-06T10:01:08.786Z', 'event_type': 'PowerShell4104',
             'role': 'anchor', 'rule_id': 'V3-ATT-EXEC-PS-SCRIPT'},
            {'event_ref': 'host-281855338a93/sysmon/3298994',
             'timestamp': '2025-01-06T10:03:44.504Z', 'event_type': 'Sysmon1',
             'role': 'anchor', 'rule_id': 'V3-ATT-TRANSFER-TOOL-DROP'},
        ],
    }


def hit(document_id, timestamp, record_id, channel, code):
    return {'_id': document_id, '_source': {
        '@timestamp': timestamp,
        'host': {'name': 'CLIENT2.breach.local'},
        'event': {'code': code},
        'winlog': {'channel': channel, 'record_id': record_id},
        'message': 'observed event',
        'process': {'entity_id': 'process-guid', 'command_line': 'example command'},
    }}


class V3CandidateAdapterTests(unittest.TestCase):
    def test_event_ref_and_channel_mapping(self):
        self.assertEqual(parse_event_ref('host-1/sysmon/123'), ('host-1', 'sysmon', 123))
        self.assertIsNone(parse_event_ref('host-1/sysmon/SYNTHETIC_ACTOR_OR_STUB'))
        self.assertTrue(channel_matches('sysmon', 'Microsoft-Windows-Sysmon/Operational'))
        self.assertTrue(channel_matches('ps_op', 'Microsoft-Windows-PowerShell/Operational'))
        self.assertFalse(channel_matches('ps_op', 'Windows PowerShell'))

    def test_evidence_query_uses_record_id_and_tight_time_window(self):
        item = candidate()['observed_evidence'][1]
        body = evidence_search_body(item)
        filters = body['query']['bool']['filter']
        self.assertEqual(body['size'], 50)
        self.assertEqual(filters[1]['bool']['should'][0],
                         {'term': {'winlog.record_id': 3298994}})
        self.assertEqual(filters[1]['bool']['minimum_should_match'], 1)

    @patch('v3_candidate_adapter.resolve_evidence')
    def test_candidate_becomes_existing_alert_schema(self, resolve):
        resolve.side_effect = [
            hit('doc-ps', '2025-01-06T10:01:08.786Z', 12656,
                'Microsoft-Windows-PowerShell/Operational', 4104),
            hit('doc-exe', '2025-01-06T10:03:44.504Z', 3298994,
                'Microsoft-Windows-Sysmon/Operational', 1),
        ]
        alert, record = build_v3_alert(
            candidate(), {'host-281855338a93': 'client2.breach.local'}, 'ApiKey test')
        self.assertEqual(alert['alert_id'], 'v3-a74a092157243135c4db')
        self.assertEqual(alert['event']['id'], 'doc-exe')
        self.assertEqual(alert['event']['host'], 'CLIENT2.breach.local')
        self.assertEqual(alert['as_of'], '2025-01-06T10:03:44.504Z')
        self.assertEqual(alert['event']['fields']['v3.rule_ids'],
                         candidate()['rule_ids'])
        self.assertEqual(len(alert['event']['fields']['v3.evidence']), 2)
        self.assertEqual(record['resolved_evidence'], 2)
        harness.validate_alert(alert)

    @patch('v3_candidate_adapter.resolve_evidence')
    def test_load_filters_to_reviewable_dev_candidates(self, resolve):
        resolve.side_effect = [
            hit('doc-ps', '2025-01-06T10:01:08.786Z', 12656,
                'Microsoft-Windows-PowerShell/Operational', 4104),
            hit('doc-exe', '2025-01-06T10:03:44.504Z', 3298994,
                'Microsoft-Windows-Sysmon/Operational', 1),
        ]
        skipped = dict(candidate(), candidate_id='skip', requires_llm_review=False)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'candidates.jsonl'
            source.write_text('\n'.join(json.dumps(item, ensure_ascii=False)
                                        for item in (candidate(), skipped)), encoding='utf-8')
            mapping = root / 'mapping.json'
            mapping.write_text(json.dumps({
                'host-281855338a93': 'client2.breach.local'}), encoding='utf-8')
            alerts, records, stats = load_v3_alerts(
                source, mapping, 'ApiKey test', harness.WINDOW_START, harness.WINDOW_END)
        self.assertEqual((len(alerts), len(records)), (1, 1))
        self.assertEqual(stats, {'candidate_lines': 2,
                                 'reviewable_dev_candidates': 1,
                                 'resolved_alerts': 1})

    def test_v3_evidence_documents_are_bootstrapped(self):
        item = {
            'alert_id': 'v3-test', 'as_of': '2025-01-06T10:03:44.504Z',
            'rule': {'id': 'v3-test', 'title': 'V3 test',
                     'detection': {'v3': {}, 'condition': 'v3'}},
            'event': {'index': harness.INDEX, 'id': 'doc-exe',
                      'timestamp': '2025-01-06T10:03:44.504Z',
                      'host': 'CLIENT2.breach.local',
                      'fields': {'message': 'event', 'v3.evidence': [
                          {'document_id': 'doc-ps',
                           'timestamp': '2025-01-06T10:01:08.786Z'},
                          {'document_id': 'doc-exe',
                           'timestamp': '2025-01-06T10:03:44.504Z'},
                      ]}},
            'matched_on': ['v3.rule_ids'],
        }
        compact = harness.compact_alert(item)
        self.assertEqual(len(compact['event']['fields']['v3.evidence']), 2)
        calls = harness.bootstrap_calls(item, harness.utc_time(item['as_of'], 'as_of'))
        ids = [call['function']['arguments'].get('document_id') for call in calls
               if call['function']['arguments'].get('document_id')]
        self.assertEqual(ids, ['doc-exe', 'doc-ps'])


if __name__ == '__main__':
    unittest.main()
