import copy
import json
import os
import sys
import tempfile
import unittest
from argparse import Namespace
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import detection_bridge as bridge
import sigma_investigation as si
from sigma_replay_detector import report_html

REAL_RUN = Path(os.environ.get(
    'IRIS_TEST_BRIDGE_CANDIDATES',
    Path(__file__).resolve().parent / 'fixtures/bridge_candidates.jsonl'))
SIGMA_PATH = 'rules/windows/process_creation/proc_creation_win_browsers_remote_debugging.yml'


def ts(text):
    return datetime.fromisoformat(text.replace('Z', '+00:00')).timestamp()


def evidence(index, rid, when, *, chan='sysmon', eid=1, roles=('anchor',), stub=False, path=None):
    return {'host': 'client2.breach.local', 'chan': chan, 'eid': eid, 'rid': rid, 'ts': ts(when),
            'type': 'proc', 'event_label': f'Sysmon{eid}', 'guid': 'g-%d' % index, 'image': 'c:\\x.exe',
            'path': path, 'stub_no_event1': stub, 'roles': list(roles), 'rule_ids': ['R'],
            'bindings': [], 'evidence_index': index}


def candidate(cid='c1', *, sources=('V3',), evidences=None, detected='2025-01-06T10:04:00.000Z',
              incident='i1', review=True, sigma_rules=None):
    return {
        'schema_version': bridge.SCHEMA_VERSION, 'run_id': 'unit', 'candidate_id': cid,
        'incident_id': incident, 'split': 'DEV', 'host': 'client2.breach.local',
        'sources': list(sources), 'detected_at': detected,
        'as_of': bridge.iso(ts(detected) - 0.001),
        'time_range_utc': {'start': '2025-01-06T10:01:00.000Z', 'end': '2025-01-06T10:03:00.000Z'},
        'rule_ids': {'v3': ['V3-X'] if 'V3' in sources else [], 'sigma': [r['id'] for r in sigma_rules or []]},
        'sigma_rules': sigma_rules or [], 'attack_techniques': ['T1105'],
        'units': [{'rule_id': 'V3-X', 'title_ko': '다운로드 후 실행', 'status': 'MATCH',
                   'success_evidence': 'UNKNOWN', 'missing_evidence': [],
                   'first_detected_at': detected}] if 'V3' in sources else [],
        'evidence': evidences if evidences is not None else [
            evidence(1, 100, '2025-01-06T10:01:08.786Z', chan='ps_op', eid=4104),
            evidence(2, None, '2025-01-06T10:01:13.986Z', roles=('join',), stub=True),
            evidence(3, 101, '2025-01-06T10:01:13.986Z', eid=11, roles=('corroboration',))],
        'uncertainty': {'join_quality': 'PID_TIME_RECOVERED_NO_EVENT1', 'finalization': 'FINAL',
                        'host_telemetry_absent': [], 'stub_processes': True},
        'requires_llm_review': review, 'ground_truth_used': False, 'test_accessed': False,
    }


class FakeES:
    def __init__(self, records, duplicates=()):
        self.docs = {}
        for rid, (when, chan, code, message) in records.items():
            copies = 2 if rid in duplicates else 1
            for n in range(copies):
                doc_id = f'doc-{rid}-{n}'
                self.docs[doc_id] = {'_id': doc_id, '_source': {
                    '@timestamp': when, 'host': {'name': 'CLIENT2.breach.local'},
                    'winlog': {'channel': chan, 'record_id': rid}, 'event': {'code': code},
                    'message': message, 'process': {'command_line': message}}}
        self.queries = []

    def __call__(self, query, authorization, index):
        self.queries.append(query)
        assert index == si.INDEX
        if 'ids' in query['query']:
            wanted = query['query']['ids']['values']
            return {'hits': {'hits': [self.docs[i] for i in wanted if i in self.docs]}}
        rid = query['query']['bool']['filter'][1]['term']['winlog.record_id']
        return {'hits': {'hits': [d for d in self.docs.values()
                                  if d['_source']['winlog']['record_id'] == rid]}}


def default_es(**kwargs):
    return FakeES({
        100: ('2025-01-06T10:01:08.786Z', 'Microsoft-Windows-PowerShell/Operational', 4104,
              "Invoke-WebRequest -Uri 'http://172.19.1.1/a.zip' <script>alert(1)</script>"),
        101: ('2025-01-06T10:01:13.986Z', 'Microsoft-Windows-Sysmon/Operational', 11, 'file created'),
    }, **kwargs)


def args_for(tmp, path, mode='mock', **extra):
    return Namespace(candidates=str(path), run_dir=str(Path(tmp) / 'run'), mode=mode,
                     max_llm=extra.get('max_llm', 5), max_attempts=extra.get('max_attempts', 2),
                     only_candidate=None, sources=None, start=None, end=None, api_url='unused',
                     suppressions=extra.get('suppressions'))


def write_candidates(tmp, items):
    path = Path(tmp) / 'cands' / 'candidates.jsonl'
    path.parent.mkdir()
    path.write_text(''.join(json.dumps(c) + '\n' for c in items), encoding='utf-8')
    return path


def fake_investigator(calls):
    def investigate(alert):
        calls.append(alert['alert_id'])
        return {'alert_id': alert['alert_id'], 'verdict': 'inconclusive', 'summary': '<b>x</b>',
                'timeline': [], 'evidence': [], 'limitations': [], 'recommendations': [],
                'stages_used': 1, 'stop_reason': 'sufficient_evidence'}
    return investigate


class BridgeTests(unittest.TestCase):
    # 기존 Sigma 경보 형식 확인
    # LLM 조사 제외 정책 확인
    def _ff(self, command=None, parent=r'C:\Python37\geckodriver.exe', sources=('SIGMA',), v3=()):
        command = command or (r'"C:\Program Files (x86)\Mozilla Firefox\firefox.exe" --marionette '
                              r'--remote-debugging-port 60943 --remote-allow-hosts localhost -no-remote '
                              r'-profile C:\Users\client29\AppData\Local\Temp\rust_mozprofilezmYnp8')
        message = ('Process Create:\nImage: C:\\Program Files (x86)\\Mozilla Firefox\\firefox.exe\n'
                   f'CommandLine: {command}\nParentImage: {parent}\n')
        cand = {'sources': list(sources), 'evidence': [{}],
                'rule_ids': {'sigma': ['b3d34dc5-2efd-4ae3-845f-8ec14921f449'], 'v3': list(v3)}}
        alert = {'event': {'fields': {'event.code': '1', 'message': message}}}
        return cand, alert, {'counts': {'RESOLVED_UNIQUE': 1}}

    def test_suppression_matches_only_exact_selenium_firefox(self):
        policy = bridge.load_suppressions(Path(bridge.__file__).with_name('bridge_suppressions_dev.json'))
        self.assertEqual(bridge.suppression_match(*self._ff(), policy), 'DEV-FIREFOX-SELENIUM-MARIONETTE-1')
        self.assertIsNone(bridge.suppression_match(*self._ff(parent=r'C:\Windows\System32\cmd.exe'), policy))
        self.assertIsNone(bridge.suppression_match(*self._ff(sources=('SIGMA', 'V3'), v3=['X']), policy))
        extra = (r'"C:\Program Files (x86)\Mozilla Firefox\firefox.exe" --marionette '
                 r'--remote-debugging-port 60943 --remote-allow-hosts 0.0.0.0 -no-remote '
                 r'-profile C:\Users\client29\AppData\Local\Temp\rust_mozprofilezmYnp8')
        self.assertIsNone(bridge.suppression_match(*self._ff(command=extra), policy))
        self.assertIsNone(bridge.suppression_match(*self._ff(command=extra.replace('0.0.0.0', 'localhost') + ' -url http://x'), policy))
        self.assertIsNone(bridge.suppression_match(*self._ff(), None))

    def test_sigma_only_candidate_keeps_legacy_sigma_rule_shape(self):
        sigma = [{'id': 'b3d34dc5-2efd-4ae3-845f-8ec14921f449', 'title': 'Browser Started with Remote Debugging',
                  'level': 'medium', 'path': SIGMA_PATH}]
        cand = candidate(sources=('SIGMA',), sigma_rules=sigma,
                         evidences=[evidence(1, 100, '2025-01-06T10:01:08.786Z', chan='ps_op', eid=4104,
                                             roles=('sigma_match',))])
        alert, record = bridge.build_alert(cand, None, {}, default_es())
        if bridge.sigma_rule_metadata(sigma[0]) is None:
            self.assertTrue(alert['rule']['id'].startswith('bridge:'))
        else:
            self.assertEqual(alert['rule']['id'], sigma[0]['id'])
        self.assertIn('condition', alert['rule']['detection'])
        self.assertIn('bridge_candidate', alert['rule']['detection'])
        self.assertEqual(set(alert['rule']) >= {'id', 'title', 'logsource', 'detection', 'level'}, True)
        si.validate_alert(alert)
        self.assertNotIn('v3.evidence', alert['event']['fields'])

    # V3 단독 후보 전달 확인
    def test_v3_only_candidate_keeps_origin_event_and_evidence(self):
        alert, record = bridge.build_alert(candidate(), None, {}, default_es())
        self.assertEqual(alert['event']['fields']['event.code'], '4104')
        self.assertEqual(alert['event']['id'], 'doc-100-0')
        states = [e['resolution'] for e in alert['event']['fields']['v3.evidence']]
        self.assertEqual(states, ['RESOLVED_UNIQUE', 'NO_RAW_EVENT_STUB', 'RESOLVED_UNIQUE'])
        self.assertEqual(alert['event']['fields']['v3.evidence'][1]['event_type'], 'process_stub_no_event1')
        self.assertNotIn('sigma', alert['rule']['id'].lower().split(':')[0])

    @unittest.skipUnless(REAL_RUN.is_file(), 'real DEV prefix-replay run not present')
    def test_real_v3_candidate_spans_minute_boundaries(self):
        # 이전 시점 증거 유지 확인
        with REAL_RUN.open(encoding='utf-8') as source:
            rows = [json.loads(line) for line in source]
        v3 = [c for c in rows if c['sources'] == ['V3'] and c['host'] == 'client2.breach.local']
        latest = v3[-1]
        minutes = {int(e['ts'] // 60) for e in latest['evidence']}
        self.assertGreaterEqual(len(minutes), 3)
        self.assertTrue(all(e['ts'] < ts(latest['detected_at']) for e in latest['evidence']))
        self.assertEqual(latest['supersedes'], v3[0]['candidate_id'])
        first_keys = {(e['chan'], e['rid']) for e in v3[0]['evidence']}
        self.assertTrue(first_keys <= {(e['chan'], e['rid']) for e in latest['evidence']})

    # 중복 조사 방지 확인
    def test_duplicate_candidates_reuse_one_model_call(self):
        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            same = candidate('c1')
            twin = copy.deepcopy(same)
            twin['candidate_id'] = 'c1b'  # 동일 증거의 다른 사건
            twin['incident_id'] = 'i1b'
            path = write_candidates(tmp, [same, same, twin])
            summary = bridge.run(args_for(tmp, path), search=default_es(),
                                 investigator=fake_investigator(calls))
            self.assertEqual(calls, ['bridge-c1'])
            self.assertEqual(summary['stats']['duplicate_ignored'], 1)
            self.assertEqual(summary['status_counts'], {'done': 1, 'reused': 1})

    def test_reuse_key_changes_with_as_of_model_and_prompt(self):
        alert, _ = bridge.build_alert(candidate(), None, {}, default_es())
        base = bridge.reuse_key(alert, bridge.investigation_config('real'))
        later = copy.deepcopy(alert)
        later['as_of'] = '2025-01-06T10:05:59.999Z'
        other_model = dict(bridge.investigation_config('real'), model='other')
        other_prompt = dict(bridge.investigation_config('real'), prompt_sha256='x')
        keys = {base, bridge.reuse_key(later, bridge.investigation_config('real')),
                bridge.reuse_key(alert, other_model), bridge.reuse_key(alert, other_prompt),
                bridge.reuse_key(alert, bridge.investigation_config('mock'))}
        self.assertEqual(len(keys), 5)

    # 증거 연결 실패 표시 확인
    def test_not_found_and_ambiguous_are_explicit(self):
        es = default_es(duplicates={101})
        cand = candidate(evidences=[evidence(1, 100, '2025-01-06T10:01:08.786Z', chan='ps_op', eid=4104),
                                    evidence(2, 101, '2025-01-06T10:01:13.986Z', eid=11),
                                    evidence(3, 999, '2025-01-06T10:02:00.000Z')])
        alert, record = bridge.build_alert(cand, None, {}, es)
        states = [e['state'] for e in record['evidence']]
        self.assertEqual(states, ['RESOLVED_UNIQUE', 'AMBIGUOUS_MULTIPLE', 'NOT_FOUND'])
        self.assertEqual(len(record['evidence'][1]['documents']), 2)
        views = alert['event']['fields']['v3.evidence']
        self.assertNotIn('document_id', views[1])
        self.assertNotIn('document_id', views[2])
        self.assertEqual(alert['event']['fields']['v3.unresolved_evidence_count'], 2)

    def test_fully_unresolved_candidate_is_not_dispatched(self):
        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            cand = candidate(evidences=[evidence(1, 999, '2025-01-06T10:02:00.000Z')])
            path = write_candidates(tmp, [cand])
            summary = bridge.run(args_for(tmp, path), search=default_es(),
                                 investigator=fake_investigator(calls))
            self.assertEqual(calls, [])
            self.assertEqual(summary['status_counts'], {'unresolved': 1})

    def test_wrong_channel_same_record_is_not_matched(self):
        es = default_es()
        cand = candidate(evidences=[evidence(1, 100, '2025-01-06T10:01:08.786Z', chan='sysmon', eid=1)])
        _, record = bridge.build_alert(cand, None, {}, es)
        self.assertEqual(record['evidence'][0]['state'], 'NOT_FOUND')

    # 미래 이벤트 차단 확인
    def test_future_evidence_rejected_and_mcp_clamped_to_as_of(self):
        cand = candidate(evidences=[evidence(1, 100, '2025-01-06T10:05:00.000Z')])
        with self.assertRaises(ValueError):
            bridge.build_alert(cand, None, {}, default_es())
        alert, _ = bridge.build_alert(candidate(), None, {}, default_es())
        guarded = si.search_logs_arguments({'start': '2025-01-06T10:00:00Z', 'end': '2025-01-06T13:00:00Z'},
                                           alert)
        rng = guarded['query_body']['query']['bool']['filter'][0]['range']['@timestamp']
        self.assertEqual(rng['lte'], '2025-01-06T10:03:59.999000Z')
        for call in si.bootstrap_calls(alert, si.utc_time(alert['as_of'], 'as_of')):
            body = si.search_logs_arguments(call['function']['arguments'], alert)['query_body']
            inner = body['query']['bool']['filter'][0]['range']['@timestamp']['lte']
            self.assertLessEqual(inner, '2025-01-06T10:03:59.999000Z')

    # 보고서 증거 ID 연결 확인
    def test_detector_documents_are_selected_as_observed_events(self):
        alert, _ = bridge.build_alert(candidate(), None, {}, default_es())
        observed = {}
        for i in range(10):  # 우선순위가 높은 잡음 이벤트
            observed[('n', i)] = {'document_id': f'noise-{i}', 'timestamp': f'2025-01-06T10:02:0{i}Z',
                                  'host': 'CLIENT2.breach.local', 'event_code': '1'}
        observed['a'] = {'document_id': 'doc-100-0', 'timestamp': '2025-01-06T10:01:08.786Z',
                         'host': 'CLIENT2.breach.local', 'event_code': '4104'}
        observed['b'] = {'document_id': 'doc-101-0', 'timestamp': '2025-01-06T10:01:13.986Z',
                         'host': 'CLIENT2.breach.local', 'event_code': '11'}
        chosen = {e['document_id'] for e in si.select_observed_events(observed, alert)}
        self.assertTrue({'doc-100-0', 'doc-101-0'} <= chosen)

    def test_report_evidence_events_map_to_detector_documents(self):
        alert, _ = bridge.build_alert(candidate(), None, {}, default_es())
        result = {'evidence_events': [
            {'event_index': 1, 'timestamp': '2025-01-06T10:01:08.786Z', 'host': 'CLIENT2.breach.local',
             'event_code': '4104'},
            {'event_index': 2, 'timestamp': '2025-01-06T10:01:13.986Z', 'host': 'CLIENT2.breach.local',
             'event_code': '11'},
            {'event_index': 3, 'timestamp': '2025-01-06T10:02:00.000Z', 'host': 'CLIENT2.breach.local',
             'event_code': '1'}],
            'stage_trace': [{'model_usage': {'analysis': {'prompt_eval_count': 4096, 'num_ctx': 4096}}}]}
        bridge.annotate_result(result, alert)
        states = [e['detector_mapping']['state'] for e in result['evidence_events']]
        self.assertEqual(states, ['MATCHED_DETECTOR_EVIDENCE', 'MATCHED_DETECTOR_EVIDENCE', 'MODEL_QUERY_ONLY'])
        self.assertEqual(result['evidence_events'][1]['detector_mapping']['document_id'], 'doc-101-0')
        self.assertTrue(result['bridge_audit']['context_possibly_truncated'])

    # HTML 이스케이프 확인
    def test_report_escapes_and_keeps_format(self):
        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            path = write_candidates(tmp, [candidate()])
            summary = bridge.run(args_for(tmp, path), search=default_es(),
                                 investigator=fake_investigator(calls))
            page = Path(summary['reports'][0]).read_text(encoding='utf-8')
        self.assertNotIn('<script>alert(1)</script>', page)
        self.assertNotIn('<b>x</b>', page)
        self.assertIn('&lt;b&gt;x&lt;/b&gt;', page)
        for heading in ('1. 요약', '2. 분석 결과', '3. 대응 방안', '4. 탐지 후보와 원본 대응'):
            self.assertIn(heading, page)
        self.assertIn('[MOCK', page)

    def test_code_fallback_timeline_is_marked(self):
        alert, _ = bridge.build_alert(candidate(), None, {}, default_es())
        row = {
            'candidate_id': 'c1', 'incident_id': 'i1', 'version': 1,
            'supersedes': None, 'detected_at': '2025-01-06T10:01:09Z',
            'as_of': '2025-01-06T10:01:08Z', 'result_origin': 'model',
            'result_json': json.dumps({'evidence_events': []}),
        }
        self.assertIn('코드 보완', bridge.bridge_section(alert, row, {'evidence': []}))

    # 시험 데이터와 정답지 차단 확인
    def test_test_split_and_ground_truth_inputs_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = candidate()
            bad['split'] = 'TEST'
            with self.assertRaises(bridge.RefusedInput):
                bridge.read_candidates(write_candidates(tmp, [bad]))
        with tempfile.TemporaryDirectory() as tmp:
            bad = candidate()
            bad['ground_truth_used'] = True
            with self.assertRaises(bridge.RefusedInput):
                bridge.read_candidates(write_candidates(tmp, [bad]))
        for path in ('/x/2025-01-08/candidates.jsonl', '/x/TEST/candidates.jsonl',
                     '/x/ground_truth/c.jsonl', '/x/labels_mixed.jsonl'):
            with self.assertRaises(bridge.RefusedInput):
                bridge.guard_path(Path(path))

    # 재시도와 호출 한도 확인
    def test_failed_investigation_is_retried_then_marked_failed(self):
        attempts = []

        def broken(alert):
            attempts.append(alert['alert_id'])
            raise RuntimeError('model down')
        with tempfile.TemporaryDirectory() as tmp:
            first = candidate('c1', detected='2025-01-06T10:04:00.000Z')
            other = candidate('c2', incident='i2', detected='2025-01-06T10:05:00.000Z')
            path = write_candidates(tmp, [first, other])
            summary = bridge.run(args_for(tmp, path, max_llm=10), search=default_es(), investigator=broken)
        self.assertEqual(attempts, ['bridge-c1', 'bridge-c1', 'bridge-c2'])
        self.assertEqual(summary['status_counts'], {'failed': 1, 'error': 1})

    def test_budget_leaves_rest_pending_and_new_version_supersedes(self):
        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            v1 = candidate('c1', detected='2025-01-06T10:04:00.000Z')
            v2 = candidate('c2', detected='2025-01-06T10:05:00.000Z')  # 동일 사건의 다음 시점
            v2['supersedes'] = 'c1'
            other = candidate('c3', incident='i3', detected='2025-01-06T10:05:00.000Z',
                              evidences=[evidence(1, 101, '2025-01-06T10:01:13.986Z', eid=11)])
            path = write_candidates(tmp, [v1, v2, other])
            summary = bridge.run(args_for(tmp, path, max_llm=2), search=default_es(),
                                 investigator=fake_investigator(calls))
        self.assertEqual(calls, ['bridge-c1', 'bridge-c2'])  # 변경 시점 재조사
        self.assertEqual(summary['status_counts'], {'done': 2, 'pending': 1})

    def test_unknown_only_candidate_is_recorded_not_queued(self):
        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            path = write_candidates(tmp, [candidate(review=False)])
            summary = bridge.run(args_for(tmp, path), search=default_es(),
                                 investigator=fake_investigator(calls))
        self.assertEqual(calls, [])
        self.assertEqual(summary['status_counts'], {'not_queued_unknown_only': 1})


if __name__ == '__main__':
    unittest.main()
