#!/usr/bin/env python3
import json
import importlib.util
import os
import sys
import unittest
from pathlib import Path

import yaml


SETUP = Path(__file__).resolve().parents[1]
RULES = Path(os.environ.get("SIGMA_RULES_DIR", SETUP / "sigma_seed_rules"))
DETECTOR_PATH = Path(os.environ.get("SIGMA_DETECTOR_PATH",
                                    SETUP / "sigma_replay_detector.py"))
sys.path.insert(0, str(DETECTOR_PATH.parent))
spec = importlib.util.spec_from_file_location("sigma_replay_detector_under_test", DETECTOR_PATH)
detector = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = detector
spec.loader.exec_module(detector)
if not RULES.is_dir() and detector.DEFAULT_RULES.is_dir():
    RULES = detector.DEFAULT_RULES


class SigmaSeedRuleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.paths = sorted(RULES.glob("*.yml")) + sorted(RULES.glob("*.yaml"))
        cls.documents = [(path, yaml.safe_load(path.read_text(encoding="utf-8")))
                         for path in cls.paths]

    def test_expected_rule_count_and_unique_ids(self):
        self.assertEqual(len(self.paths), 54)
        ids = [str(document["id"]) for _, document in self.documents]
        self.assertEqual(len(ids), len(set(ids)))

    def test_all_rules_compile_with_case_insensitive_backend(self):
        compiled = detector.load_rules(RULES)
        self.assertEqual(len(compiled), 54)
        for rule in compiled:
            encoded = json.dumps(rule.query)
            self.assertIn('"case_insensitive": true', encoded)

    def test_required_metadata_and_single_event_form(self):
        required = {"title", "id", "status", "description", "references", "author",
                    "date", "tags", "logsource", "detection", "falsepositives", "level"}
        for path, document in self.documents:
            with self.subTest(path=path.name):
                self.assertFalse(required - set(document))
                self.assertNotIn("correlation", document)
                self.assertNotIn("timeframe", document.get("detection", {}))
                self.assertIn("condition", document["detection"])

    def test_no_dedale_specific_ioc_or_host(self):
        banned = ("client1", "client2", "bank-of-nuthington", "172.19.",
                  "svcmon.exe", "dedale", "breach.local")
        for path in self.paths:
            text = path.read_text(encoding="utf-8").casefold()
            with self.subTest(path=path.name):
                for token in banned:
                    self.assertNotIn(token, text)

    def test_yaml_uses_canonical_sigma_fields_not_ecs_fields(self):
        banned_fragments = ("process.executable", "process.command_line", "event.code",
                            "host.name", "winlog.event_data")
        for path in self.paths:
            text = path.read_text(encoding="utf-8").casefold()
            with self.subTest(path=path.name):
                for fragment in banned_fragments:
                    self.assertNotIn(fragment, text)

    def test_windows_paths_are_escaped_for_elasticsearch_wildcards(self):
        rules = {rule.path.name: rule for rule in detector.load_rules(RULES)}
        query = json.dumps(
            rules["win_seed_system_process_name_unexpected_path.yml"].query,
            ensure_ascii=False,
        )
        # JSON 역슬래시 이스케이프 확인
        self.assertIn("\\\\\\\\Windows\\\\\\\\System32", query)

    def test_long_command_lines_have_text_fallback(self):
        rules = {rule.path.name: rule for rule in detector.load_rules(RULES)}
        query = json.dumps(rules["win_seed_powershell_network_download.yml"].query)
        self.assertIn("match_phrase", query)
        self.assertIn("process.command_line", query)


if __name__ == "__main__":
    unittest.main()
