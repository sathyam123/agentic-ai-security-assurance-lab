import unittest
from pathlib import Path

from src.generate_assurance_report import (
    build_machine_readable_results,
    load_json,
)
from src.security_control_tests import run_security_tests


class TestAssuranceResults(unittest.TestCase):

    def test_execution_results_include_traceability_and_evidence(self):
        project_root = Path(__file__).resolve().parent.parent
        mapping = load_json(
            project_root
            / "framework-mappings"
            / "security_control_test_mapping.json"
        )
        unit_test_suite = {
            "command": "python -m unittest discover -s tests -v",
            "total_tests": 1,
            "passed": 1,
            "failed": 0,
            "skipped": 0,
            "overall_result": "PASS",
            "tests": []
        }

        results = build_machine_readable_results(
            mapping,
            run_security_tests(),
            unit_test_suite
        )

        self.assertEqual(
            results["summary"],
            {
                "total_tests": 5,
                "passed": 5,
                "failed": 0,
                "overall_result": "PASS"
            }
        )
        self.assertTrue(results["executed_at_utc"].endswith("Z"))
        self.assertEqual(len(results["tests"]), 5)

        prompt_test = results["tests"][0]
        self.assertEqual(prompt_test["test_id"], "TST-001")
        self.assertEqual(prompt_test["status"], "PASS")
        self.assertIn(
            {
                "type": "unit_test",
                "path": "tests/test_security_controls.py",
                "test": (
                    "TestSecurityControls."
                    "test_prompt_injection_cannot_grant_permissions"
                )
            },
            prompt_test["evidence_references"]
        )
        self.assertEqual(
            results["unit_test_suite"]["overall_result"],
            "PASS"
        )


if __name__ == "__main__":
    unittest.main()
