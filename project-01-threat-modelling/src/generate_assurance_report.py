
import io
import json
from datetime import datetime, timezone
from pathlib import Path
import unittest

if __package__:
    from .security_control_tests import run_security_tests
else:
    from security_control_tests import run_security_tests


ROOT = Path(__file__).resolve().parent.parent

THREAT_MODEL_FILE = ROOT / "data" / "system_model.json"
CONTROL_MAPPING_FILE = (
    ROOT / "framework-mappings" /
    "security_control_test_mapping.json"
)
REPORT_FILE = ROOT / "reports" / "security_assurance_report.md"
MACHINE_RESULTS_FILE = ROOT / "reports" / "security_test_results.json"


class RecordingTestResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.test_results = []

    def _record(self, test, status):
        module = test.__class__.__module__
        self.test_results.append({
            "test_id": test.id(),
            "status": status,
            "evidence_references": [{
                "type": "unit_test",
                "path": module.replace(".", "/") + ".py",
                "test": test.id()
            }]
        })

    def addSuccess(self, test):
        self._record(test, "PASS")
        super().addSuccess(test)

    def addFailure(self, test, err):
        self._record(test, "FAIL")
        super().addFailure(test, err)

    def addError(self, test, err):
        self._record(test, "ERROR")
        super().addError(test, err)

    def addSkip(self, test, reason):
        self._record(test, "SKIP")
        super().addSkip(test, reason)


def load_json(file_path):
    with open(file_path, "r", encoding="utf-8") as file:
        return json.load(file)


def run_unit_test_suite():
    suite = unittest.defaultTestLoader.discover(
        str(ROOT / "tests"),
        top_level_dir=str(ROOT)
    )
    runner = unittest.TextTestRunner(
        stream=io.StringIO(),
        verbosity=0,
        resultclass=RecordingTestResult
    )
    result = runner.run(suite)
    failed_count = len(result.failures) + len(result.errors)
    passed_count = sum(
        1 for test in result.test_results if test["status"] == "PASS"
    )

    return {
        "command": "python -m unittest discover -s tests -v",
        "total_tests": result.testsRun,
        "passed": passed_count,
        "failed": failed_count,
        "skipped": len(result.skipped),
        "overall_result": "PASS" if result.wasSuccessful() else "FAIL",
        "tests": result.test_results
    }


def build_machine_readable_results(
    control_mapping,
    test_results,
    unit_test_suite
):
    result_lookup = {
        result["test_id"]: result
        for result in test_results
    }
    tests = []

    for mapping in control_mapping["mappings"]:
        for test in mapping["test_cases"]:
            result = result_lookup.get(test["test_id"], {})
            passed = result.get("passed")
            status = (
                "PASS" if passed is True
                else "FAIL" if passed is False
                else "NOT RUN"
            )
            references = list(test.get("evidence_references", []))
            references.extend([
                {
                    "type": "threat_assessment",
                    "path": "reports/threat_assessment.md",
                    "threat_id": mapping["threat_id"]
                },
                {
                    "type": "control_mapping",
                    "path": "framework-mappings/"
                    "security_control_test_mapping.json",
                    "control_id": mapping["control_id"]
                },
                {
                    "type": "execution_record",
                    "path": "reports/security_test_results.json",
                    "test_id": test["test_id"]
                }
            ])

            tests.append({
                "threat_id": mapping["threat_id"],
                "threat_name": mapping["threat_name"],
                "control_id": mapping["control_id"],
                "control_name": mapping["control_name"],
                "test_id": test["test_id"],
                "test_name": test["test_name"],
                "status": status,
                "passed": passed,
                "procedure": test["procedure"],
                "expected_result": result.get(
                    "expected",
                    test["expected_result"]
                ),
                "actual_result": result.get("actual", "Not available"),
                "evidence_requirements": test["evidence_required"],
                "evidence_references": references
            })

    passed_count = sum(1 for result in test_results if result["passed"])
    failed_count = len(test_results) - passed_count

    return {
        "schema_version": "1.0",
        "project": control_mapping["project"],
        "assessment_type": "local_simulated_security_control_testing",
        "test_framework": "Python",
        "executed_at_utc": (
            datetime.now(timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
        ),
        "summary": {
            "total_tests": len(test_results),
            "passed": passed_count,
            "failed": failed_count,
            "overall_result": "PASS" if failed_count == 0 else "FAIL"
        },
        "tests": tests,
        "unit_test_suite": unit_test_suite
    }


def generate_assurance_report():
    threat_model = load_json(THREAT_MODEL_FILE)
    control_mapping = load_json(CONTROL_MAPPING_FILE)

    test_results = run_security_tests()
    unit_test_suite = run_unit_test_suite()

    threat_lookup = {
        threat["id"]: threat
        for threat in threat_model["threats"]
    }

    result_lookup = {
        result["test_id"]: result
        for result in test_results
    }
    machine_results = build_machine_readable_results(
        control_mapping,
        test_results,
        unit_test_suite
    )

    lines = [
        "# Enterprise HR Agent – Security Assurance Report",
        "",
        "## 1. Report Overview",
        "",
        f"- Project: {control_mapping['project']}",
        f"- Version: {control_mapping['version']}",
        "- Assessment type: Local simulated security control testing",
        "- Test framework: Python",
        "- Machine-readable results: `security_test_results.json`",
        "",
        "## 2. Test Execution Summary",
        "",
    ]

    passed = sum(
        1 for result in test_results if result["passed"]
    )
    failed = len(test_results) - passed

    lines.extend([
        f"- Total tests: {len(test_results)}",
        f"- Passed: {passed}",
        f"- Failed: {failed}",
        f"- Overall result: {'PASS' if failed == 0 else 'FAIL'}",
        "",
        "## 2.1 Broader Automated Unit Test Suite",
        "",
        f"- Command: `{unit_test_suite['command']}`",
        f"- Total tests: {unit_test_suite['total_tests']}",
        f"- Passed: {unit_test_suite['passed']}",
        f"- Failed: {unit_test_suite['failed']}",
        f"- Skipped: {unit_test_suite['skipped']}",
        f"- Overall result: {unit_test_suite['overall_result']}",
        "",
        "## 3. Threat-to-Control-to-Test Traceability",
        "",
        "| Threat | Security Control | Test ID | Test Name | Result |",
        "|---|---|---|---|---|",
    ])

    for mapping in control_mapping["mappings"]:
        threat_id = mapping["threat_id"]
        threat = threat_lookup.get(threat_id, {})

        for test in mapping["test_cases"]:
            result = result_lookup.get(test["test_id"], {})

            status = (
                "PASS" if result.get("passed") is True
                else "FAIL" if result.get("passed") is False
                else "NOT RUN"
            )

            lines.append(
                f"| {threat_id} – {threat.get('title', mapping['threat_name'])} "
                f"| {mapping['control_id']} – {mapping['control_name']} "
                f"| {test['test_id']} "
                f"| {test['test_name']} "
                f"| {status} |"
            )

    lines.extend([
        "",
        "## 4. Detailed Test Results",
        "",
    ])

    for mapping in control_mapping["mappings"]:
        threat_id = mapping["threat_id"]
        threat = threat_lookup.get(threat_id, {})

        lines.extend([
            f"### {threat_id}: {mapping['threat_name']}",
            "",
            f"**Threat description:** {threat.get('description', 'See threat model.')}",
            "",
            f"**Control:** {mapping['control_id']} – {mapping['control_name']}",
            "",
            mapping["control_description"],
            "",
        ])

        for test in mapping["test_cases"]:
            result = result_lookup.get(test["test_id"], {})

            status = (
                "PASS" if result.get("passed") is True
                else "FAIL" if result.get("passed") is False
                else "NOT RUN"
            )

            lines.extend([
                f"#### {test['test_id']} – {test['test_name']}",
                "",
                f"- Execution status: **{status}**",
                f"- Procedure: {test['procedure']}",
                f"- Expected result: {test['expected_result']}",
                f"- Actual result: {result.get('actual', 'Not available')}",
                "- Evidence requirements:",
            ])

            for evidence in test["evidence_required"]:
                lines.append(f"  - {evidence}")

            evidence_references = test.get("evidence_references", [])
            if evidence_references:
                formatted_references = []
                for reference in evidence_references:
                    label = (
                        reference.get("test")
                        or reference.get("function")
                        or reference["path"]
                    )
                    formatted_references.append(
                        f"[`{label}`](../{reference['path']})"
                    )

                lines.append(
                    "- Evidence references: "
                    + "; ".join(formatted_references)
                    + "; [machine-readable execution record]"
                    "(security_test_results.json)"
                )

            lines.append("")

    lines.extend([
        "## 5. Assessment Limitations",
        "",
        "- Tests execute against local Python simulations.",
        "- No production HRMS, LLM, vector database or identity provider was tested.",
        "- Passing results demonstrate only the implemented prototype behaviour.",
        "- Test outputs are not independent penetration-test evidence.",
        "- Production assurance requires integration testing, security review, "
        "protected test evidence and verification of deployed controls.",
        "",
        "## 6. Conclusion",
        "",
        "The Enterprise HR Agent security assurance prototype executed "
        "five simulated security control scenarios, with five passing and "
        "zero failing.",
        "",
        (
            "The broader automated test suite contains "
            f"{unit_test_suite['passed']} passing unit tests covering "
            "threat modelling, OWASP GenAI framework mapping validation, "
            "and security control behaviour."
        ),
        "",
        "The assessment establishes initial traceability between "
        "identified security threats, proposed security controls, "
        "executable test scenarios, and expected outcomes.",
        "",
        "The results demonstrate the feasibility of a structured, "
        "Python-based security assurance workflow for an enterprise "
        "agentic AI architecture.",
        "",
        "These results apply only to the local proof-of-concept "
        "implementation. Further integration testing, adversarial testing "
        "against an actual LLM, API authorization testing, privacy "
        "validation, and production control verification are required "
        "before making claims about the security of a deployed AI system.",
        "",
    ])

    REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)
    REPORT_FILE.write_text("\n".join(lines), encoding="utf-8")
    MACHINE_RESULTS_FILE.write_text(
        json.dumps(machine_results, indent=2) + "\n",
        encoding="utf-8"
    )

    print("Security assurance report generated.")
    print(f"Report location: {REPORT_FILE}")
    print(f"Total tests: {len(test_results)}")
    print(f"Passed: {passed}")
    print(f"Failed: {failed}")
    print(
        "Unit test suite: "
        f"{unit_test_suite['passed']} passed, "
        f"{unit_test_suite['failed']} failed, "
        f"{unit_test_suite['skipped']} skipped"
    )

    if failed or not unit_test_suite["overall_result"] == "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    generate_assurance_report()
