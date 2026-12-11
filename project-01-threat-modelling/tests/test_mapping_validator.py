
import copy
import unittest
from pathlib import Path

from src.validate_mappings import (
    load_json,
    validate_owasp_mappings
)


class TestOWASPMappingValidator(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parent.parent

        cls.threat_model = load_json(
            root / "data" / "system_model.json"
        )

        cls.mapping_data = load_json(
            root / "framework-mappings" / "owasp_llm_mapping.json"
        )

    def test_valid_mapping(self):
        errors = validate_owasp_mappings(
            self.threat_model,
            copy.deepcopy(self.mapping_data)
        )
        self.assertEqual(errors, [])

    def test_invalid_owasp_id(self):
        mapping = copy.deepcopy(self.mapping_data)
        mapping["mappings"][0]["owasp_id"] = "LLM99:2026"

        errors = validate_owasp_mappings(
            self.threat_model, mapping
        )

        self.assertTrue(
            any("Unknown OWASP ID" in error for error in errors)
        )

    def test_category_mismatch(self):
        mapping = copy.deepcopy(self.mapping_data)
        mapping["mappings"][0]["category"] = "Excessive Agency"

        errors = validate_owasp_mappings(
            self.threat_model, mapping
        )

        self.assertTrue(
            any("Category does not match" in error for error in errors)
        )

    def test_missing_threat_mapping(self):
        mapping = copy.deepcopy(self.mapping_data)
        mapping["mappings"].pop()

        errors = validate_owasp_mappings(
            self.threat_model, mapping
        )

        self.assertTrue(
            any("Threats missing mappings" in error for error in errors)
        )

    def test_duplicate_threat_mapping(self):
        mapping = copy.deepcopy(self.mapping_data)
        mapping["mappings"].append(
            copy.deepcopy(mapping["mappings"][0])
        )

        errors = validate_owasp_mappings(
            self.threat_model, mapping
        )

        self.assertTrue(
            any("Duplicate primary threat mappings" in error
                for error in errors)
        )

    def test_missing_rationale(self):
        mapping = copy.deepcopy(self.mapping_data)
        mapping["mappings"][0]["rationale"] = ""

        errors = validate_owasp_mappings(
            self.threat_model, mapping
        )

        self.assertTrue(
            any("Missing mapping rationale" in error
                for error in errors)
        )

    def test_missing_security_controls(self):
        mapping = copy.deepcopy(self.mapping_data)
        mapping["mappings"][0]["security_controls"] = []

        errors = validate_owasp_mappings(
            self.threat_model, mapping
        )

        self.assertTrue(
            any("Security controls must be a non-empty list"
                in error for error in errors)
        )


if __name__ == "__main__":
    unittest.main()
