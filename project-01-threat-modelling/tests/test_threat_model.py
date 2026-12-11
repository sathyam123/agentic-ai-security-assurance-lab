import unittest

from src.threat_model import (
    calculate_risk,
    load_system_model,
    validate_threats,
    generate_report
)


class TestThreatModelling(unittest.TestCase):

    def test_critical_risk(self):
        score, severity = calculate_risk(4, 5)
        self.assertEqual(score, 20)
        self.assertEqual(severity, "Critical")

    def test_high_risk(self):
        score, severity = calculate_risk(3, 5)
        self.assertEqual(score, 15)
        self.assertEqual(severity, "High")

    def test_medium_risk(self):
        score, severity = calculate_risk(2, 4)
        self.assertEqual(score, 8)
        self.assertEqual(severity, "Medium")

    def test_invalid_likelihood(self):
        with self.assertRaises(ValueError):
            calculate_risk(6, 5)

    def test_invalid_impact(self):
        with self.assertRaises(ValueError):
            calculate_risk(3, 0)

    def test_system_model_loading(self):
        model = load_system_model("data/system_model.json")
        self.assertEqual(model["project"], "Enterprise HR Agent")

    def test_threat_validation(self):
        model = load_system_model("data/system_model.json")
        self.assertTrue(validate_threats(model))

    def test_report_generation(self):
        model = load_system_model("data/system_model.json")
        report = generate_report(model)
        self.assertIn("Threat Modelling Report", report)
        self.assertIn("Prompt Injection", report)
        self.assertIn("Risk Summary", report)


if __name__ == "__main__":
    unittest.main()
