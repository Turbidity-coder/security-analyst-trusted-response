import importlib.util
from pathlib import Path
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "validate_skill.py"
SPEC = importlib.util.spec_from_file_location("validate_skill", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class ValidatorTests(unittest.TestCase):
    def test_repository_validates(self):
        self.assertEqual(MODULE.validate(), [])

    def test_skill_contains_response_boundary(self):
        text = MODULE.SKILL.read_text(encoding="utf-8")
        self.assertIn("No automatic action", text)
        self.assertIn("Separate severity from confidence", text)

    def test_eval_cases_have_unique_ids(self):
        import json
        cases = json.loads((MODULE.ROOT / "evals/evals.json").read_text(encoding="utf-8"))
        ids = [case["id"] for case in cases]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(cases), 5)


if __name__ == "__main__":
    unittest.main()
