import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from tfplanvet.cli import main

EXAMPLE = os.path.join(os.path.dirname(__file__), "..", "examples", "plan.json")
CLEAN = os.path.join(os.path.dirname(__file__), "..", "examples", "clean.json")


class CliTests(unittest.TestCase):
    def run_cli(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def write(self, document):
        folder = tempfile.mkdtemp()
        path = os.path.join(folder, "plan.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(document, handle)
        self.addCleanup(os.unlink, path)
        return path

    def test_example_exits_one(self):
        code, out, _ = self.run_cli([EXAMPLE])
        self.assertEqual(code, 1)
        self.assertIn("ingress-world-open-web", out)

    def test_clean_example_exits_zero(self):
        code, out, _ = self.run_cli([CLEAN])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_fail_on_never(self):
        code, _, _ = self.run_cli([EXAMPLE, "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_json_output(self):
        code, out, _ = self.run_cli([EXAMPLE, "--format", "json"])
        payload = json.loads(out)
        self.assertEqual(payload["changes_scanned"], 6)
        self.assertGreater(payload["summary"]["high"], 0)
        self.assertTrue(any(f["rule"] == "s3-public-acl" for f in payload["findings"]))

    def test_missing_file_exits_two(self):
        code, _, err = self.run_cli(["/nonexistent/plan.json"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_invalid_plan_exits_two(self):
        path = self.write({"format_version": "1.2"})
        code, _, err = self.run_cli([path])
        self.assertEqual(code, 2)
        self.assertIn("not a Terraform plan JSON", err)

    def test_list_rules(self):
        code, out, _ = self.run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("ingress-world-open", out)

    def test_text_lists_address(self):
        _, out, _ = self.run_cli([EXAMPLE, "--fail-on", "never"])
        self.assertIn("aws_security_group.web", out)
        self.assertIn("summary:", out)


if __name__ == "__main__":
    unittest.main()
