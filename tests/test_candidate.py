"""Test the build-to-record boundary without dispatching GitHub jobs."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import candidate, intake


class Registration(unittest.TestCase):
    def test_dispatch_takes_only_the_exact_response_url(self):
        repo = "TheGreenCedar/BatCave"
        url = f"https://github.com/{repo}/actions/runs/42"
        with patch.object(candidate, "gh", return_value=url), patch("builtins.print"):
            self.assertEqual(candidate.start(repo, "linux-distribution.yml"), 42)
        for bad in ("", "42", url + "/jobs", url.replace("BatCave", "Speakerdesk")):
            with patch.object(candidate, "gh", return_value=bad), self.assertRaises(ValueError):
                candidate.start(repo, "linux-distribution.yml")

    def test_register_never_overwrites_or_approves_another_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "candidates").mkdir()
            approvals = root / "approvals.json"
            approvals.write_text("[]\n")
            record = intake.registered("batcave", "0.2.3-1")
            with patch.object(candidate, "POLICY", root):
                with self.assertRaises(ValueError):
                    candidate.register(record)
                record.pop("release")
                record.update(branch="main", event="workflow_dispatch",
                              artifacts={t: dict(id=i, bytes=10, sha256="1"*64)
                                         for i,t in enumerate(intake.APPS["batcave"]["targets"], 1)})
                path = candidate.register(record)
                self.assertEqual(candidate.register(record), path)
                with self.assertRaises(ValueError):
                    candidate.register(record | dict(run=80))
                self.assertEqual(json.loads(path.read_text()), record)
                self.assertEqual(json.loads(approvals.read_text()), [])
