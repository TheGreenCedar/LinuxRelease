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

    def test_a_successful_partial_review_cannot_be_used_to_skip_apt(self):
        record = intake.registered("batcave", "0.2.3-1")
        sha = record["files"]["batcave-monitor-0.2.3-1.fc45.src.rpm"]["sha256"]
        fedora = dict(action="dry-run", status="local-source-checked", package="batcave-monitor",
                      version="0.2.3-1.fc45", sha256=sha, chroot="fedora-45-x86_64")
        report = dict(install=True, removal=True, public_version="0.2.2-1", local_upgrade_to="0.2.3-1",
                      images=["debian:bookworm", "debian:trixie", "ubuntu:noble", "ubuntu:resolute"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "dry-run.json").write_text(json.dumps(fedora))
            with self.assertRaisesRegex(ValueError, "APT"):
                candidate.check_receipts(record, root)
            for change in [{"images": report["images"][:-1]}, {"removal":False}, {"local_upgrade_to":None}]:
                (root / "apt.json").write_text(json.dumps(report | change))
                with self.assertRaises(ValueError):
                    candidate.check_receipts(record, root)
            (root / "apt.json").write_text(json.dumps(report))
            candidate.check_receipts(record, root)
            (root / "dry-run.json").write_text(json.dumps(fedora | {"sha256": "0"*64}))
            with self.assertRaisesRegex(ValueError, "Fedora"):
                candidate.check_receipts(record, root)
