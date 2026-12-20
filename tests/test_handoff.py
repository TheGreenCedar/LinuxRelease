"""Package identity must survive the producer -> reviewer handoff."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import handoff


class HandoffTest(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.root = Path(self.work.name)
        self.packages = self.root / "packages"
        self.packages.mkdir()
        self.context = dict(app="speakerdesk", source="9" * 40, run=443, attempt=1,
                            branch="main", event="workflow_dispatch")
        self.files = ["speakerdesk-0.8.3-5.fc45.src.rpm", "speakerdesk-0.8.3-5.fc45.x86_64.rpm"]
        for name in self.files:
            (self.packages / name).write_bytes(name.encode())

    def producer(self):
        return handoff.produce(self.context, "fedora", self.packages, self.root / "out")

    @patch.object(handoff, "check_package")
    def test_receipt_is_about_exact_bytes_not_a_release(self, check):
        record = self.producer()
        self.assertEqual(record["version"], "0.8.3-5")
        self.assertEqual(set(record["files"]), set(self.files))
        self.assertFalse(record["public_ready"])
        self.assertEqual(check.call_count, 2)
        receipt = self.root / "out"
        handoff.verify(record, self.context, "fedora", receipt)
        (receipt / self.files[1]).write_bytes(b"different")
        with self.assertRaises(ValueError):
            handoff.verify(record, self.context, "fedora", receipt)

    @patch.object(handoff, "check_package")
    def test_refuse_unrelated_input_missing_source_symlink_or_version_skew(self, check):
        source = self.packages / self.files[0]
        for new_name in ["other.rpm", self.files[0].replace("-5.", "-6."), "recording.wav",
                         self.files[0].replace("fc45","fc44"), self.files[0].replace("speakerdesk","batcave-monitor")]:
            with self.subTest(new_name):
                source.rename(self.packages / new_name)
                with self.assertRaises(ValueError):
                    self.producer()
                (self.packages / new_name).rename(source)
        source.unlink()
        source.symlink_to(self.packages / self.files[1])
        with self.assertRaises(ValueError):
            self.producer()

    @patch.object(handoff, "check_package")
    def test_deb_normalized_once_and_bound_to_one_suite(self, check):
        for file in self.packages.iterdir():
            file.unlink()
        path = self.packages / "batcave-monitor_0.2.3-2~trixie_amd64.deb"
        path.write_bytes(b"a deb")
        self.context["app"] = "batcave"
        for suite in ["noble", "bookworm", "fedora"]:
            with self.assertRaises(ValueError):
                handoff.produce(self.context, suite, self.packages, self.root / "out")
        record = handoff.produce(self.context, "trixie", self.packages, self.root / "out")
        self.assertEqual(list(record["files"]), ["batcave-monitor_0.2.3-2.trixie_amd64.deb"])
        with self.assertRaises(ValueError):
            handoff.verify(record, dict(self.context, run=445), "trixie", self.root / "out")

    def test_identity_comes_from_registered_repository_and_workflow(self):
        env = {
            "GITHUB_REPOSITORY": "TheGreenCedar/Speakerdesk", "GITHUB_REPOSITORY_ID": "1406057260",
            "GITHUB_WORKFLOW_REF": "TheGreenCedar/Speakerdesk/.github/workflows/linux-build.yml@refs/heads/main",
            "GITHUB_RUN_ID": "443", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": "9" * 40,
            "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch"
        }
        with patch.dict(os.environ, env):
            self.assertEqual(handoff.producer_context(), self.context)
        for field, wrong in [("GITHUB_REPOSITORY_ID","1"), ("GITHUB_EVENT_NAME","pull_request"),
                             ("GITHUB_REPOSITORY","other/Speakerdesk"), ("GITHUB_REF","refs/tags/main"),
                             ("GITHUB_WORKFLOW_REF",env["GITHUB_WORKFLOW_REF"].replace("linux-build","ci"))]:
            with self.subTest(field), patch.dict(os.environ, {**env,field: wrong}), self.assertRaises(ValueError):
                handoff.producer_context()

    def test_reject_mismatched_rpm_even_with_valid_filename(self):
        with patch("subprocess.check_output", return_value="wrong|0|0.8.3|5.fc45|x86_64|(none)|1\n"):
            with self.assertRaises(ValueError):
                handoff.check_package("speakerdesk", "0.8.3-5", "fedora", self.packages / self.files[1])
