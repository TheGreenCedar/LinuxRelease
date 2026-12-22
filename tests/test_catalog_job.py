"""The local catalog source has its own registration and single-action approvals."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from scripts import fedora_job as job, intake


class CatalogJob(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(TemporaryDirectory())
        self.root = Path(root)
        self.policy = self.root / "policy"
        self.policy.mkdir()
        self.receipts = self.root / "out/receipts"
        self.receipts.mkdir(parents=True)
        self.enterContext(patch.multiple(job, ROOT=self.root, POLICY=self.policy))
        self.env = dict(APP="catalog", VERSION="1.0-1", BUILD_ID="77")
        self.package = "thegreencedar-appstream"
        self.stem = self.package + "-1.0-1.fc45"
        self.source = self.root / "fedora/catalog" / (self.stem + ".src.rpm")
        self.source.parent.mkdir(parents=True)
        self.source.write_bytes(b"fixture source")
        self.sha = intake.sha(self.source)
        self.key = "F" * 40
        intake.save(self.policy / "copr.json", dict(fingerprint=self.key))
        self.evidence = dict(action="inspect", project="thegreencedar/linux", chroot="fedora-45-x86_64",
                             package=self.package, version="1.0-1.fc45", sha256=self.sha,
                             upload=f"{self.sha}-{self.source.name}", build_id=77, fingerprint=self.key,
                             signed_rpms={self.source.name: "a"*64, self.stem + ".noarch.rpm": "b"*64},
                             fresh_install=True, removal=True, upgrade_from=None, applications_installed=False,
                             catalog_components={"batcave-monitor": "dev.batcave.monitor",
                                                 "speakerdesk": "com.speakerdesk.Speakerdesk"})
        self.submit = dict(action="submit", sha256=self.sha)
        self.promote = dict(action="promote", sha256=self.sha, build_id=77,
                            inspection_sha256=intake.identity(self.evidence))
        intake.save(self.receipts / "inspect.json", self.evidence)
        self.register(None)

    def register(self, approval):
        intake.save(self.policy / "catalog.json", dict(version="1.0-1", sha256=self.sha, approval=approval))

    def test_all_modes_use_only_the_registered_source(self):
        for mode in ["dry-run", "inspect", "verify", "submit", "promote"]:
            with self.subTest(mode=mode):
                self.register({"submit": self.submit, "promote": self.promote}.get(mode))
                args, mounts = job.inputs(mode, self.env, self.receipts)
                expected = ["--package", self.package, "--version", "1.0-1.fc45",
                            "--sha256", self.sha, "--srpm", "/source.src.rpm"]
                if mode in ("inspect", "verify", "promote"):
                    expected.extend(["--build-id", "77"])
                if mode == "promote":
                    expected.extend(["--inspection", "/receipts/inspect.json"])
                if mode != "dry-run":
                    expected.extend(["--fingerprint", self.key])
                self.assertEqual(args, expected)
                self.assertEqual(mounts, ["-v", f"{self.source}:/source.src.rpm:ro"])
                with self.assertRaises(ValueError):
                    job.inputs(mode, self.env | dict(VERSION="1.0-2"), self.receipts)
                self.source.write_bytes(b"changed source")
                with self.assertRaises(ValueError):
                    job.inputs(mode, self.env, self.receipts)
                self.source.write_bytes(b"fixture source")

    def test_source_must_be_a_regular_file_for_the_pinned_catalog_version(self):
        original = self.source.rename(self.source.with_suffix(".original"))
        self.source.symlink_to(original)
        with self.assertRaises(ValueError):
            job.inputs("dry-run", self.env, self.receipts)
        intake.save(self.policy / "catalog.json", dict(version="1.0-2", sha256="a"*64, approval=None))
        original.rename(self.source.with_name(self.source.name.replace("1.0-1", "1.0-2")))
        with self.assertRaises(ValueError):
            job.inputs("dry-run", self.env | dict(VERSION="1.0-2"), self.receipts)

    def test_writes_require_a_specific_approval_and_key(self):
        for mode, grant in [("submit", self.submit), ("promote", self.promote)]:
            for invalid in (None, grant | dict(bootstrap=True), grant | dict(sha256="f"*64),
                            grant | dict(action="other")):
                self.register(invalid)
                with self.subTest(mode=mode, grant=invalid), self.assertRaises(ValueError):
                    job.inputs(mode, self.env, self.receipts)
            self.register(grant)
            for settings in (dict(fingerprint=None), dict(fingerprint=self.key, staging={"package": "other"})):
                intake.save(self.policy / "copr.json", settings)
                with self.subTest(mode=mode, settings=settings), self.assertRaises(ValueError):
                    job.inputs(mode, self.env, self.receipts)
            intake.save(self.policy / "copr.json", dict(fingerprint=self.key))

    def test_promotion_rechecks_the_whole_inspection(self):
        for change in (dict(build_id=78), dict(build_id=77.0), dict(inspection_sha256="a"*64)):
            self.register(self.promote | change)
            with self.subTest(grant=change), self.assertRaises(ValueError):
                job.inputs("promote", self.env, self.receipts)
        for change in (dict(action="verify"), dict(package="speakerdesk"), dict(version="1.0-2.fc45"),
                       dict(sha256="a"*64), dict(fingerprint="B"*40), dict(build_id=78),
                       dict(fresh_install=False), dict(removal=False), dict(applications_installed=True),
                       dict(catalog_components={}), dict(signed_rpms={}), dict(upload="other.src.rpm")):
            evidence = self.evidence | change
            intake.save(self.receipts / "inspect.json", evidence)
            self.register(self.promote | dict(inspection_sha256=intake.identity(evidence)))
            with self.subTest(evidence=change), self.assertRaises(ValueError):
                job.inputs("promote", self.env, self.receipts)

    def test_approval_preflight_requires_no_credentials_and_cannot_launch_a_writer(self):
        with patch.dict(job.os.environ, self.env, clear=True), patch.object(job.subprocess, "run") as run:
            for action, grant in [("submit", self.submit), ("promote", self.promote)]:
                with patch("sys.argv", ["fedora_job", action, "--check-approval"]):
                    self.register(None)
                    with self.assertRaises(ValueError):
                        job.main()
                    self.register(grant)
                    job.main()
            run.assert_not_called()
