"""A successful workflow alone never identifies a release candidate."""
from copy import deepcopy
from pathlib import Path
import stat
import tempfile
import unittest
import zipfile

from scripts import intake
from scripts.handoff import APPS, sha


class IntakeTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.app = "speakerdesk"
        policy = APPS[self.app]
        repo = {"id": policy["repository_id"], "full_name": policy["repository"]}
        owner = {"id": 14635636, "login": "TheGreenCedar"}
        self.run = dict(id=123, run_attempt=1, head_sha="a"*40, head_branch="main",
                        repository=repo, head_repository=repo, actor=owner, triggering_actor=owner,
                        event="workflow_dispatch", path=policy["workflow"], status="completed", conclusion="success")

    def test_wrong_producer_cannot_supply_a_handoff(self):
        context = intake.context(self.app, 123, self.run)
        self.assertEqual((context["source"],context["attempt"]),("a"*40,1))
        for field, wrong in [
                ("id", 5), ("repository", {"id":11}), ("head_repository", {"id":11}),
                ("actor", {"id":2}), ("triggering_actor", {"id":3}),
                ("head_branch", "fork"), ("head_sha","ab"), ("event","pull_request"),
                ("path",".github/workflows/ci.yml"), ("conclusion","failure"), ("status","in_progress")]:
            with self.subTest(field), self.assertRaises(ValueError):
                intake.context(self.app, 123, {**self.run, field:wrong})

    def test_archive_checks_before_unpack(self):
        file = self.root/"bundle.zip"
        for filename in ["../escape", "/absolute", "subdir/record", "x\\file", "credentials", "symlink"]:
            item = zipfile.ZipInfo(filename)
            if filename == "symlink":
                item.external_attr = (stat.S_IFLNK | 0o777) << 16
            with zipfile.ZipFile(file, "w") as z:
                z.writestr(item, b"sample")
            target = self.root/"out"
            with self.subTest(filename), self.assertRaises(ValueError):
                intake.unpack(file, target, {"candidate.json", "symlink"})
            self.assertFalse(target.exists())

    def test_wrong_download_digest_and_extra_files(self):
        path = self.root / "bundle.zip"
        with zipfile.ZipFile(path,"w") as z:
            z.writestr("candidate.json", b"{}")
            z.writestr("x.rpm", b"sample")
        expected = dict(sha256=sha(path), bytes=path.stat().st_size)
        intake.check_file(path, expected)
        with self.assertRaises(ValueError):
            intake.check_file(path, dict(expected,sha256="0"*64))
        with self.assertRaises(ValueError):
            intake.unpack(path,self.root / "bad",{"candidate.json"})
        intake.unpack(path,self.root / "good",{"candidate.json","x.rpm"})
        self.assertEqual((self.root / "good/x.rpm").read_bytes(),b"sample")

    def test_release_registration_pins_every_target_and_does_not_grant_approval(self):
        original = intake.registered("batcave","0.2.3-1")
        self.assertEqual(len(original["files"]),6)
        for key in ("app", "version", "source", "run", "attempt", "branch", "event", "repository",
                    "files", "release", "public_ready"):
            changed = deepcopy(original)
            changed[key] = True if key=="public_ready" else None
            with self.subTest(key), self.assertRaises((KeyError,TypeError,ValueError)):
                intake.validate_registration(changed, "batcave","0.2.3-1")
        missing = deepcopy(original)
        missing["files"].popitem()
        with self.assertRaises(ValueError):
            intake.validate_registration(missing, "batcave","0.2.3-1")
        for destination in ["copr-submit","copr-promote","apt","github"]:
            with self.assertRaises(ValueError):
                intake.authorize(original, destination, [])

    def test_approval_cannot_cross_versions_destinations_or_qa(self):
        record = intake.registered("batcave","0.2.3-1")
        ok = dict(app=record["app"],version=record["version"],destination="copr-submit",
                  record_sha256=intake.identity(record),qa="https://github.com/TheGreenCedar/BatCave/actions/runs/50557257223")
        self.assertEqual(intake.authorize(record,"copr-submit",[ok]),ok)
        for key, value in [("app","speakerdesk"),("version","0.2.3-2"),("record_sha256","f"*64),
                           ("destination","copr-promote"),("qa",""),
                           ("qa","https://github.com/TheGreenCedar/Speakerdesk/actions/runs/50638261691"),
                           ("qa","https://github.com/TheGreenCedar/BatCave/actions/runs/1")]:
            with self.subTest(key),self.assertRaises(ValueError):
                intake.authorize(record,"copr-submit",[{**ok,key:value}])
        with self.assertRaises(ValueError):
            intake.authorize(record,"copr-submit",[ok,ok])
