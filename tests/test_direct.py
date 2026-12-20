"""Exercise the owner command with a temporary registry and a fake GitHub release."""
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import direct, intake
from scripts.handoff import APPS, names, save


class DirectTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "candidates").mkdir()
        self.enterContext(patch.object(intake, "POLICY", root))
        self.enterContext(patch.object(intake, "intake", self.fetch))
        self.enterContext(patch.dict("os.environ", GH_HOST="github.com", GH_DEBUG=""))
        self.commands = self.enterContext(patch("subprocess.check_output", side_effect=self.command))
        self.curl = self.enterContext(patch("subprocess.run", side_effect=self.download))
        self.output = self.enterContext(redirect_stdout(io.StringIO()))

        app, version = "speakerdesk", "0.9.0-1"
        self.args = ["--app", app, "--version", version]
        self.tag = "linux-" + version
        self.packages = {name: name.encode() for name in names(app, version, "fedora")}
        files = {name: dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
                 for name, data in self.packages.items()}
        self.owner = dict(id=intake.OWNER)
        self.repo = dict(id=APPS[app]["repository_id"], full_name=APPS[app]["repository"], owner=self.owner,
                         private=False, permissions=dict(push=True))
        self.base = "repos/" + self.repo["full_name"]
        self.upload = f"https://uploads.github.com/{self.base}/releases/95/assets"
        self.record = dict(app=app, version=version, schema=1, public_ready=False, branch="main", event="push",
                           repository=self.repo["full_name"], run=7, attempt=1, source="a"*40, files=files,
                           artifacts={"fedora": dict(id=8, sha256="b"*64, bytes=30)})
        save(root / "candidates" / f"{app}-{version}.json", self.record)
        self.grants = root / "approvals.json"
        save(self.grants, [dict(app=app, version=version, destination="github",
                                record_sha256=intake.identity(self.record),
                                qa="https://github.com/TheGreenCedar/Speakerdesk/actions/runs/7")])
        self.git = {"branch": "main", "status": "", "rev-parse": "c"*40}
        self.refs, self.releases, self.writes, self.data = [], [], [], {}
        self.user = self.owner
        self.corrupt = None

    def fetch(self, app, out, *, version):
        (out / "packages").mkdir(parents=True)
        for name, data in self.packages.items():
            (out / "packages" / name).write_bytes(data)
        intake.checksums(self.record, out / direct.SUMS)
        return self.record

    def command(self, cmd, **kwargs):
        if cmd[0] == "git":
            return self.git[cmd[3]]
        if cmd[2] == "repos/TheGreenCedar/LinuxRelease/git/ref/heads/main":
            return "c"*40
        self.assertEqual(cmd[:4], ["gh", "api", "--hostname", "github.com"])
        path, args = cmd[4], cmd[5:]
        if "-X" not in args:
            return json.dumps({"user": self.user, self.base: self.repo,
                               f"{self.base}/releases/latest": dict(id=92),
                               f"{self.base}/git/matching-refs/tags/{self.tag}": self.refs,
                               f"{self.base}/releases?per_page=100": [[], self.releases],
                               f"{self.base}/releases/tags/{self.tag}": next(iter(self.releases), None),
                               f"{self.base}/git/ref/tags/{self.tag}":
                                   dict(object=dict(type="commit", sha=self.record["source"]))}[path])
        method = args[args.index("-X") + 1]
        self.writes.append((method, path))
        if path.startswith(self.upload + "?name="):
            self.assertEqual(method, "POST")
            name = path.split("?name=")[1]
            self.assertNotIn(name, self.data)
            data = self.data[name] = args[args.index("--input") + 1].read_bytes()
            asset = dict(name=name, state="uploaded", size=len(data), digest="sha256:" + hashlib.sha256(data).hexdigest())
            if self.corrupt == "draft":
                asset["digest"] = None
            self.releases[0]["assets"].append(asset)
            return json.dumps(asset)
        self.assertIn("make_latest=false", args)
        if method == "POST":
            self.assertEqual(path, f"{self.base}/releases")
            self.assertIn("draft=true", args)
            fields = dict(args[i+1].split("=", 1) for i, arg in enumerate(args) if arg == "-f")
            self.assertEqual(fields["tag_name"], self.tag)
            self.assertEqual(fields["target_commitish"], self.record["source"])
            self.releases.append(dict(fields, author=self.owner, id=95, draft=True, prerelease=False,
                                      assets=[], upload_url=self.upload + "{?name,label}"))
        else:
            self.assertEqual((method, path), ("PATCH", f"{self.base}/releases/95"))
            self.assertIn("draft=false", args)
            self.releases[0]["draft"] = False
        return json.dumps(self.releases[0])

    def download(self, cmd, **kwargs):
        self.assertEqual(cmd[0], "curl")
        dest = cmd[cmd.index("-o") + 1]
        self.assertEqual(cmd[-1], f"https://github.com/{self.repo['full_name']}/releases/download/{self.tag}/{dest.name}")
        dest.write_bytes(b"bad" if self.corrupt == dest.name else self.data[dest.name])

    def publish(self):
        direct.main([*self.args, "--publish"])

    def test_offline_plan_and_historical_protection(self):
        direct.main(self.args)
        self.assertIn(direct.SUMS, self.output.getvalue())
        with patch.object(intake, "registered", return_value=dict(self.record, release={})), self.assertRaises(ValueError):
            self.publish()
        self.commands.assert_not_called()
        self.curl.assert_not_called()

    def test_local_and_remote_guards_before_writes(self):
        for obj, changes in [(self.git, {"branch": "test"}), (self.git, {"status": " M policy/apps.json"}),
                             (self.git, {"rev-parse": "a"*40}), (self.repo, {"id": 10}), (self.user, {"id": 1}),
                             (self.packages, {next(iter(self.packages)): b"replaced"})]:
            with self.subTest(changes), patch.dict(obj, changes), self.assertRaises(ValueError):
                self.publish()
        save(self.grants, [])
        with self.assertRaisesRegex(ValueError, "approval"):
            self.publish()
        self.assertFalse(self.writes)

    def test_publish_and_resume_only_identical_draft(self):
        self.publish()
        self.assertEqual(self.curl.call_count, 3)
        self.assertEqual(set(self.data), {direct.SUMS, *self.packages})
        release = self.releases[0]
        self.writes.clear()
        for change in [{}, {"draft": True, "target_commitish": "d"*40}, {"draft": True, "body": "unrelated"}]:
            with patch.dict(release, change), self.assertRaises(ValueError):
                self.publish()
        release["draft"] = True
        self.refs = [{"ref": "refs/tags/" + self.tag}]
        with self.assertRaisesRegex(ValueError, "tag already exists"):
            self.publish()
        self.refs.clear()
        assets = release["assets"]
        for change in [{"digest": None}, {"state": "starter"}, {"name": "updater.json"}]:
            with patch.dict(assets[0], change), self.assertRaises(ValueError):
                self.publish()
        self.assertFalse(self.writes)
        missing = assets.pop()["name"]
        del self.data[missing]
        self.publish()
        self.assertEqual(self.writes, [("POST", f"{self.upload}?name={missing}"),
                                       ("PATCH", f"{self.base}/releases/95")])

    def test_corrupt_draft_prevents_publication(self):
        self.corrupt = "draft"
        with self.assertRaisesRegex(ValueError, "asset"):
            self.publish()
        self.assertTrue(self.releases[0]["draft"])
        self.curl.assert_not_called()

    def test_corrupt_public_checksums_prevent_success_report(self):
        self.corrupt = direct.SUMS
        with self.assertRaisesRegex(ValueError, "digest"):
            self.publish()
        self.assertNotIn("Verified https", self.output.getvalue())
