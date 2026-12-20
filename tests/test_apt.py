"""Offline contract for signing verified inputs and retaining the deployed pool."""

import gzip
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "apt"))
import archive


class AptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.live = archive.policy("batcave")
        cls.app, cls.home = cls.enterClassContext(archive.rehearsal_key(cls.live))

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def unsigned(self, path, version="0.2.3-1", **changes):
        # The signer treats package and catalog contents as opaque bytes. No package build.
        t = archive.Target(self.app, "debian/bookworm", version)
        repo = path / t.target
        dist = repo / "dists/bookworm"
        deb = repo / t.pool
        deb.parent.mkdir(parents=True)
        deb.write_bytes(b"tested release")
        sha = archive.digest(deb)
        fields = {**t.metadata, "Filename": str(t.pool), "Size": str(deb.stat().st_size),
                  "SHA256": sha, "SHA512": archive.digest(deb, "sha512"), **changes}
        release = "".join(f"{k}: {v}\n" for k, v in t.release.items())
        release += "Date: Sun, 20 Dec 2026 13:46:56 +0000\n"
        for index in archive.INDEXES:
            file = dist / index
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("".join(f"{k}: {v}\n" for k, v in fields.items()) if index == archive.PACKAGES else index)
            (dist / (index + ".gz")).write_bytes(gzip.compress(file.read_bytes()))
        for algo in ("SHA256", "SHA512"):
            release += f"{algo}:\n"
            for file in (dist / "main").glob("*/*"):
                release += f" {archive.digest(file, algo)} {file.stat().st_size} {file.relative_to(dist)}\n"
        (dist / "Release").write_text(release)
        return [(t, sha)]

    def test_asset_names_are_bound_to_one_revision_and_four_suites(self):
        manifest = self.root / "SHA256SUMS.txt"
        lines = ["f" * 64 + f"  batcave-monitor_0.2.3-1.{suite}_amd64.deb\n"
                 for suite in ("bookworm", "trixie", "noble", "resolute")]
        manifest.write_text("".join(lines) + "a" * 64 + "  unrelated.rpm\n")
        targets = archive.release_set(self.live, "0.2.3-1", manifest)
        self.assertEqual(len(targets), 4)
        for target, _ in targets:
            self.assertIn(f"~{target.suite}_amd64.deb", str(target.pool))
        for bad in [lines[:3], lines + lines[:1], [lines[0].replace("1.", "2."), *lines[1:]]]:
            manifest.write_text("".join(bad))
            with self.assertRaises(ValueError):
                archive.release_set(self.live, "0.2.3-1", manifest)

    def test_refuse_mismatched_package_before_signing_even_with_consistent_release(self):
        for field, wrong in {"Package": "another", "Architecture": "i386", "Version": "0.2.4-1~bookworm",
                             "X-BatCave-Distribution": "debian/trixie", "SHA256": "a" * 64,
                             "Filename": "../other.deb", "Size": "0"}.items():
            with self.subTest(field):
                path = self.root / field
                targets = self.unsigned(path, **{field: wrong})
                with self.assertRaisesRegex(ValueError, field), patch("subprocess.run") as run:
                    archive.sign(path, self.root / "signed", targets, self.home)
                run.assert_not_called()
                self.assertFalse((self.root / "signed").exists())

    def test_refuse_changed_contents_and_unexpected_entries(self):
        path = self.root / "unsigned"
        targets = self.unsigned(path)
        target = targets[0][0]
        repo = path / target.target
        for file in [repo / target.pool, repo / "dists/bookworm/main/dep11/icons-64x64.tar.gz",
                     repo / "dists/bookworm/main/dep11/Components-amd64.yml"]:
            before = file.read_bytes()
            file.write_bytes(before + b"tamper")
            with self.assertRaises(ValueError):
                archive.validate(path, targets, signed=False)
            file.write_bytes(before)
        extra = path / ".unexpected"
        extra.write_bytes(b"x")
        with self.assertRaises(ValueError):
            archive.validate(path, targets, signed=False)
        extra.unlink()
        extra.symlink_to(repo)
        with self.assertRaises(ValueError):
            archive.validate(path, targets, signed=False)

    def test_disposable_signatures_and_source_cannot_pass_production_validation(self):
        path = self.root / "unsigned"
        targets = self.unsigned(path)
        signed = self.root / "signed"
        archive.sign(path, signed, targets, self.home)
        archive.validate(signed, targets, signed=True)
        t, sha = targets[0]
        with self.assertRaises(ValueError):
            archive.validate(signed, [(archive.replace(t, app=self.live), sha)], signed=True)
        for name in ("InRelease", "Release.gpg", "batcave-monitor.sources", "batcave-archive-keyring.gpg"):
            file = next(signed.rglob(name))
            before = file.read_bytes()
            file.write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                archive.validate(signed, targets, signed=True)
            file.write_bytes(before)
        with self.assertRaises(ValueError):
            archive.sign(path, signed, targets, self.home)

    def test_merge_retains_every_pool_version_and_rejects_rollback(self):
        def signed(version):
            path = self.root / version
            targets = self.unsigned(path, version)
            archive.sign(path, self.root / ("signed-" + version), targets, self.home)
            return self.root / ("signed-" + version), targets
        old, before = signed("0.2.3-9")
        current, after = signed("0.2.3-10")
        with self.assertRaisesRegex(ValueError, "rollback"):
            archive.merge(old, current, self.root / "rollback", before)
        pool = next(old.rglob("*.deb")).parent
        (pool / "batcave-monitor_0.2.3-1~bookworm_amd64.deb").write_bytes(b"historical release")
        out = self.root / "merged"
        archive.merge(current, old, out, after)
        self.assertEqual(len(list(out.rglob("*.deb"))), 3)
        for deb in old.rglob("*.deb"):
            self.assertEqual(deb.read_bytes(), (out / deb.relative_to(old)).read_bytes())
        wrong = self.root / "wrong"
        shutil.copytree(current, wrong)
        index = next(wrong.rglob("Packages"))
        index.write_text(index.read_text().replace(after[0][1], "0" * 64))
        with self.assertRaisesRegex(ValueError, "overwrite"):
            archive.merge(current, wrong, self.root / "overwrite", after)
