"""One inspected sibling can wait for a second build, never for implicit promotion."""
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from fedora import release as r


class PendingBuild(unittest.TestCase):
    def setUp(self):
        self.api = Mock()
        self.args = SimpleNamespace(package="speakerdesk", version="0.8.3-5.fc45",
                                    action="submit", sha256="a"*64, fingerprint="F"*40, bootstrap=False)
        self.source = SimpleNamespace(package="batcave-monitor", version="0.2.3-2.fc45", sha256="b"*64)
        self.outputs = {f"batcave-monitor-0.2.3-2.fc45.{arch}.rpm": "e"*64 for arch in ("src", "x86_64")}
        self.proof = dict(action="inspect", project=r.FULL, chroot=r.CHROOT, **vars(self.source),
                          fingerprint=self.args.fingerprint, upload=r.upload_name(self.source),
                          build_id=100, fresh_install=True, removal=True, signed_rpms=self.outputs)
        self.plan = dict(package=self.args.package, version=self.args.version, sha256=self.args.sha256, inspection=self.proof)
        self.api.build_proxy.get.return_value = dict(id=100, state="succeeded",
            ownername=r.OWNER, projectname=r.PROJECT, project_dirname=r.PROJECT,
            submitter=r.OWNER, chroots=[r.CHROOT],
            source_package=dict(name=self.source.package, version=self.source.version))
        self.api.build_proxy.get_source_build_config.return_value = {
            "source_type":"upload", "source_dict":{"pkg":self.proof["upload"]}}
        self.api.build_chroot_proxy.get_built_packages.return_value = {"packages":[
            dict(name=self.source.package, arch=arch, version="0.2.3", release="2.fc45", epoch=None)
            for arch in ("src", "x86_64")]}

    def baseline(self, public=None):
        return r.staging_baseline(self.api, self.args, public or {}, self.plan)

    def test_only_the_named_second_candidate_can_use_the_inspected_set(self):
        self.assertEqual(self.baseline(), self.outputs)
        self.args.action = "inspect"
        self.assertEqual(self.baseline(), self.outputs)
        for action in ("promote", "verify"):
            self.args.action = action
            self.assertEqual(self.baseline(), {})
        self.args.action = "submit"
        self.args.version = "0.8.3-6.fc45"
        self.assertEqual(self.baseline(), {})

    def test_wrong_key_build_source_or_failed_install_is_rejected(self):
        for change in [dict(fingerprint="A"*40), dict(build_id=99), dict(sha256="c"*64),
                       dict(action="submit"), dict(fresh_install=False), dict(removal=False),
                       dict(signed_rpms={"other.rpm":"e"*64})]:
            self.plan["inspection"] = self.proof | change
            with self.subTest(change=change), self.assertRaises(r.Stop):
                self.baseline()
        self.plan["inspection"] = self.proof
        self.api.build_proxy.get.return_value["state"] = "failed"
        with self.assertRaises(r.Stop):
            self.baseline()

    def test_changed_extra_missing_or_already_promoted_packages_block_the_second_build(self):
        baseline = self.baseline()
        for other in [{}, baseline | {"extra": "f"*64}, dict.fromkeys(baseline, "f"*64)]:
            with self.assertRaises(r.Stop):
                r.require_staging_base(baseline, other)
        with self.assertRaises(r.Stop):
            self.baseline(self.outputs)
        r.require_staging_base(baseline, self.outputs)
        with self.assertRaises(r.Stop):
            r.require_staging_base(baseline, dict.fromkeys(baseline, "a"*64), resuming=True)
        # Resuming an upload never writes. Its own outputs may now be present.
        r.require_staging_base(baseline, baseline | {"new.rpm": "a"*64}, resuming=True)

    def test_pair_needs_matching_approval_hash_and_exact_complete_repository(self):
        from scripts.intake import identity
        self.args.action = "promote"
        self.args.paired_inspection = "0"*64
        with self.assertRaises(r.Stop):
            self.baseline()
        self.args.paired_inspection = identity(self.proof)
        self.assertEqual(self.baseline(), self.outputs)
        self.args.build_id = 110
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        current = {"speakerdesk.rpm":"a"*64}
        combined = current | self.outputs
        evidence = dict(action="promote", signed_rpms=current)
        regenerate = self.api.project_proxy.regenerate_repos
        with TemporaryDirectory() as d, patch.object(r, "previous_build", return_value=110):
            self.args.inspection = Path(d)/"inspect.json"
            self.args.inspection.write_text(r.json.dumps(evidence | dict(action="inspect")))
            for public, staged in [({}, current), ({}, combined | {"extra":"b"*64}),
                                   (current, combined), ({}, combined | {"speakerdesk.rpm":"d"*64})]:
                with self.assertRaises(r.Stop):
                    r.promote(self.api, self.args, evidence, public, staged, self.outputs)
            regenerate.assert_not_called()
            result = r.promote(self.api, self.args, evidence, {}, combined, self.outputs)
            self.assertEqual(result["published_set"], combined)
            regenerate.assert_called_once_with(r.OWNER, r.PROJECT)

    def test_verification_waits_for_both_approved_builds(self):
        self.args.action = "verify"
        current = {"speakerdesk.rpm":"a"*64}
        combined = current | self.outputs
        expected = r.verification_set(self.args, current, self.plan)
        self.assertEqual(expected, combined)
        self.assertTrue(r.pending({}, combined, expected))
        self.assertFalse(r.pending(combined, combined, expected))
        with self.assertRaises(r.Stop):
            r.pending(current, combined, expected)
        with self.assertRaises(r.Stop):
            r.pending({}, combined | {"other":"c"*64}, expected)
        wrong = combined | dict.fromkeys(self.outputs, "f"*64)
        with self.assertRaises(r.Stop):
            r.pending(wrong, wrong, expected)
        self.assertEqual(r.verification_set(self.args, current, None), current)
