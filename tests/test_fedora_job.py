"""Only a reviewed build can change the shared package repository."""
import unittest
from unittest.mock import patch

from scripts import fedora_job as job, intake


class FedoraGate(unittest.TestCase):
    def setUp(self):
        self.record = intake.registered("batcave", "0.2.3-1")
        self.key = "F" * 40
        self.grant = dict(app="batcave", version="0.2.3-1", destination="copr-submit",
                          record_sha256=intake.identity(self.record),
                          qa="https://github.com/TheGreenCedar/BatCave/actions/runs/50557257223")
        self.report = dict(build_id=77, signed_rpms={"app.rpm": "d" * 64, "app.src.rpm": "e" * 64},
                           fingerprint=self.key, action="inspect")

    def test_nothing_is_approved_by_default(self):
        for mode in ("submit", "promote"):
            with self.subTest(mode), self.assertRaises(ValueError):
                job.approval(mode, self.record, self.key, "77", self.report, [])

    def test_bootstrap_is_an_explicit_single_exception(self):
        first = self.grant | dict(bootstrap=True)
        self.assertTrue(job.approval("submit", self.record, None, "", None, [first]))
        self.assertFalse(job.approval("submit", self.record, self.key, "", None, [self.grant]))
        for grant, key in [(self.grant,None), (first,self.key), (first,""), (self.grant,"1"),
                           (self.grant | dict(bootstrap="yes"),None)]:
            with self.subTest(grant=grant, key=key), self.assertRaises(ValueError):
                job.approval("submit", self.record, key, "", None, [grant])

    def test_promote_binds_all_signed_outputs_and_key(self):
        release = self.grant | dict(destination="copr-promote", build_id=77,
                                    inspection_sha256=intake.identity(self.report))
        self.assertFalse(job.approval("promote", self.record, self.key, "77", self.report, [release]))
        for key, build, evidence in [
            (self.key, "78", self.report), (None, "77", self.report), ("D"*40, "77", self.report),
            (self.key, "77", None), (self.key, "77", self.report | dict(signed_rpms={"app.rpm": "d"*64})),
        ]:
            with self.subTest(key=key, build=build), self.assertRaises(ValueError):
                job.approval("promote", self.record, key, build, evidence, [release])

    def test_disallow_a_stale_main_or_non_owner_write(self):
        env = dict(GITHUB_REPOSITORY="TheGreenCedar/LinuxRelease", GITHUB_REPOSITORY_ID="1504460513",
                   GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_ACTOR_ID="14635636",
                   GITHUB_TRIGGERING_ACTOR="TheGreenCedar", GITHUB_REF="refs/heads/main", GITHUB_SHA="1"*40)
        with patch("subprocess.check_output", side_effect=["1"*40,"1"*40]):
            job.current_checkout(env)
        for k,v in (("GITHUB_TRIGGERING_ACTOR","other"),("GITHUB_REPOSITORY_ID","1"),
                    ("GITHUB_EVENT_NAME","push"),("GITHUB_REF","refs/tags/main")):
            with self.subTest(k), self.assertRaises(ValueError):
                job.current_checkout(env | {k:v})
        with patch("subprocess.check_output", side_effect=["1"*40,"2"*40]), self.assertRaises(ValueError):
            job.current_checkout(env)

    def test_pair_requires_approval_for_the_other_registered_build(self):
        rec = intake.registered("batcave", "0.2.3-2")
        digest = rec["files"]["batcave-monitor-0.2.3-2.fc45.src.rpm"]["sha256"]
        proof = self.report | dict(package="batcave-monitor", version="0.2.3-2.fc45", sha256=digest)
        grant = self.grant | dict(version=rec["version"], destination="copr-promote",
                                 record_sha256=intake.identity(rec), build_id=77,
                                 qa=f"https://github.com/{rec['repository']}/actions/runs/{rec['run']}",
                                 inspection_sha256=intake.identity(proof))
        self.assertEqual(job.paired_approval(proof, self.key, [grant]), intake.identity(proof))
        for grants in [[], [grant,grant], [grant | {"build_id": 78}], [grant | {"inspection_sha256": "c"*64}]]:
            with self.assertRaises(ValueError):
                job.paired_approval(proof, self.key, grants)
        altered = proof | dict(sha256="d"*64)
        with self.assertRaises(ValueError):
            job.paired_approval(altered, self.key, [grant | dict(inspection_sha256=intake.identity(altered))])
