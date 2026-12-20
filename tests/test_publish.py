"""The producer cannot authorize itself or change an installed source."""
from pathlib import Path
import unittest
from unittest.mock import patch

from scripts import apt_workflow as apt
from scripts import intake


class AptWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.record = intake.registered("batcave", "0.2.3-1")
        self.env = dict(GITHUB_REPOSITORY_ID="1196390305", GITHUB_REPOSITORY="TheGreenCedar/BatCave",
                        GITHUB_ACTOR_ID="14635636", GITHUB_TRIGGERING_ACTOR="TheGreenCedar",
                        GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/tags/apt-sign-0.2.3-1")

    def test_rehearsal_never_authorizes_a_signature(self):
        branch = dict(self.env, GITHUB_REF="refs/heads/main")
        apt.allow(self.record, "rehearse", branch)
        with self.assertRaises(ValueError):
            apt.allow(self.record, "sign", branch)
        with patch.object(apt, "authorize", side_effect=ValueError("no grant")) as gate, self.assertRaises(ValueError):
            apt.allow(self.record, "sign", self.env)
        gate.assert_called_once_with(self.record, "apt")

    def test_exact_tag_and_owner_for_every_effect(self):
        for field, wrong in [("GITHUB_REF","refs/tags/apt-sign-0.2.3-2"), ("GITHUB_REPOSITORY_ID","1"),
                             ("GITHUB_EVENT_NAME","push"), ("GITHUB_TRIGGERING_ACTOR","other"),
                             ("GITHUB_ACTOR_ID","3"), ("GITHUB_REPOSITORY","TheGreenCedar/Speakerdesk")]:
            for phase in ["plan","sign","verify","publish"]:
                with self.subTest(field=field, phase=phase), patch.object(apt, "authorize") as gate, self.assertRaises(ValueError):
                    apt.allow(self.record, phase, {**self.env,field:wrong})
                gate.assert_not_called()

    def test_replay_skips_the_write_and_pinned_package_set_is_complete(self):
        targets = apt.package_set(self.record)
        self.assertEqual(len(targets),4)
        with patch.object(apt.archive,"current",return_value=True), patch("subprocess.run") as run:
            apt.commit(Path("site"),Path("signed"),targets)
        run.assert_not_called()

    def test_changed_pages_target_refuses_publication(self):
        with patch.object(apt,"api",return_value=dict(source=dict(branch="main",path="/"))), \
             patch.object(apt,"commit") as commit, self.assertRaises(ValueError):
            apt.publish(Path("site"),Path("signed"),apt.package_set(self.record))
        commit.assert_not_called()

    def test_signing_tag_must_point_to_the_registered_source_and_grant(self):
        tag = dict(self.env, GITHUB_SHA=self.record["source"])
        with patch.object(apt, "authorize", return_value={"qa": "approved"}):
            receipt = apt.allow(self.record, "plan", tag)
            self.assertRegex(receipt, "[0-9a-f]{64}")
            apt.allow(self.record, "publish", dict(tag, BINDING=receipt))
            for changed in (dict(tag, GITHUB_SHA="1"*40, BINDING=receipt),
                            dict(tag, BINDING="2"*64), tag):
                with self.assertRaises(ValueError):
                    apt.allow(self.record, "publish", changed)
        with patch.object(apt, "authorize", return_value={"qa": "replaced"}), self.assertRaises(ValueError):
            apt.allow(self.record, "publish", dict(tag, BINDING=receipt))
