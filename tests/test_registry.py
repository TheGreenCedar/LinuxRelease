"""Exercise the actual data that the owner reviews in a registration or approval PR."""
import json
import unittest

from scripts import intake


class Registry(unittest.TestCase):
    def test_every_record_resolves_to_one_build_and_every_grant_to_one_record(self):
        candidates = {}
        for path in (intake.POLICY / "candidates").glob("*.json"):
            with self.subTest(candidate=path.name):
                data = json.loads(path.read_text())
                key = data["app"], data["version"]
                self.assertEqual(path.name, "-".join(key) + ".json")
                record = intake.registered(*key)
                if "release" not in record:
                    self.assertEqual((record["branch"], record["event"]), ("main", "workflow_dispatch"))
                    artifacts = record["artifacts"].values()
                    self.assertEqual(len({info["id"] for info in artifacts}), len(artifacts))
                candidates[key] = record
        key = json.loads((intake.POLICY / "copr.json").read_text())["fingerprint"]
        if key is not None:
            self.assertRegex(key, r"^(?:[A-F0-9]{40}|[A-F0-9]{64})$")
        grants = json.loads((intake.POLICY / "approvals.json").read_text())
        self.assertIsInstance(grants, list)
        for grant in grants:
            with self.subTest(approval=grant):
                record = candidates[grant["app"], grant["version"]]
                destination = grant["destination"]
                self.assertEqual(intake.authorize(record, destination), grant)
                if destination == "copr-submit":
                    self.assertIs(grant.get("bootstrap", False), key is None)
                if destination == "copr-promote":
                    self.assertIsNotNone(key)
                if destination == "github":
                    self.assertNotIn("release", record)

    def test_staging_policy_binds_inspection_to_registered_sources(self):
        policy = json.loads((intake.POLICY / "copr.json").read_text())
        plan = policy.get("staging")
        if plan is None:
            return
        proof = plan["inspection"]
        self.assertEqual(proof["fingerprint"], policy["fingerprint"])
        self.assertNotEqual(proof["package"], plan["package"])
        for entry in (plan, proof):
            app, = [k for k, v in intake.APPS.items() if v["package"] == entry["package"]]
            record = intake.registered(app, entry["version"].removesuffix(".fc45"))
            name = f'{entry["package"]}-{entry["version"]}.src.rpm'
            self.assertEqual(record["files"][name]["sha256"], entry["sha256"])
