"""Offline COPR decision tests. No accounts, DNF transactions or network."""
import gzip
import hashlib
import json
import unittest
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

from fedora import release as r


class CoprRelease(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(package="speakerdesk", version="0.8.3-4.fc45",
                                    sha256="a" * 64, build_id=101, action="promote", bootstrap=False)
        self.client = Mock()
        self.build = dict(ownername=r.OWNER, projectname=r.PROJECT, project_dirname=r.PROJECT,
                          submitter=r.OWNER, chroots=[r.CHROOT], id=101, state="succeeded",
                          source_package=dict(name="speakerdesk", version=self.args.version))
        self.client.build_proxy.get_source_build_config.return_value = {
            "source_type": "upload", "source_dict": {"pkg": r.upload_name(self.args)}}
        self.project = dict(full_name=r.FULL, storage="pulp", chroot_repos={r.CHROOT: r.PUBLIC},
                            additional_repos=[], runtime_dependencies=[], packit_forge_projects_allowed=[],
                            **r.SETTINGS)

    def history(self, *builds):
        self.client.build_proxy.get_list.side_effect = [list(builds), []]
        return r.previous_build(self.client, self.args)

    def test_only_exact_existing_upload_can_be_resumed(self):
        self.assertEqual(self.history(self.build), 101)
        for delta in [dict(project_dirname="linux:pr:test"), dict(submitter="other"),
                      dict(state="failed"), dict(chroots=[r.CHROOT, "other"])]:
            with self.subTest(delta=delta), self.assertRaises(r.Stop):
                self.history(self.build | delta)
        with self.assertRaises(r.Stop):
            self.history(self.build | dict(state="failed", source_package={}))
        with self.assertRaises(r.Stop):
            self.history(self.build, self.build | dict(id=102))
        for source in [dict(source_type="rpm_upload"), dict(source_type="upload", source_dict={"pkg": "other.src.rpm"})]:
            self.client.build_proxy.get_source_build_config.return_value.update(source)
            with self.assertRaises(r.Stop):
                self.history(self.build)

    def test_only_empty_repositories_allow_first_submit_without_a_key(self):
        with ExitStack() as stack:
            tmp = Path(stack.enter_context(TemporaryDirectory()))
            self.args.action = "submit"
            self.args.bootstrap = True
            self.args.fingerprint = None
            self.args.srpm = tmp / "source.src.rpm"
            self.args.srpm.write_bytes(b"approved")
            self.args.sha256 = r.digest(self.args.srpm)
            for name in ("identity", "manifest", "run", "project_gate", "prior_version"):
                stack.enter_context(patch.object(r, name))
            stack.enter_context(patch.object(r, "client", return_value=self.client))
            key = stack.enter_context(patch.object(r, "project_key"))
            repo = stack.enter_context(patch.object(r, "repository"))
            builds = self.client.build_proxy
            builds.get_source_build_config.return_value["source_dict"]["pkg"] = r.upload_name(self.args)
            builds.create_from_file.return_value = {"id": 101}
            repo.return_value = ({}, False)
            builds.get_list.side_effect = [[]]
            result = r.execute(self.args, tmp)
            self.assertEqual(result["build_id"], 101)
            self.assertFalse(result["trusted"])
            builds.get_list.side_effect = [[self.build | dict(state="running", source_package={})], []]
            self.assertEqual(r.execute(self.args, tmp)["status"], "resumed")
            builds.get_list.side_effect = [[self.build | dict(source_package=dict(name="other", version="1-1"))], []]
            with self.assertRaises(r.Stop):
                r.execute(self.args, tmp)
            builds.get_list.side_effect = [[self.build], []]
            staged = {f"speakerdesk-0.8.3-4.fc45.{arch}.rpm":"hash" for arch in ("src","x86_64")}
            repo.side_effect = [({}, False), (staged, False)]
            self.assertEqual(r.execute(self.args, tmp)["status"], "resumed")
            for public, staged in [({"old": "hash"}, {"old": "hash"}), ({}, {"other": "new"})]:
                builds.get_list.side_effect = [[]]
                repo.side_effect = [(public, False), (staged, False)]
                with self.assertRaises(r.Stop):
                    r.execute(self.args, tmp)
            key.assert_not_called()
            builds.create_from_file.assert_called_once()

    def test_distless_source_does_not_relax_chroot_identity(self):
        self.build["source_package"]["version"] = "0.8.3-4"
        self.assertEqual(self.history(self.build), 101)
        source = dict(name="batcave-monitor", version="0.2.3-1")
        other = self.build | dict(id=103, source_package=source)
        outputs = [dict(name="batcave-monitor" + suffix, version="0.2.3", release="1.fc45",
                        epoch=None, arch=arch) for suffix, arch in
                   [("", "src"), ("", "x86_64"), ("-debuginfo", "x86_64"), ("-debugsource", "x86_64")]]
        self.client.build_chroot_proxy.get_built_packages.return_value = {"packages": outputs}
        public = {f"{p['name']}-0.2.3-1.fc45.{p['arch']}.rpm": "hash" for p in outputs}
        self.client.build_proxy.get_list.side_effect = [[self.build, other], []] * 3
        self.assertEqual(r.previous_build(self.client, self.args, public), 101)
        outputs[2]["release"] = "1.fc44"
        with self.assertRaises(r.Stop):
            r.previous_build(self.client, self.args, public)
        outputs[2]["release"] = "1.fc45"
        del public["batcave-monitor-debugsource-0.2.3-1.fc45.x86_64.rpm"]
        self.client.build_proxy.get_list.side_effect = [[self.build, other], []]
        with self.assertRaises(r.Stop):
            r.previous_build(self.client, self.args, public)

    def test_unrelated_in_flight_build_blocks_promotion_across_pages(self):
        self.client.build_proxy.get_list.side_effect = [
            [self.build], [self.build | dict(id=102, state="running", source_package={})], []]
        with self.assertRaises(r.Stop):
            r.previous_build(self.client, self.args)

    def test_reject_project_configuration_drift(self):
        r.check_project(self.project)
        for field, value in [("enable_net", True), ("devel_mode", False), ("appstream", False),
                             ("follow_fedora_branching", True), ("chroot_repos", {}),
                             ("packit_forge_projects_allowed", ["unrelated"])]:
            with self.subTest(field=field), self.assertRaises(r.Stop):
                r.check_project(self.project | {field: value})

    def test_repository_delta_rejects_another_package_replacement_or_deletion(self):
        current = {"old": "original"}
        accepted = {"new.src": "src", "new.x86_64": "rpm"}
        self.assertTrue(r.pending(current, current | accepted, accepted))
        self.assertFalse(r.pending(current | accepted, current | accepted, accepted))
        for staged in [accepted, current, current | accepted | {"extra": "new"},
                       current | accepted | {"old": "different"}, current | {"new.src": "src"}]:
            with self.subTest(staged=staged), self.assertRaises(r.Stop):
                r.pending(current, staged, accepted)
        with self.assertRaises(r.Stop):
            r.pending({"new.src": "wrong"}, accepted, accepted)

    def test_promotion_requires_matching_inspection_and_no_unpublished_sibling(self):
        accepted = {"new.src": "src", "new.x86_64": "rpm"}
        proof = dict(action="promote", signed_rpms=accepted, build_id=101, fresh_install=True)
        sibling = self.build | dict(id=102, source_package=dict(name="batcave-monitor", version="0.2.3-1.fc45"))
        proxy = self.client.project_proxy.regenerate_repos
        with TemporaryDirectory() as folder:
            self.args.inspection = Path(folder) / "inspect.json"
            for changes in [dict(build_id=102), dict(fresh_install=False), dict(signed_rpms={})]:
                self.args.inspection.write_text(json.dumps(proof | dict(action="inspect") | changes))
                with self.assertRaises(r.Stop):
                    r.promote(self.client, self.args, proof, {}, accepted)
            self.args.inspection.write_text(json.dumps(proof | dict(action="inspect")))
            self.client.build_proxy.get_list.side_effect = [[self.build, sibling], []]
            with self.assertRaises(r.Stop):
                r.promote(self.client, self.args, proof, {}, accepted)
            proxy.assert_not_called()
            self.client.build_proxy.get_list.side_effect = [[self.build], [], [self.build], []]
            r.promote(self.client, self.args, proof, {}, accepted)
            r.promote(self.client, self.args, proof, accepted, accepted)
            proxy.assert_called_once_with(r.OWNER, r.PROJECT)

    def test_rejects_network_enabled_build_and_extra_output(self):
        self.build["source_package"]["version"] = "0.8.3-4"
        self.client.build_proxy.get.return_value = self.build
        proxy = self.client.build_chroot_proxy
        proxy.get.return_value = dict(state="succeeded", result_url=r.PUBLIC + "00000101-speakerdesk/")
        proxy.get_build_config.return_value = dict(enable_net=True)
        packages = [dict(name="speakerdesk", version="0.8.3", release="4.fc45", epoch=None, arch=arch)
                    for arch in ["src", "x86_64"]]
        proxy.get_built_packages.return_value = dict(packages=packages)
        self.client.build_proxy.get_list.side_effect = [[self.build], []] * 3
        with self.assertRaises(r.Stop):
            r.check_build(self.client, self.args)
        proxy.get_build_config.return_value = dict(enable_net=False)
        r.check_build(self.client, self.args)
        packages.append(packages[0] | dict(name="other"))
        with self.assertRaises(r.Stop):
            r.check_build(self.client, self.args)

    def test_repository_checksum_and_duplicate_names(self):
        package = ('<package><name>speakerdesk</name><arch>x86_64</arch>'
                   '<version epoch="0" ver="0.8.3" rel="4.fc45"/>'
                   f'<checksum type="sha256">{"b" * 64}</checksum></package>')
        for n, tamper in [(1, False), (2, False), (1, True)]:
            payload = gzip.compress(f'<metadata xmlns="rpm">{package * n}</metadata>'.encode())
            digest = hashlib.sha256(payload).hexdigest()
            index = (f'<repomd xmlns="repo"><data type="primary"><checksum type="sha256">{digest}</checksum>'
                     '<location href="repodata/p.xml.gz"/></data></repomd>').encode()
            with patch.object(r, "read_url", side_effect=[index, payload + b"!" * tamper]):
                if n == 1 and not tamper:
                    self.assertEqual(r.repository(r.PUBLIC)[0],
                                     {"speakerdesk-0.8.3-4.fc45.x86_64.rpm": "b" * 64})
                else:
                    with self.assertRaises(r.Stop):
                        r.repository(r.PUBLIC)

    def test_install_refuses_host_before_spawning_processes(self):
        with patch.dict("os.environ", {}, clear=True), patch.object(r.subprocess, "run") as command:
            with self.assertRaises(r.Stop):
                r.require_container()
            command.assert_not_called()

    def test_bad_approval_digest_never_reaches_network_or_rpm(self):
        with TemporaryDirectory() as folder, patch.object(r, "client") as api, patch.object(r, "run") as cmd:
            self.args.srpm = Path(folder) / "test.src.rpm"
            self.args.srpm.write_bytes(b"unexpected source")
            self.args.action = "submit"
            with self.assertRaises(r.Stop):
                r.execute(self.args, Path(folder))
            api.assert_not_called()
            cmd.assert_not_called()
