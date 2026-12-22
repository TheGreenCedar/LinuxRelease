"""Offline checks for the signed, data-only Fedora AppStream catalog."""
import gzip
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import xml.etree.ElementTree as ET
import zlib

from fedora import release as r


def png(size):
    def chunk(name, data):
        return struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data))
    image = zlib.compress(bytes((size + 1) * size))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", image) + chunk(b"IEND", b""))


class CatalogRelease(unittest.TestCase):
    def setUp(self):
        self.a = SimpleNamespace(package="thegreencedar-appstream", version="1.0-1.fc45",
                                 action="inspect", build_id=123, sha256="a" * 64)
        self.api = Mock()
        self.results = self.api.build_chroot_proxy.get_built_packages
        self.files = [dict(name=self.a.package, arch=arch, epoch=None, version="1.0", release="1.fc45")
                      for arch in ("src", "noarch")]
        self.results.return_value = dict(packages=self.files)

    def test_exact_output_architectures(self):
        self.assertEqual(set(r.build_outputs(self.api, 123, self.a.package, self.a.version)),
                         {f"{self.a.package}-{self.a.version}.{arch}.rpm" for arch in ("src", "noarch")})
        src, binary = self.files
        for files in ([src], [binary], [src, binary, binary], [src, binary | dict(arch="x86_64")],
                      [src, binary, binary | dict(name=self.a.package + "-debuginfo")]):
            self.results.return_value = dict(packages=files)
            with self.subTest(files=files), self.assertRaises(r.Stop):
                r.build_outputs(self.api, 123, self.a.package, self.a.version)
        self.results.return_value = dict(packages=[f | dict(name="speakerdesk") for f in self.files])
        with self.assertRaises(r.Stop):
            r.build_outputs(self.api, 123, "speakerdesk", self.a.version)

    def test_noarch_source_and_binary_headers(self):
        for arch, suffix in [("src", "1 (none)"), ("noarch", f"(none) {self.a.package}-{self.a.version}.src.rpm")]:
            header = f"{self.a.package} 0 {self.a.version} noarch {suffix}"
            with patch.object(r, "run", return_value=header) as query:
                r.identity(self.a, "file", arch)
                query.return_value = header.replace("noarch", "x86_64")
                with self.assertRaises(r.Stop):
                    r.identity(self.a, "file", arch)

    def test_future_app_build_requires_both_published_catalog_files(self):
        app = SimpleNamespace(package="speakerdesk", version="0.8.3-6.fc45")
        existing = dict(ownername=r.OWNER, projectname=r.PROJECT, project_dirname=r.PROJECT,
                        submitter=r.OWNER, chroots=[r.CHROOT], state="succeeded", id=123,
                        source_package=dict(name=self.a.package, version="1.0-1"))
        self.api.build_proxy.get_list.side_effect = [[existing], []] * 2
        published = {name: "b"*64 for name in r.build_outputs(self.api, 123, self.a.package, self.a.version)}
        self.assertIsNone(r.previous_build(self.api, app, published))
        del published["thegreencedar-appstream-1.0-1.fc45.noarch.rpm"]
        with self.assertRaises(r.Stop):
            r.previous_build(self.api, app, published)

    def make_catalog(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.object(r, "CATALOG_ROOT", root))
        xml = root / "xml/thegreencedar-linux.xml.gz"
        xml.parent.mkdir()
        components = ET.Element("components", origin="thegreencedar-linux", version="1.0")
        for package, app in r.APPS.items():
            c = ET.SubElement(components, "component", type="desktop-application")
            ET.SubElement(c, "id").text = app
            ET.SubElement(c, "pkgname").text = package
            ET.SubElement(c, "launchable", type="desktop-id").text = app + ".desktop"
            ET.SubElement(c, "icon", type="stock").text = app
            for size in ((48, 64, 128) if package == "batcave-monitor" else (64, 128)):
                ET.SubElement(c, "icon", type="cached", width=str(size), height=str(size)).text = app + ".png"
                icon = root / f"icons/thegreencedar-linux/{size}x{size}/{app}.png"
                icon.parent.mkdir(exist_ok=True, parents=True)
                icon.write_bytes(png(size))
        xml.write_bytes(gzip.compress(ET.tostring(components)))
        return xml, components

    def test_catalog_rejects_wrong_component_or_icon(self):
        xml, components = self.make_catalog()
        r.validate_catalog()
        for field in ["id", "pkgname", "launchable", "icon"]:
            with self.subTest(field=field):
                bad = ET.fromstring(ET.tostring(components))
                bad[0].find(field).text = bad[1].find(field).text
                xml.write_bytes(gzip.compress(ET.tostring(bad)))
                with self.assertRaises(r.Stop):
                    r.validate_catalog()
        xml.write_bytes(ET.tostring(components))
        with self.assertRaises(r.Stop):
            r.validate_catalog()
        xml.write_bytes(gzip.compress(ET.tostring(components)))
        icon = r.CATALOG_ROOT / "icons/thegreencedar-linux/128x128/dev.batcave.monitor.png"
        icon.write_bytes(png(64))
        with self.assertRaises(r.Stop):
            r.validate_catalog()
        icon.unlink()
        with self.assertRaises(r.Stop):
            r.validate_catalog()

    def test_public_install_rejects_an_app_or_leftover_files(self):
        self.a.action = "verify"
        binary = Path(r.binary_name(self.a))
        self.assertEqual(binary.name, "thegreencedar-appstream-1.0-1.fc45.noarch.rpm")
        with patch.object(r, "require_container"), patch.object(r.subprocess, "run") as query, \
                patch.object(r, "run") as run:
            installed = set()
            xml, _ = self.make_catalog()
            payload = {path: path.read_bytes() for path in r.CATALOG_ROOT.rglob("*") if path.is_file()}

            def commands(*cmd):
                if cmd[:3] == ("dnf5", "-y", "install"):
                    self.assertEqual(cmd[3:], (f"--from-repo=copr:copr.fedorainfracloud.org:{r.OWNER}:{r.PROJECT}",
                                               self.a.package))
                    installed.add(self.a.package)
                    if problem == "app":
                        installed.add("batcave-monitor")
                    for path, data in payload.items():
                        path.write_bytes(data)
                if cmd[:3] == ("dnf5", "-y", "remove"):
                    installed.remove(self.a.package)
                    for path in payload:
                        if not (problem == "leftover" and path == xml):
                            path.unlink()
                return "a" * 64

            run.side_effect = commands
            query.side_effect = lambda cmd, **kwargs: SimpleNamespace(returncode=int(cmd[-1] not in installed))
            for problem in ("app", "leftover", None):
                with self.subTest(problem=problem):
                    installed.clear()
                    for path in payload:
                        path.unlink(missing_ok=True)
                    if problem:
                        with self.assertRaises(r.Stop):
                            r.install_check(self.a, binary, "key", None)
                    else:
                        r.install_check(self.a, binary, "key", None)
                        self.assertFalse(installed)
                        run.assert_any_call("appstreamcli", "validate", "--no-net", xml)

    def test_inspection_checks_only_catalog_delta_and_preserves_app_outputs(self):
        tmp = Path(self.enterContext(TemporaryDirectory()))
        self.a.srpm = tmp / "source.src.rpm"
        self.a.srpm.write_bytes(b"source")
        self.a.sha256 = r.digest(self.a.srpm)
        self.a.fingerprint = "F" * 40
        for name in ("identity", "manifest", "run", "client", "project_gate", "prior_version"):
            self.enterContext(patch.object(r, name, return_value=None))
        self.enterContext(patch.object(r, "project_key", return_value=("key", self.a.fingerprint)))
        self.enterContext(patch.object(r, "check_build", return_value=("dir", self.files)))
        names = r.build_outputs(self.api, 123, self.a.package, self.a.version)
        outputs = dict.fromkeys(names, "c" * 64)
        self.enterContext(patch.object(r, "signed_outputs", return_value=outputs))
        current = {f"{app}-1.0-1.fc45.x86_64.rpm": "a" * 64 for app in r.APPS}
        with patch.object(r, "repository") as repo, patch.object(r, "install_check") as install:
            repo.side_effect = [(current, False), (outputs, False), (current, False), (current | outputs, False)]
            with self.assertRaises(r.Stop):
                r.execute(self.a, tmp)
            install.assert_not_called()
            evidence = r.execute(self.a, tmp)
            self.assertEqual(evidence["signed_rpms"], outputs)
            self.assertEqual(evidence["catalog_components"], r.APPS)
            self.assertIs(evidence["applications_installed"], False)
            self.assertNotIn("appstream_id", evidence)
            install.assert_called_once_with(self.a, tmp / r.binary_name(self.a), "key", None)
