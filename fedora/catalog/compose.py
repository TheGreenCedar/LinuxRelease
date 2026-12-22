"""Compose a reproducible catalog source archive from verified public COPR binaries."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
POLICY = HERE.parents[1] / "policy"
ORIGIN = "thegreencedar-linux"


def check(ok, message):
    if not ok:
        raise ValueError(message)


def prepare(packages, key, root):
    apps = json.loads((POLICY / "apps.json").read_text())
    pin = json.loads((POLICY / "copr.json").read_text())["fingerprint"]
    registry = json.loads((HERE / "sources.json").read_text())
    db = root.parent / "db"
    db.mkdir()
    rpmkeys = ["rpmkeys", "--dbpath", db]
    subprocess.run([*rpmkeys, "--import", key], check=True)
    mapping = {}
    for app, package in apps.items():
        if "fedora" not in package["targets"]:
            continue
        name, cid = package["package"], package["app_id"]
        record = registry[app]
        rpm = packages / f"{name}-{record['version']}.fc45.x86_64.rpm"
        with rpm.open("rb") as f:
            check(hashlib.file_digest(f, "sha256").hexdigest() == record["sha256"], "Changed RPM")
        result = subprocess.check_output([*rpmkeys, "-Kv", rpm], text=True, env={**os.environ,"LC_ALL":"C"})
        check(f"signature, key fingerprint: {pin.lower()}: OK" in result, "Unexpected signing key")
        paths = [f"./usr/share/metainfo/{cid}.metainfo.xml", f"./usr/share/applications/{cid}.desktop",
                 f"./usr/share/icons/hicolor/*/apps/{cid}.png", f"./usr/share/licenses/{name}/LICENSE"]
        with subprocess.Popen(["rpm2cpio", rpm.resolve()], stdout=subprocess.PIPE) as src:
            subprocess.run(["cpio", "-id", "--quiet", "--no-absolute-filenames", *paths],
                           cwd=root, stdin=src.stdout, check=True)
            check(src.wait() == 0, "RPM extraction failed")
        mapping[cid] = name
    return mapping


def bind(xml, mapping):
    doc = ET.fromstring(gzip.decompress(xml.read_bytes()))
    doc.set("origin", ORIGIN)
    components = doc.findall("component")
    check(sorted(c.findtext("id") for c in components) == sorted(mapping), "Missing or duplicate components")
    for c in components:
        cid = c.findtext("id")
        check(c.get("type") == "desktop-application" and
              c.findtext("launchable[@type='desktop-id']") == cid + ".desktop", "Bad desktop identity")
        check(c.find("pkgname") is None, "Unexpected package binding")
        ET.SubElement(c, "pkgname").text = mapping[cid]
        for size in (64, 128):
            icon = c.find(f"icon[@type='cached'][@width='{size}'][@height='{size}']")
            check(icon is not None and icon.text == cid + ".png", "Missing icon")
            check((xml.parent.parent / "icons" / ORIGIN / f"{size}x{size}" / icon.text).is_file(), "Missing PNG")
    doc[:] = sorted(components, key=lambda c: c.findtext("id"))
    ET.indent(doc)
    xml.write_bytes(gzip.compress(ET.tostring(doc, encoding="utf-8", xml_declaration=True), mtime=0))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("packages", type=Path)
    parser.add_argument("key", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--composer", default="appstreamcli", help="appstreamcli or appstreamcli-compose")
    args = parser.parse_args()
    with TemporaryDirectory() as td:
        root = Path(td) / "root"
        root.mkdir()
        mapping = prepare(args.packages, args.key, root)
        target = Path(td) / "thegreencedar-appstream-1.0"
        target.mkdir()
        command = [args.composer] if args.composer.endswith("-compose") else [args.composer, "compose"]
        subprocess.run([*command, "--no-net", "--origin=" + ORIGIN, "--result-root=" + td, root], check=True)
        shutil.move(Path(td) / "usr/share/swcatalog", target / "swcatalog")
        bind(target / "swcatalog/xml" / (ORIGIN + ".xml.gz"), mapping)
        for name in mapping.values():
            shutil.copyfile(root / "usr/share/licenses" / name / "LICENSE", target / ("LICENSE." + name))
        args.out.mkdir(exist_ok=True, parents=True)
        path = args.out / (target.name + ".tar.gz")
        with path.open("wb") as out, gzip.GzipFile(filename="", fileobj=out, mode="wb", mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w|") as tar:
                for item in sorted(target.rglob("*")):
                    if item.is_file():
                        info = tarfile.TarInfo(item.relative_to(target.parent).as_posix())
                        info.size = item.stat().st_size
                        with item.open("rb") as f:
                            tar.addfile(info, f)


if __name__ == "__main__":
    main()
