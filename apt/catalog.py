"""Generate DEP-11 metadata from the desktop files shipped in a verified DEB."""

import configparser
import io
from pathlib import Path
import subprocess
import tarfile
import tempfile
import xml.etree.ElementTree as ET


def read_assets(deb, wanted):
    assets = {}
    with subprocess.Popen(["dpkg-deb", "--fsys-tarfile", deb], stdout=subprocess.PIPE) as proc:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
            for member in archive:
                name = member.name.removeprefix("./")
                if name in wanted:
                    if name in assets or not member.isfile() or member.size > 4 * 1024**2:
                        raise ValueError(f"Unexpected desktop asset: {name}")
                    assets[name] = archive.extractfile(member).read()
        # Drain any padding after the final tar member.
        proc.stdout.read()
        if proc.wait():
            raise ValueError(f"Cannot read {deb}")
    if missing := wanted - assets.keys():
        raise ValueError(f"Missing package assets: {sorted(missing)}")
    return assets


def compose(deb, policy, output):
    app_id = policy.component
    meta = f"usr/share/metainfo/{app_id}.metainfo.xml"
    launcher = f"usr/share/applications/{app_id}.desktop"
    icons = {
        size: f"usr/share/icons/hicolor/{size}x{size}/apps/{app_id}.png"
        for size in (64, 128)
    }
    assets = read_assets(deb, {meta, launcher, *icons.values()})
    component = ET.fromstring(assets[meta])
    desktop = configparser.ConfigParser(interpolation=None)
    desktop.read_string(assets[launcher].decode())
    entry = desktop["Desktop Entry"]
    if component.findtext("id") != app_id or entry["Icon"] != app_id:
        raise ValueError("Unexpected component or desktop icon")
    catalog = ET.Element("components", origin=policy.label.lower(), version="0.16")
    catalog.append(component)
    ET.SubElement(component, "pkgname").text = policy.package
    # AppStream 0.16 in bookworm reads developer_name instead of developer/name.
    if component.find("developer_name") is None and component.findtext("developer/name"):
        ET.SubElement(component, "developer_name").text = component.findtext("developer/name")
    categories = ET.SubElement(component, "categories")
    for name in entry["Categories"].strip(";").split(";"):
        ET.SubElement(categories, "category").text = name

    for size, path in icons.items():
        icon = tarfile.TarInfo(f"{app_id}.png")
        icon.size = len(assets[path])
        with tarfile.open(output / f"icons-{size}x{size}.tar", "w") as archive:
            archive.addfile(icon, io.BytesIO(assets[path]))
        ET.SubElement(component, "icon", type="cached", width=str(size), height=str(size)).text = icon.name

    with tempfile.TemporaryDirectory() as temp:
        source = Path(temp) / "catalog.xml"
        ET.ElementTree(catalog).write(source, encoding="utf-8", xml_declaration=True)
        subprocess.run(["appstreamcli", "convert", source, output / "Components-amd64.yml"], check=True)
