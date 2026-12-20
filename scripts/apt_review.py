"""Check the signed public baseline and upgrade to the reviewed DEB in disposable containers."""
import json
from pathlib import Path
import subprocess

from .apt_workflow import APP, archive, package_set
from .handoff import ROOT, save
from .intake import checksums, registered, validate_registration


def review(out, site):
    record = json.loads((out / "candidate.json").read_text())
    validate_registration(record, APP, record["version"])
    targets = package_set(record)
    current = archive.current(site, targets)
    first = targets[0][0]
    index = archive.fields(site / first.target / "dists" / first.suite / archive.PACKAGES)
    version = index["Version"].removesuffix("~" + first.suite)
    existing = registered(APP, version)
    archive.validate(site, package_set(existing), signed=True, historical=True, deep=True)
    sums = out / "public-SHA256SUMS.txt"
    checksums(existing, sums)
    images = []
    for target, sha in targets:
        image = target.target.replace("/", ":")
        print(f"Testing {image} from {version} to {record['version']}", flush=True)
        cmd = ["bash", ROOT / "apt/check-public.sh", image, version, sums]
        if not current:
            cmd += [out / "packages" / target.asset, sha]
        subprocess.run(cmd, check=True)
        images.append(image)
    save(out / "receipts/apt.json", dict(public_version=version, images=images, install=True, removal=True,
                                        local_upgrade_to=None if current else record["version"]))


if __name__ == "__main__":
    review(Path("out"), Path("current/apt"))
