"""Run the COPR adapter on a verified source, with write credentials isolated from install tests."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess

from fedora import release
from .handoff import APPS, ROOT, names, require, sha
from .intake import (HEX, OWNER, POLICY, authorize, check_file, identity, registered,
                     require_current, validate_registration)

WRITES = {"setup", "submit", "promote"}
READS = {"dry-run", "key", "inspect", "verify"}
IMAGE = "linuxrelease-fedora:45"


def current_checkout(env):
    require(env["GITHUB_REPOSITORY"] == "TheGreenCedar/LinuxRelease"
            and env["GITHUB_REPOSITORY_ID"] == "1504460513" and env["GITHUB_REF"] == "refs/heads/main"
            and env["GITHUB_ACTOR_ID"] == str(OWNER) and env["GITHUB_TRIGGERING_ACTOR"] == "TheGreenCedar"
            and env["GITHUB_EVENT_NAME"] == "workflow_dispatch", "expected manual owner run on LinuxRelease main")
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    require(revision == env["GITHUB_SHA"], "wrong workflow revision")
    require_current(revision)


def approval(mode, record, key, build, evidence, grants=None):
    grant = authorize(record, "copr-" + mode, grants)
    if mode == "submit" and grant.get("bootstrap") is True:
        require(key is None, "bootstrap cannot override an approved key")
        return True
    require(key and re.fullmatch(r"[0-9A-F]{40}|[0-9A-F]{64}", key), "approve the COPR fingerprint first")
    if mode == "promote":
        require(evidence and str(grant["build_id"]) == build and evidence["build_id"] == grant["build_id"]
                and evidence["fingerprint"] == key and identity(evidence) == grant["inspection_sha256"],
                "the build, key or inspected RPM set differs from its approval")
    return False


def paired_approval(proof, key, grants=None):
    """Authorize the earlier inspected sibling independently of the current build."""
    app, = [name for name, meta in APPS.items() if meta["package"] == proof["package"]]
    version = proof["version"].removesuffix(".fc45")
    rec = registered(app, version)
    source = names(app, version, "fedora")[0]
    require(proof["action"] == "inspect" and proof["sha256"] == rec["files"][source]["sha256"],
            "paired inspection is not for the registered source")
    approval("promote", rec, key, str(proof["build_id"]), proof, grants)
    return identity(proof)


def catalog_source(version):
    """The catalog is built here, without a separate producer workflow."""
    record = json.loads((POLICY / "catalog.json").read_text())
    require(version == record["version"] and release.valid_release(release.CATALOG, version + ".fc45")
            and re.fullmatch(HEX, record["sha256"]), "invalid catalog registration")
    source = ROOT / "fedora/catalog" / f"{release.CATALOG}-{version}.fc45.src.rpm"
    require(source.is_file() and not source.is_symlink() and sha(source) == record["sha256"],
            "catalog source differs from its registration")
    return record, release.CATALOG, source, record["sha256"]


def catalog_approval(mode, record, key, build, evidence):
    grant = record["approval"]
    expected = dict(action=mode, sha256=record["sha256"])
    if mode == "promote":
        require(isinstance(grant, dict) and type(grant.get("build_id")) is int
                and str(grant["build_id"]) == build and isinstance(evidence, dict),
                "expected an approved catalog build and inspection")
        expected.update(build_id=int(build), inspection_sha256=identity(evidence))
        version = record["version"] + ".fc45"
        stem = f"{release.CATALOG}-{version}"
        fields = dict(action="inspect", project=release.FULL, chroot=release.CHROOT,
                      package=release.CATALOG, version=version, sha256=record["sha256"],
                      upload=f"{record['sha256']}-{stem}.src.rpm", fingerprint=key,
                      catalog_components=release.APPS)
        rpms = evidence.get("signed_rpms")
        require(all(evidence.get(k) == v for k, v in fields.items())
                and type(evidence.get("build_id")) is int and evidence["build_id"] == int(build)
                and evidence.get("fresh_install") is True and evidence.get("removal") is True
                and evidence.get("applications_installed") is False and "upgrade_from" in evidence
                and (evidence["upgrade_from"] is None or release.valid_release(release.CATALOG, evidence["upgrade_from"]))
                and isinstance(rpms, dict) and rpms.keys() == {stem + ".src.rpm", stem + ".noarch.rpm"}
                and all(isinstance(value, str) and re.fullmatch(HEX, value) for value in rpms.values()),
                "invalid catalog inspection")
    require(grant == expected, "catalog operation differs from its approval")


def producer_source(mode, app, env):
    candidate = json.loads(Path("out/candidate.json").read_text())
    version = candidate["version"]
    validate_registration(candidate, app, version)
    if mode != "dry-run":
        require(registered(app, env["VERSION"]) == candidate, "source changed after review")
    name = names(app, version, "fedora")[0]
    info = candidate["files"][name]
    source = ROOT / "out/packages" / name
    check_file(source, info)
    return candidate, APPS[app]["package"], source, info["sha256"]


def inputs(mode, env, receipts):
    if mode in {"key", "setup"}:
        return [], []
    app, build = env["APP"], env.get("BUILD_ID", "")
    if app == "catalog":
        candidate, package, source, digest = catalog_source(env["VERSION"])
    else:
        candidate, package, source, digest = producer_source(mode, app, env)
    version = candidate["version"] + ".fc45"
    args = ["--package", package, "--version", version, "--sha256", digest, "--srpm", "/source.src.rpm"]
    mounts = ["-v", f"{source}:/source.src.rpm:ro"]
    if mode == "dry-run":
        return args, mounts
    policy = json.loads((POLICY / "copr.json").read_text())
    key = policy["fingerprint"]
    if app == "catalog":
        require(not policy.get("staging"), "catalog requires a separate release")
    if mode in {"inspect", "promote", "verify"}:
        require(re.fullmatch("[1-9][0-9]*", build), "expected an exact COPR build ID")
        args += ["--build-id", build]
    evidence = None
    if mode == "promote":
        evidence = json.loads((receipts / "inspect.json").read_text())
        args += ["--inspection", "/receipts/inspect.json"]
        plan = policy.get("staging")
        if plan:
            require((plan["package"], plan["version"], plan["sha256"]) == (package, version, digest),
                    "promote the pair using the second inspected candidate")
            args += ["--paired-inspection", paired_approval(plan["inspection"], key)]
    if mode in WRITES:
        if app == "catalog":
            catalog_approval(mode, candidate, key, build, evidence)
        elif approval(mode, candidate, key, build, evidence):
            return [*args, "--bootstrap"], mounts
    require(key and re.fullmatch(r"[0-9A-F]{40}|[0-9A-F]{64}", key), "missing COPR key pin")
    return [*args, "--fingerprint", key], mounts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=sorted(READS | WRITES))
    parser.add_argument("--check-approval", action="store_true")
    options = parser.parse_args()
    mode = options.mode
    config = os.environ.pop("COPR_CONFIG", None)
    receipts = ROOT / "out/receipts"
    receipts.mkdir(exist_ok=True, parents=True)
    args, mounts = inputs(mode, os.environ, receipts)
    if options.check_approval:
        require(mode in {"submit", "promote"} and os.environ["APP"] == "catalog"
                and config is None, "expected credential-free catalog preflight")
        return
    command = ["docker", "run", "--rm", "-v", f"{ROOT}/fedora:/toolkit/fedora:ro",
               "-v", f"{POLICY}:/toolkit/policy:ro", "-v", f"{receipts}:/receipts", *mounts]
    use = ["python3", "-B", "fedora/release.py", mode, *args, "--evidence", f"/receipts/{mode}.json"]
    if mode in WRITES:
        require(config, "configure COPR_CONFIG in the copr environment")
        current_checkout(os.environ)
        # GitHub masks the multiline secret as one value. Never write it to the checkout,
        # place it on a command line or print an API exception containing request details.
        command += ["-i", "--tmpfs", "/root/.config:mode=0700", IMAGE, "bash", "-ec",
                    'umask 077; cat > /root/.config/copr; umask 022; exec "$@"', "copr"]
    else:
        require(config is None, "install checks cannot receive a COPR credential")
        if mode == "dry-run":
            command += ["--network", "none"]
        command += ["-e", "LINUXRELEASE_DISPOSABLE=1", IMAGE]
    subprocess.run([*command, *use], check=True, input=config, text=True)
    evidence = json.loads((receipts / f"{mode}.json").read_text())
    if mode == "inspect":
        print("Inspection SHA-256", identity(evidence))


if __name__ == "__main__":
    main()
