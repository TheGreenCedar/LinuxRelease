"""Run the COPR adapter on a verified source, with write credentials isolated from install tests."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess

from .handoff import APPS, ROOT, names, require
from .intake import (OWNER, POLICY, authorize, check_file, identity, registered,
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


def inputs(mode, env, receipts):
    """Use data from the producer only for a source dry run. Other actions require a registration."""
    if mode in {"key", "setup"}:
        return [], []
    app, build = env["APP"], env.get("BUILD_ID", "")
    candidate = json.loads(Path("out/candidate.json").read_text())
    version = candidate["version"]
    validate_registration(candidate, app, version)
    if mode != "dry-run":
        require(registered(app, env["VERSION"]) == candidate, "source changed after review")
    name = names(app, version, "fedora")[0]
    info = candidate["files"][name]
    source = ROOT / "out/packages" / name
    check_file(source, info)
    args = ["--package", APPS[app]["package"], "--version", version + ".fc45",
            "--sha256", info["sha256"], "--srpm", "/source.src.rpm"]
    mounts = ["-v", f"{source}:/source.src.rpm:ro"]
    if mode == "dry-run":
        return args, mounts
    policy = json.loads((POLICY / "copr.json").read_text())
    key = policy["fingerprint"]
    if mode in {"inspect", "promote", "verify"}:
        require(re.fullmatch("[1-9][0-9]*", build), "expected an exact COPR build ID")
        args += ["--build-id", build]
    evidence = None
    if mode == "promote":
        evidence = json.loads((receipts / "inspect.json").read_text())
        args += ["--inspection", "/receipts/inspect.json"]
        plan = policy.get("staging")
        if plan:
            require((plan["package"], plan["version"], plan["sha256"]) ==
                    (APPS[app]["package"], version + ".fc45", info["sha256"]),
                    "promote the pair using the second inspected candidate")
            args += ["--paired-inspection", paired_approval(plan["inspection"], key)]
    if mode in WRITES and approval(mode, candidate, key, build, evidence):
        return [*args, "--bootstrap"], mounts
    require(key and re.fullmatch(r"[0-9A-F]{40}|[0-9A-F]{64}", key), "missing COPR key pin")
    return [*args, "--fingerprint", key], mounts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=sorted(READS | WRITES))
    mode = parser.parse_args().mode
    config = os.environ.pop("COPR_CONFIG", None)
    receipts = ROOT / "out/receipts"
    receipts.mkdir(exist_ok=True, parents=True)
    args, mounts = inputs(mode, os.environ, receipts)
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
