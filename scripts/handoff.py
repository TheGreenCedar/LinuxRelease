"""Shared, credential-free producer action and package identity checks."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
APPS = json.loads((ROOT / "policy/apps.json").read_text())
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+-[1-9][0-9]*"
LIMIT = 512 * 1024 * 1024
BRANCHES = {"main", "codex/linuxrelease"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def save(path, record):
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def producer_context():
    env = os.environ
    app = next((key for key, value in APPS.items() if value["repository"] == env["GITHUB_REPOSITORY"]), None)
    require(app, "unregistered producer")
    policy, ref = APPS[app], env["GITHUB_REF"]
    require(str(policy["repository_id"]) == env["GITHUB_REPOSITORY_ID"], "wrong repository ID")
    require(ref in {"refs/heads/" + b for b in BRANCHES}, "use the registered producer branch")
    expected = f"{policy['repository']}/{policy['workflow']}@{ref}"
    require(env["GITHUB_WORKFLOW_REF"] == expected, "unexpected producer workflow")
    event = env["GITHUB_EVENT_NAME"]
    require(event in {"push", "workflow_dispatch"}, "unsupported event")
    require(re.fullmatch(r"[a-f0-9]{40}", env["GITHUB_SHA"]), "invalid source")
    return dict(app=app, source=env["GITHUB_SHA"], run=int(env["GITHUB_RUN_ID"]),
                attempt=int(env["GITHUB_RUN_ATTEMPT"]), branch=ref[11:], event=event)


def names(app, version, target):
    policy = APPS[app]
    require(target in policy["targets"] and re.fullmatch(VERSION, version), "unknown target or version")
    package = policy["package"]
    if target == "fedora":
        return [f"{package}-{version}.fc45.{arch}.rpm" for arch in ("src", "x86_64")]
    # GitHub release assets use a dot. The package control field still uses a tilde.
    return [f"{package}_{version}.{target}_amd64.deb"]


def check_package(app, version, target, path):
    """Inspect headers without installing packages or executing their scripts."""
    package = APPS[app]["package"]
    source = names(app, version, target)[0]
    if target == "fedora":
        fmt = "%{NAME}|%{EPOCHNUM}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SOURCERPM}|%{SOURCEPACKAGE}"
        value = subprocess.check_output(["rpm", "-qp", "--qf", fmt, path.resolve()], text=True).strip()
        kind = "(none)|1" if path.name == source else source + "|(none)"
        expected = f"{package}|0|{version.replace('-', '|')}.fc45|x86_64|{kind}"
        require(value == expected, "RPM header does not match the registered package, architecture or source")
    else:
        distribution = "debian" if target in {"bookworm", "trixie"} else "ubuntu"
        fields = {"Package": package, "Version": version + "~" + target, "Architecture": "amd64",
                  "X-BatCave-Distribution": distribution + "/" + target}
        for field, expected in fields.items():
            value = subprocess.check_output(["dpkg-deb", "--field", path.resolve(), field], text=True)
            require(value.strip() == expected, f"unexpected DEB {field}")


def inventory(app, version, target, directory):
    result = {}
    for name in names(app, version, target):
        path = directory / name
        require(path.is_file() and not path.is_symlink(), f"missing or linked package {name}")
        size = path.stat().st_size
        require(0 < size <= LIMIT, "package outside size limit")
        check_package(app, version, target, path)
        result[name] = {"bytes": size, "sha256": sha(path)}
    return result


def manifest(context, target, version, directory):
    return {**context, "schema": 1, "public_ready": False, "version": version, "target": target,
            "files": inventory(context["app"], version, target, directory)}


def produce(context, target, directory, output):
    app = context["app"]
    require(target in APPS[app]["targets"], "target not registered")
    files = list(directory.iterdir())
    require(files and all(p.is_file() and not p.is_symlink() for p in files),
            "expected regular package files only")
    pattern = re.escape(APPS[app]["package"]) + r"[-_](" + VERSION + r")[.~]"
    match = re.match(pattern, files[0].name)
    require(match, "unrecognized package filename")
    version = match.group(1)
    normalized = {p.name.replace("~", "."): p for p in files}
    require(len(normalized) == len(files) and set(normalized) == set(names(app, version, target)),
            "missing, inconsistent or additional package")
    require(all("~" not in p.name or p.name == name.replace("." + target + "_", "~" + target + "_")
                for name, p in normalized.items()), "unsupported filename")
    output.mkdir(parents=True)
    for name, path in normalized.items():
        shutil.copyfile(path, output / name)
    record = manifest(context, target, version, output)
    save(output / "candidate.json", record)
    return record


def verify(record, context, target, directory):
    expected = manifest(context, target, record["version"], directory)
    require(record == expected, "candidate origin, inventory or hash mismatch")
    require({p.name for p in directory.iterdir()} == {"candidate.json", *expected["files"]},
            "unexpected artifact contents")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument("--target", default="fedora")
    args = parser.parse_args()
    root = Path(os.environ["GITHUB_WORKSPACE"]).resolve()
    require(args.directory.resolve().is_relative_to(root), "package directory outside workspace")
    out = Path(os.environ["RUNNER_TEMP"]) / "linuxrelease" / args.target
    record = produce(producer_context(), args.target, args.directory, out)
    print(json.dumps(record, indent=2, sort_keys=True))
    with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
        print(f"directory={out}", file=stream)


if __name__ == "__main__":
    main()
