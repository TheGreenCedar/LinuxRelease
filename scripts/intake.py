"""Review completed producer runs and fetch only registered packages."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import zipfile

from .handoff import APPS, BRANCHES, LIMIT, ROOT, VERSION, names, require, save, sha, verify, inventory

POLICY = ROOT / "policy"
OWNER = 14635636
HEX = r"[0-9a-f]{64}"
# Pre-integration, immutable release. No other branch is grandfathered.
FIRST = ("batcave", "0.2.3-1", "3483247b29fe3395de0609c357df00e8023a66d7", 50557257223,
         1, "codex/linux-distribution-ci", "push", {"id": 490058897, "tag": "linux-0.2.3-1"})


def api(app, path):
    return json.loads(subprocess.check_output(
        ["gh", "api", f"repos/{APPS[app]['repository']}/{path}"], timeout=60))


def context(app, run_id, run, *, legacy=False):
    policy = APPS[app]
    for field in ("repository", "head_repository"):
        repo = run[field]
        require(repo["id"] == policy["repository_id"] and repo["full_name"] == policy["repository"],
                "unexpected source repository")
    require(run["id"] == run_id and run["status"] == "completed" and run["conclusion"] == "success",
            "producer run must be complete and successful")
    require(run["path"] == policy["workflow"] and run["event"] in {"push", "workflow_dispatch"},
            "unexpected producer workflow or trigger")
    require(all(run[field]["id"] == OWNER for field in ("actor", "triggering_actor")),
            "only owner runs can be registered")
    require(re.fullmatch("[0-9a-f]{40}", run["head_sha"]) and
            (run["head_branch"] in BRANCHES or (legacy and run_id == FIRST[3])), "unexpected source")
    return dict(app=app, source=run["head_sha"], run=run_id, attempt=run["run_attempt"],
                branch=run["head_branch"], event=run["event"])


def identity(record):
    body = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(body).hexdigest()


def require_current(revision):
    latest = subprocess.check_output(["gh", "api", "repos/TheGreenCedar/LinuxRelease/git/ref/heads/main",
                                      "--jq", ".object.sha"], text=True).strip()
    require(re.fullmatch("[a-f0-9]{40}", revision) and latest == revision,
            "LinuxRelease has moved, review its current approvals and pin")


def authorize(record, destination, grants=None):
    """An owner-approved registration for exactly one app, version and destination."""
    if grants is None:
        grants = json.loads((POLICY / "approvals.json").read_text())
    expected = dict(app=record["app"], version=record["version"], destination=destination)
    matches = [g for g in grants if all(g.get(k) == v for k, v in expected.items())]
    require(len(matches) == 1, f"expected exactly one approval for {destination}")
    grant = matches[0]
    require(record["branch"] == "main" or "release" in record, "test branch cannot be published")
    require(grant.get("record_sha256") == identity(record) and
            grant.get("qa") == f"https://github.com/{record['repository']}/actions/runs/{record['run']}",
            "approval must bind the reviewed record and QA evidence")
    require(destination in {"github", "copr-submit", "copr-promote", "apt"}, "unsupported destination")
    require(destination != "apt" or "bookworm" in APPS[record["app"]]["targets"], "APT is not enabled")
    if destination == "copr-promote":
        require(type(grant.get("build_id")) is int and grant["build_id"] > 0 and
                re.fullmatch(HEX, grant.get("inspection_sha256", "")),
                "missing approved COPR build or signed inspection")
    return grant


def validate_registration(record, app, version):
    policy = APPS[app]
    require(record["schema"] == 1 and record["public_ready"] is False and
            record["app"] == app and record["repository"] == policy["repository"] and
            record["version"] == version and re.fullmatch(VERSION, version), "invalid candidate identity")
    require(re.fullmatch("[0-9a-f]{40}", record["source"]) and
            all(type(record[k]) is int and record[k] > 0 for k in ("run", "attempt")), "invalid source or run")
    if "release" in record:
        require(tuple(record[k] for k in ("app", "version", "source", "run", "attempt", "branch",
                                           "event", "release")) == FIRST, "unauthorized historical release")
    else:
        require(record["branch"] in BRANCHES and record["event"] in {"push", "workflow_dispatch"},
                "invalid producer")
        require(set(record["artifacts"]) == set(policy["targets"]), "incomplete artifact set")
        for info in record["artifacts"].values():
            require(type(info["id"]) is int and info["id"] > 0 and re.fullmatch(HEX, info["sha256"])
                    and 0 < info["bytes"] <= 2 * LIMIT, "invalid artifact")
    expected = {path for target in policy["targets"] for path in names(app, version, target)}
    require(set(record["files"]) == expected, "incomplete or additional packages")
    for info in record["files"].values():
        require(re.fullmatch(HEX, info["sha256"]) and 0 < info["bytes"] <= LIMIT, "invalid package")


def registered(app, version):
    require(app in APPS and re.fullmatch(VERSION, version), "unregistered app or version")
    record = json.loads((POLICY / "candidates" / f"{app}-{version}.json").read_text())
    validate_registration(record, app, version)
    return record


def check_file(path, info):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size == info["bytes"]
            and sha(path) == info["sha256"], f"digest or size mismatch for {path.name}")


def unpack(path, dest, allowed):
    """Read a flat package bundle only. Never call extractall on producer data."""
    with zipfile.ZipFile(path) as z:
        entries = z.infolist()
        require(len(entries) == len(allowed) and set(z.namelist()) == allowed, "wrong archive members")
        for entry in entries:
            mode = entry.external_attr >> 16
            require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]+", entry.filename)
                    and entry.orig_filename == entry.filename and stat.S_IFMT(mode) in (0, stat.S_IFREG)
                    and 0 < entry.file_size <= (16384 if entry.filename == "candidate.json" else LIMIT),
                    "unsafe artifact entry")
        dest.mkdir()
        for entry in entries:
            with z.open(entry) as src, (dest / entry.filename).open("xb") as out:
                shutil.copyfileobj(src, out)


def download(app, artifact, dest):
    """Use the authenticated GitHub CLI. Never pass credentials to downloaded code."""
    with dest.open("xb") as stream:
        subprocess.run(["gh", "api", f"repos/{APPS[app]['repository']}/actions/artifacts/{artifact['id']}/zip"],
                       stdout=stream, timeout=600, check=True)
    check_file(dest, artifact)


def from_actions(app, ctx, directory, expected=None):
    policy = APPS[app]
    query = api(app, f"actions/runs/{ctx['run']}/artifacts?per_page=100")
    require(query["total_count"] == len(query["artifacts"]), "ambiguous run, more than 100 artifacts")
    handoffs = [a for a in query["artifacts"] if a["name"].startswith("linuxrelease-")]
    actual = {a["name"].removeprefix("linuxrelease-"): a for a in handoffs}
    require(len(handoffs) == len(actual) and set(actual) == set(policy["targets"]),
            "expected exactly one artifact per registered target")
    record = dict(ctx, schema=1, public_ready=False, repository=policy["repository"], files={}, artifacts={})
    for target, artifact in sorted(actual.items()):
        origin = artifact["workflow_run"]
        require(not artifact["expired"] and origin["id"] == ctx["run"] and origin["head_sha"] == ctx["source"]
                and origin["head_branch"] == ctx["branch"] and
                origin["head_repository_id"] == origin["repository_id"] == policy["repository_id"],
                "artifact expired or belongs to a different run")
        require(type(artifact["id"]) is int and re.fullmatch("sha256:" + HEX, artifact["digest"])
                and 0 < artifact["size_in_bytes"] <= 2 * LIMIT, "missing artifact identity")
        info = dict(id=artifact["id"], sha256=artifact["digest"][7:], bytes=artifact["size_in_bytes"])
        if expected:
            require(expected["artifacts"][target] == info, "artifact was replaced")
        record["artifacts"][target] = info
        with tempfile.TemporaryDirectory() as tmp:
            path, extracted = Path(tmp) / "artifact.zip", Path(tmp) / "package"
            download(app, info, path)
            with zipfile.ZipFile(path) as z:
                require(z.getinfo("candidate.json").file_size <= 16384, "oversized manifest")
                receipt = json.loads(z.read("candidate.json"))
            version = record.setdefault("version", receipt["version"])
            require(receipt["version"] == version, "producer versions disagree")
            unpack(path, extracted, {"candidate.json", *names(app, version, target)})
            verify(receipt, ctx, target, extracted)
            for name, entry in receipt["files"].items():
                shutil.move(extracted / name, directory / name)
                record["files"][name] = entry
    validate_registration(record, app, record["version"])
    if expected:
        require(record == expected, "reviewed candidate has changed")
    return record

def from_release(record, directory, targets):
    """Read the already shipped pre-LinuxRelease packages by exact tag, source and hash."""
    app = record["app"]
    tag = record["release"]["tag"]
    release = api(app, f"releases/tags/{tag}")
    ref = api(app, f"git/ref/tags/{tag}")
    require(release["id"] == record["release"]["id"] and release["immutable"] and not release["draft"]
            and release["tag_name"] == tag and ref["object"]["type"] == "commit"
            and ref["object"]["sha"] == record["source"], "immutable release or source tag changed")
    assets = {asset["name"]: asset for asset in release["assets"]}
    require(len(assets) == len(release["assets"]) and set(assets) == {"SHA256SUMS.txt", *record["files"]},
            "historical assets changed")
    for target in targets:
        for name in names(app, record["version"], target):
            info = record["files"][name]
            require(assets[name]["digest"] == "sha256:" + info["sha256"] and assets[name]["size"] == info["bytes"],
                    "release metadata changed")
            url = f"https://github.com/{record['repository']}/releases/download/{tag}/{name}"
            dest = directory / name
            subprocess.run(["curl", "-fsSL", "--retry", "3", "--proto", "=https", "--max-time", "300",
                            "--max-filesize", str(info["bytes"]), "-o", dest, url], check=True)
            check_file(dest, info)
        inventory(app, record["version"], target, directory)
    return record


def checksums(record, output):
    text = "".join(f"{meta['sha256']}  {name}\n" for name, meta in sorted(record["files"].items()))
    output.write_text(text, encoding="ascii")


def intake(app, out, *, run_id=None, version=None, apt_only=False):
    record = registered(app, version) if version else None
    if record:
        run_id = record["run"]
    require(run_id and run_id > 0, "expected a positive run ID")
    ctx = context(app, run_id, api(app, f"actions/runs/{run_id}"), legacy=bool(record and "release" in record))
    if record:
        require(all(record[k] == v for k, v in ctx.items()), "producer identity or attempt changed")
    require(not out.exists() and not out.is_symlink(), "use a fresh output directory")
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        root = Path(tmp) / "verified"
        directory = root / "packages"
        directory.mkdir(parents=True)
        if record and "release" in record:
            targets = [t for t in APPS[app]["targets"] if t != "fedora" or not apt_only]
            record = from_release(record, directory, targets)
        else:
            record = from_actions(app, ctx, directory, record)
        save(root / "candidate.json", record)
        checksums(record, root / "SHA256SUMS.txt")
        root.rename(out)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", choices=sorted(APPS), required=True)
    select = parser.add_mutually_exclusive_group(required=True)
    select.add_argument("--run", type=int, help="Review a new, successful producer run")
    select.add_argument("--version", help="Fetch an exact registration from policy/candidates")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--apt-only", action="store_true", help="Skip pre-integration RPM downloads")
    args = parser.parse_args()
    record = intake(args.app, args.out, run_id=args.run, version=args.version, apt_only=args.apt_only)
    print(f"Reviewed {record['app']} {record['version']} from {record['source']}")
    print(f"Record SHA-256 {identity(record)}")
    print("No approval granted and no publication attempted.")


if __name__ == "__main__":
    main()
