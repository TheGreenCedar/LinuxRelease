"""Plan a Linux-only GitHub release offline. Only --publish can change GitHub."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from . import intake
from .handoff import APPS, ROOT, require, sha

SUMS = "SHA256SUMS.txt"


def api(path, *args):
    return json.loads(subprocess.check_output(
        ["gh", "api", "--hostname", "github.com", path, *args],
        stderr=subprocess.PIPE, timeout=600))


def guard(record, revision=None):
    def git(*args):
        return subprocess.check_output(["git", "-C", ROOT, *args], text=True).strip()

    require("release" not in record, "historical releases are read-only")
    require(os.getenv("GH_HOST", "github.com") == "github.com" and not os.getenv("GH_DEBUG"),
            "use github.com with CLI debug logging disabled")
    require(git("branch", "--show-current") == "main" and not git("status", "--porcelain", "-uall"),
            "expected a clean LinuxRelease main checkout")
    head = git("rev-parse", "HEAD")
    require(revision in (None, head), "checkout changed during publication")
    intake.require_current(head)
    require(intake.registered(record["app"], record["version"]) == record, "registration changed")
    intake.authorize(record, "github")
    require(api("user")["id"] == intake.OWNER, "GitHub CLI must be signed in as the owner")
    repo = api("repos/" + record["repository"])
    require(repo["id"] == APPS[record["app"]]["repository_id"] and repo["full_name"] == record["repository"]
            and repo["owner"]["id"] == intake.OWNER and not repo["private"] and repo["permissions"]["push"],
            "expected the registered public repository and write access")
    return head


def draft(repo, metadata, expected_id=None):
    tag = metadata["tag_name"]
    refs = api(f"{repo}/git/matching-refs/tags/{tag}")
    require(all(ref["ref"] != "refs/tags/" + tag for ref in refs), "tag already exists")
    pages = api(f"{repo}/releases?per_page=100", "--paginate", "--slurp")
    matches = [r for page in pages for r in page if r["tag_name"] == tag]
    if not matches and expected_id is None:
        fields = []
        for key, value in metadata.items():
            fields.extend(["-f", f"{key}={value}"])
        return api(f"{repo}/releases", "-X", "POST", "-F", "draft=true", "-F", "prerelease=false",
                   "-f", "make_latest=false", *fields)
    require(len(matches) == 1 and (expected_id is None or matches[0]["id"] == expected_id),
            "missing, replaced or ambiguous draft")
    return matches[0]


def check_release(release, metadata, files, *, published=False, complete=True):
    require(type(release["id"]) is int and release["id"] > 0 and release["author"]["id"] == intake.OWNER
            and release["draft"] is (not published) and release["prerelease"] is False
            and all(release[k] == v for k, v in metadata.items()), "unexpected release or source")
    found = set()
    for asset in release["assets"]:
        name = asset["name"]
        require(name in files and name not in found and asset["state"] == "uploaded"
                and asset["size"] == files[name]["bytes"] and asset["digest"] == "sha256:" + files[name]["sha256"],
                "unexpected, duplicate or mismatched release asset")
        found.add(name)
    missing = files.keys() - found
    require(not complete or not missing, "incomplete release assets")
    return missing


def verify_public(record, release_id, metadata, files, latest, directory):
    tag = metadata["tag_name"]
    repo = "repos/" + record["repository"]
    release = api(f"{repo}/releases/tags/{tag}")
    require(release["id"] == release_id, "unexpected published release")
    check_release(release, metadata, files, published=True)
    ref = api(f"{repo}/git/ref/tags/{tag}")["object"]
    require(ref["type"] == "commit" and ref["sha"] == record["source"], "published tag differs from source")
    require(api(f"{repo}/releases/latest")["id"] == latest, "latest release changed")
    directory.mkdir()
    for name, info in files.items():
        path = directory / name
        url = f"https://github.com/{record['repository']}/releases/download/{tag}/{name}"
        subprocess.run(["curl", "-q", "-fsSL", "--retry", "3", "--proto", "=https", "--max-time", "300",
                        "--max-filesize", str(info["bytes"]), "-o", path, url], check=True)
        intake.check_file(path, info)


def publish(record, metadata, files, root):
    revision = guard(record)
    out = root / "verified"
    require(intake.intake(record["app"], out, version=record["version"]) == record, "candidate changed")
    paths = {name: out / "packages" / name for name in record["files"]}
    paths[SUMS] = out / SUMS
    for name, path in paths.items():
        intake.check_file(path, files[name])

    repo = "repos/" + record["repository"]
    guard(record, revision)
    latest = api(f"{repo}/releases/latest")["id"]
    release = draft(repo, metadata)
    missing = check_release(release, metadata, files, complete=False)
    release_id = release["id"]
    endpoint = f"{repo}/releases/{release_id}"
    upload = f"https://uploads.github.com/{endpoint}/assets"
    require(release["upload_url"] == upload + "{?name,label}", "unexpected upload destination")
    for name in sorted(missing):
        api(f"{upload}?name={name}", "-X", "POST", "-H", "Content-Type: application/octet-stream",
            "--input", paths[name])

    # Recheck the complete draft immediately before publishing by ID. Never overwrite or delete.
    guard(record, revision)
    check_release(draft(repo, metadata, release_id), metadata, files)
    api(endpoint, "-X", "PATCH", "-F", "draft=false", "-f", "make_latest=false")
    print("Publication submitted. Checking public downloads.")
    verify_public(record, release_id, metadata, files, latest, root / "public")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--app", choices=sorted(APPS), required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--publish", action="store_true", help="Publish an approved registration and verify downloads")
    args = parser.parse_args(argv)
    record = intake.registered(args.app, args.version)
    tag = "linux-" + args.version
    print(f"{record['repository']} {tag} from {record['source']}")
    if "release" in record:
        require(not args.publish, "historical releases are read-only")
        for name, info in sorted(record["files"].items()):
            print(f"{info['sha256']}  {name}")
        print("Offline record only. This historical release is read-only.")
        return
    metadata = dict(tag_name=tag, target_commitish=record["source"],
                    name=f"{record['repository'].split('/')[-1]} {args.version} — Linux packages",
                    body="Unsigned Linux packages. Verify your download against SHA256SUMS.txt. "
                         "Installing a package does not enable repository updates.\n\n"
                         f"<!-- LinuxRelease {intake.identity(record)} -->")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        sums = root / SUMS
        intake.checksums(record, sums)
        files = {**record["files"], SUMS: dict(bytes=sums.stat().st_size, sha256=sha(sums))}
        for name, info in sorted(files.items()):
            print(f"{info['sha256']}  {name}")
        if not args.publish:
            print("Offline plan only. No approval, artifact or remote checks performed.")
            return
        publish(record, metadata, files, root)
        print(f"Verified https://github.com/{record['repository']}/releases/tag/{tag}")


if __name__ == "__main__":
    main()
