"""Approval and idempotent publication of the existing BatCave Pages archive."""
import argparse
import json
from pathlib import Path
import os
import re
import subprocess
import sys
import time

from .handoff import VERSION, save
from .intake import (APPS, OWNER, POLICY, ROOT, api, authorize, checksums, identity,
                     registered, require, require_current, validate_registration)

sys.path.insert(0, str(ROOT / "apt"))
import archive

APP = "batcave"


def allow(record, action, env):
    policy = APPS[APP]
    require(env["GITHUB_REPOSITORY_ID"] == str(policy["repository_id"]) and
            env["GITHUB_REPOSITORY"] == policy["repository"] and env["GITHUB_ACTOR_ID"] == str(OWNER)
            and env["GITHUB_TRIGGERING_ACTOR"] == "TheGreenCedar", "expected BatCave owner run")
    tag = "refs/tags/apt-sign-" + record["version"]
    if action == "rehearse":
        require(env["GITHUB_REF"] in ("refs/heads/main", "refs/heads/codex/linuxrelease"),
                "rehearse on a producer branch")
        return
    require(env["GITHUB_REF"] == tag and env["GITHUB_EVENT_NAME"] == "workflow_dispatch",
            "publishing requires a manual run on the exact approved APT signing tag")
    grant = authorize(record, "apt")
    require(env["GITHUB_SHA"] == record["source"], "signing tag must point to the reviewed source")
    binding = identity({"record": record, "approval": grant})
    if action != "plan":
        require(env.get("BINDING") == binding, "candidate or approval changed since preparation")
    return binding


def load_policy(version, toolkit):
    """Refresh only reviewed data on the runner. Never run code from a floating branch."""
    require(re.fullmatch(VERSION, version), "invalid package version")
    require(re.fullmatch("[0-9a-f]{40}", toolkit) and subprocess.check_output(
        ["git", "rev-parse", "HEAD"], text=True).strip() == toolkit, "unexpected toolkit version")
    subprocess.run(["git", "fetch", "--no-tags", "--depth=1",
                    "https://github.com/TheGreenCedar/LinuxRelease.git", "refs/heads/main"], check=True)
    revision = subprocess.check_output(["git", "rev-parse", "FETCH_HEAD"], text=True).strip()
    subprocess.run(["git", "diff", "--exit-code", "--quiet", toolkit, revision,
                    "--", "apt/policy/batcave"], check=True)

    def data(path):
        return json.loads(subprocess.check_output(["git", "show", f"{revision}:policy/{path}"]))

    require(data("apps.json")[APP] == APPS[APP], "BatCave registration changed")
    candidate = f"candidates/{APP}-{version}.json"
    record = data(candidate)
    validate_registration(record, APP, version)
    save(POLICY / candidate, record)
    save(POLICY / "approvals.json", data("approvals.json"))
    require_current(revision)
    return registered(APP, version)


def package_set(record):
    app = archive.policy(APP)
    return [(t, record["files"][t.asset]["sha256"])
            for t in (archive.Target(app, pair, record["version"]) for pair in app.targets)]


def commit(site, signed, targets):
    previous = site / "apt"
    if archive.current(previous, targets):
        return
    archive.merge(signed, previous, site / "next-apt", targets)
    previous.rename(site / "previous-apt")
    (site / "next-apt").rename(previous)
    git = ["git", "-C", site]
    subprocess.run([*git, "add", "--", "apt"], check=True)
    subprocess.run([*git, "-c", "user.name=github-actions[bot]",
                    "-c", "user.email=41898282+github-actions[bot]@users.noreply.github.com",
                    "commit", "-m", f"Publish verified APT suites for {targets[0][0].version}", "--", "apt"], check=True)
    # An ordinary push rejects a competing Pages update. Never force or auto-rebase.
    subprocess.run([*git, "-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential",
                    "push", "origin", "HEAD:refs/heads/gh-pages"], check=True)


def publish(site, signed, targets):
    pages = api(APP, "pages")
    require(pages["source"] == {"branch": "gh-pages", "path": "/"} and pages["build_type"] == "legacy"
            and pages["html_url"] == archive.policy(APP).url.removesuffix("apt"), "Pages configuration changed")
    commit(site, signed, targets)
    expected = subprocess.check_output(["git", "-C", site, "rev-parse", "HEAD"], text=True).strip()
    require(api(APP, "git/ref/heads/gh-pages")["object"]["sha"] == expected, "Pages branch advanced")
    # GITHUB_TOKEN pushes do not automatically rebuild a branch-backed Pages site.
    latest = api(APP, "pages/builds/latest")
    if latest["commit"] != expected or latest["status"] == "errored":
        subprocess.run(["gh", "api", "-X", "POST", "--silent",
                        f"repos/{APPS[APP]['repository']}/pages/builds"], check=True)
    for _ in range(60):
        latest = api(APP, "pages/builds/latest")
        if latest["commit"] == expected:
            if latest["status"] == "built":
                return
            require(latest["status"] != "errored", "Pages build failed")
        time.sleep(10)
    raise ValueError("Pages did not deploy the requested revision")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=["rehearse", "plan", "sign", "verify", "publish", "public"])
    p.add_argument("--version", required=True)
    a = p.parse_args()
    record = load_policy(a.version, os.environ["TOOLKIT"])
    binding = allow(record, a.action, os.environ)
    targets = package_set(record)
    checksums(record, Path("SHA256SUMS.txt"))
    if a.action in ("rehearse", "public"):
        return
    if a.action == "plan":
        matches = archive.current(Path("site/apt"), targets)
        with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
            print("binding=" + binding, file=stream)
            print("sign=" + ("false" if matches else "true"), file=stream)
    elif a.action == "sign":
        archive.sign(Path("unsigned"), Path("signed"), targets, Path(os.environ["GNUPGHOME"]))
    elif a.action == "verify":
        archive.validate(Path("signed"), targets, signed=True, deep=True)
    else:
        publish(Path("site"), Path("signed"), targets)


if __name__ == "__main__":
    main()
