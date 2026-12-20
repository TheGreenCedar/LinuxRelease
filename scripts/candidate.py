"""Build or resume one Linux candidate. Only CI is dispatched. No release is approved."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

from .handoff import APPS, require
from .intake import OWNER, POLICY, api, context, identity, validate_registration

CENTRAL = "TheGreenCedar/LinuxRelease"


def gh(*args):
    return subprocess.check_output(["gh", *args], text=True).strip()


def start(repo, workflow, *args):
    url = gh("workflow", "run", workflow, "--ref", "main", "-R", repo, *args)
    match = re.fullmatch(rf"https://github\.com/{re.escape(repo)}/actions/runs/([1-9][0-9]*)", url)
    require(match, "No exact run URL returned. Check Actions before retrying, then resume the run by ID.")
    print(url, flush=True)
    return int(match[1])


def wait(repo, run):
    require(run > 0, "expected a positive GitHub Actions run ID")
    subprocess.run(["gh", "run", "watch", str(run), "-R", repo, "--compact", "--exit-status",
                    "--interval", "30"], check=True)


def reviewed(app, review, producer=None):
    run = json.loads(gh("api", f"repos/{CENTRAL}/actions/runs/{review}"))
    require(run["id"] == review and run["path"] == ".github/workflows/review.yml"
            and run["repository"]["id"] == run["head_repository"]["id"] == 1504460513
            and run["actor"]["id"] == run["triggering_actor"]["id"] == OWNER
            and run["event"] == "workflow_dispatch" and run["head_branch"] == "main"
            and run["status"] == "completed" and run["conclusion"] == "success",
            "expected a completed owner review on LinuxRelease main")
    with tempfile.TemporaryDirectory() as tmp:
        gh("run", "download", str(review), "-R", CENTRAL, "--name", "review", "--dir", tmp)
        record = json.loads((Path(tmp) / "candidate.json").read_text())
    validate_registration(record, app, record["version"])
    require(producer is None or record["run"] == producer, "review returned another producer run")
    ctx = context(app, record["run"], api(app, f"actions/runs/{record['run']}"))
    require(all(record[k] == v for k, v in ctx.items()), "producer changed since review")
    return record


def register(record):
    app, version = record["app"], record["version"]
    validate_registration(record, app, version)
    require(record["branch"] == "main" and record["event"] == "workflow_dispatch" and "release" not in record,
            "only manual builds on main can be registered")
    dest = POLICY / "candidates" / f"{app}-{version}.json"
    try:
        with dest.open("x") as out:
            json.dump(record, out, indent=2, sort_keys=True)
            out.write("\n")
    except FileExistsError:
        require(not dest.is_symlink() and json.loads(dest.read_text()) == record,
                "version already registered to a different build, increase the packaging revision")
    return dest


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("app", choices=sorted(APPS))
    select = parser.add_mutually_exclusive_group(required=True)
    select.add_argument("--build", action="store_true", help="Start the app's manual package workflow on main")
    select.add_argument("--run", type=int, help="Use an existing producer run instead of rebuilding")
    select.add_argument("--review", type=int, help="Resume a LinuxRelease review by its own run ID")
    args = parser.parse_args()
    require(gh("api", "user", "--jq", ".id") == str(OWNER), "expected the GitHub owner")
    policy = APPS[args.app]
    producer, review = args.run, args.review
    if review is None:
        repo = policy["repository"]
        if args.build:
            producer = start(repo, Path(policy["workflow"]).name)
        wait(repo, producer)
        ctx = context(args.app, producer, api(args.app, f"actions/runs/{producer}"))
        require(ctx["branch"] == "main" and ctx["event"] == "workflow_dispatch", "expected a manual main build")
        review = start(CENTRAL, "review.yml", "-f", f"app={args.app}", "-f", f"run_id={producer}",
                       "-f", "live_apt=" + ("true" if "bookworm" in policy["targets"] else "false"))
    wait(CENTRAL, review)
    record = reviewed(args.app, review, producer)
    path = register(record)
    print(f"Reviewed {record['source']}\nLocal record {path}")
    print(f"Record SHA-256 {identity(record)}")
    print(f"QA https://github.com/{record['repository']}/actions/runs/{record['run']}")
    print("No commit, approval, signing or publication performed.")


if __name__ == "__main__":
    try:
        main()
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
