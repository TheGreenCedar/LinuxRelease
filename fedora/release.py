"""Single-writer owner operations for Fedora COPR. Only setup, submit and promote write.

Uploads (including bundled sources) and build results are public immediately.
Manual regeneration controls inclusion in DNF, not visibility or access.
"""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import time
from urllib.request import urlopen
import xml.etree.ElementTree as ET

OWNER, PROJECT = "thegreencedar", "linux"
FULL = f"{OWNER}/{PROJECT}"
CHROOT = "fedora-45-x86_64"
API = "https://copr.fedorainfracloud.org"
BASE = f"https://download.copr.fedorainfracloud.org/results/{FULL}/"
PUBLIC, STAGED = BASE + CHROOT + "/", BASE + CHROOT + "-devel/"
SETTINGS = dict(enable_net=False, devel_mode=True, appstream=True, follow_fedora_branching=False)
POLICY = json.loads((Path(__file__).resolve().parents[1] / "policy/apps.json").read_text())
APPS = {app["package"]: app["app_id"] for app in POLICY.values() if "fedora" in app["targets"]}
CATALOG = "thegreencedar-appstream"
CATALOG_ORIGIN = "thegreencedar-linux"
CATALOG_ROOT = Path("/usr/share/swcatalog")
ICON_SIZES = {package: (48, 64, 128) if package == "batcave-monitor" else (64, 128) for package in APPS}
VERSION = r"[0-9]+(?:\.[0-9]+)+-[0-9]+\.fc45"


class Stop(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Stop(message)


def run(*cmd):
    return subprocess.run(cmd, check=True, text=True, stdout=subprocess.PIPE,
                          env={**os.environ, "LC_ALL": "C"}).stdout.strip()


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_url(url):
    with urlopen(url, timeout=90) as response:
        return response.read()


def client(write):
    from copr.v3 import Client
    if not write:
        return Client({"copr_url": API})
    api = Client.create_from_config_file()
    require(api.config["copr_url"].rstrip("/") == API and api.config.get("token"),
            "Expected a Fedora COPR API config")
    require(api.base_proxy.auth_check()["name"] == OWNER, "Wrong COPR owner")
    return api


def check_project(project):
    expected = dict(full_name=FULL, storage="pulp", chroot_repos={CHROOT: PUBLIC},
                    additional_repos=[], runtime_dependencies=[], packit_forge_projects_allowed=[],
                    **SETTINGS)
    for field, value in expected.items():
        require(project.get(field) == value, f"Unexpected COPR project setting: {field}")


def project_gate(api, action):
    from copr.v3 import CoprNoResultException
    proxy = api.project_proxy
    if action == "setup":
        proxy.add(OWNER, PROJECT, [CHROOT], exist_ok=True, **SETTINGS)
    check_project(proxy.get(OWNER, PROJECT))
    if action in ("setup", "submit", "promote"):
        try:
            permissions = proxy.get_permissions(OWNER, PROJECT)["permissions"]
        except CoprNoResultException as exc:
            # Fedora responds with 404 when no other user has permissions.
            require("No permissions set on" in str(exc), "Cannot verify project permissions")
            return
        for user, roles in permissions.items():
            require(user == OWNER or "approved" not in roles.values(), "Other COPR writers enabled")


def project_key(tmp):
    key = tmp / "pubkey.gpg"
    key.write_bytes(read_url(BASE + key.name))
    records = run("gpg", "--batch", "--homedir", tmp, "--with-colons", "--show-keys", key)
    fields = [line.split(":") for line in records.splitlines()]
    require(sum(f[0] == "pub" for f in fields) == 1, "Expected one COPR signing key")
    return key, next(f[9] for f in fields if f[0] == "fpr")


def upload_name(a):
    # COPR keeps this name in source-build-config after discarding the upload.
    return f"{a.sha256}-{a.package}-{a.version}.src.rpm"


def valid_release(package, version):
    return (package in APPS or package == CATALOG) and re.fullmatch(VERSION, version)


def binary_arch(package):
    return "noarch" if package == CATALOG else "x86_64"


def binary_name(a):
    return f"{a.package}-{a.version}.{binary_arch(a.package)}.rpm"


def identity(a, path, arch, name=None):
    values = run("rpm", "-qp", "--nosignature", "--qf",
                 "%{NAME} %{EPOCHNUM} %{VERSION}-%{RELEASE} %{ARCH} %{SOURCEPACKAGE} %{SOURCERPM}", path)
    expected = "1 (none)" if arch == "src" else f"(none) {a.package}-{a.version}.src.rpm"
    # A source RPM reports its build architecture in the header, too.
    target = binary_arch(a.package)
    require(arch in ("src", target) and values == f"{name or a.package} 0 {a.version} {target} {expected}",
            f"Wrong {arch} RPM identity")


def manifest(path):
    # The rebuilt SRPM has a different header and signature. Compare its spec
    # and all source file digests with the approved upload.
    files = run("rpm", "-qp", "--nosignature", "--qf",
                "[%{BASENAMES} %{FILEDIGESTS}\\n]", path).splitlines()
    require(files and all(re.fullmatch(r"\S+ [0-9a-f]{64}", line) for line in files),
            "Expected SHA-256 source file digests")
    return sorted(files)


def same_source(a, src):
    # COPR commonly evaluates %{?dist} as empty during SRPM import.
    return src.get("name") == a.package and src.get("version") in (a.version, a.version.removesuffix(".fc45"))


def build_outputs(api, bid, package, version):
    require(valid_release(package, version),
            f"Unexpected source for build {bid}")
    required = {(package, "src"), (package, binary_arch(package))}
    allowed = required.copy()
    if package == "batcave-monitor":
        allowed.update({(package + "-debuginfo", "x86_64"), (package + "-debugsource", "x86_64")})
    files = {}
    for rpm in api.build_chroot_proxy.get_built_packages(bid, CHROOT)["packages"]:
        name, arch = rpm["name"], rpm["arch"]
        filename = f"{name}-{version}.{arch}.rpm"
        require((name, arch) in allowed and filename not in files and rpm["epoch"] in (None, 0)
                and f"{rpm['version']}-{rpm['release']}" == version, f"Unexpected COPR output in build {bid}")
        files[filename] = (name, arch)
    require(required <= set(files.values()), f"Missing source or binary from build {bid}")
    return files


def staging_baseline(api, a, public, plan):
    """Only a named follow-up build can coexist with an inspected sibling.

    Regeneration requires the separately authorized inspection digest.
    """
    pair = getattr(a, "paired_inspection", None) if a.action == "promote" else None
    if pair:
        require(plan and (plan["package"], plan["version"], plan["sha256"]) ==
                (a.package, a.version, a.sha256), "Wrong paired promotion target")
        body = json.dumps(plan["inspection"], sort_keys=True, separators=(",", ":")).encode()
        require(hashlib.sha256(body).hexdigest() == pair, "Paired inspection changed")
    if (not plan or (a.action not in ("submit", "inspect") and not pair) or getattr(a, "bootstrap", False)
            or (plan["package"], plan["version"], plan["sha256"]) != (a.package, a.version, a.sha256)):
        return public
    proof = plan["inspection"]
    source = SimpleNamespace(package=proof["package"], version=proof["version"], sha256=proof["sha256"])
    bid, hashes = proof["build_id"], proof["signed_rpms"]
    require(proof["action"] == "inspect" and proof["project"] == FULL and proof["chroot"] == CHROOT
            and proof["fingerprint"] == a.fingerprint and proof["fresh_install"] is True
            and proof["removal"] is True and source.package != a.package
            and re.fullmatch(r"[0-9a-f]{64}", source.sha256) and proof["upload"] == upload_name(source),
            "Invalid staged inspection")
    build = api.build_proxy.get(bid)
    config = api.build_proxy.get_source_build_config(bid)
    require((build["id"], build["state"], build["ownername"], build["projectname"],
             build["project_dirname"], build["submitter"], build["chroots"]) ==
            (bid, "succeeded", OWNER, PROJECT, PROJECT, OWNER, [CHROOT])
            and same_source(source, build["source_package"]) and config["source_type"] == "upload"
            and config["source_dict"]["pkg"] == proof["upload"], "Staged build identity changed")
    require(build_outputs(api, bid, source.package, source.version).keys() == hashes.keys()
            and all(re.fullmatch(r"[0-9a-f]{64}", sha) for sha in hashes.values())
            and not public.keys() & hashes.keys(), "Staged RPM set changed or already published")
    return public | hashes


def require_staging_base(expected, staged, *, resuming=False):
    # A read-only resume may already see outputs of the requested build.
    # Inspection still checks the complete delta before accepting those outputs.
    if resuming:
        require(expected.items() <= staged.items(), "Inspected staging baseline changed")
    else:
        require(expected == staged, "Another repository change is pending")


def previous_build(api, a, public=None):
    found = None
    completed = set()
    offset = 0
    while page := api.build_proxy.get_list(OWNER, PROJECT, pagination=dict(limit=100, offset=offset)):
        offset += len(page)
        for build in page:
            bid = build["id"]
            require((build["ownername"], build["projectname"], build["project_dirname"],
                     build["submitter"], build["chroots"]) == (OWNER, PROJECT, PROJECT, OWNER, [CHROOT]),
                    f"Unexpected project build {bid}")
            src = build["source_package"]
            same = same_source(a, src)
            if not same and build["state"] == "succeeded":
                # Do not rely on a possibly cached -devel listing alone.
                version = src["version"].removesuffix(".fc45") + ".fc45"
                identity = src["name"], version
                require(identity not in completed, f"Repeated build {bid}")
                completed.add(identity)
                if public is not None:
                    require(public and build_outputs(api, bid, *identity).keys() <= public.keys(),
                            f"Other unpublished build {bid}")
                continue
            if not same and build["state"] in ("failed", "canceled", "skipped"):
                # Import failures can precede COPR extracting any source identity.
                if not src.get("name") or not src.get("version"):
                    failed = api.build_proxy.get_source_build_config(bid)
                    filename = failed["source_dict"].get("pkg", "")
                    require(not filename.endswith(f"{a.package}-{a.version}.src.rpm"),
                            f"Previous upload failed at build {bid}")
                continue
            config = api.build_proxy.get_source_build_config(bid)
            require(config["source_type"] == "upload" and config["source_dict"]["pkg"] == upload_name(a),
                    f"Unrelated pending or divergent build {bid}")
            require(found is None and build["state"] not in ("failed", "canceled", "skipped"),
                    f"Duplicate or failed release at build {bid}")
            found = bid
    return found


def repository(url):
    """Read the complete Pulp package inventory, including source RPMs."""
    index = ET.fromstring(read_url(url + "repodata/repomd.xml"))
    primary = index.find("{*}data[@type='primary']")
    href = primary.find("{*}location").attrib["href"]
    require(re.fullmatch(r"repodata/[\w.-]+\.xml\.gz", href), "Unexpected Pulp metadata path")
    data = read_url(url + href)
    require(hashlib.sha256(data).hexdigest() == primary.findtext("{*}checksum[@type='sha256']"),
            "Inconsistent repository metadata")
    packages = {}
    for item in ET.fromstring(gzip.decompress(data)).findall("{*}package"):
        version = item.find("{*}version").attrib
        name, arch = item.findtext("{*}name"), item.findtext("{*}arch")
        filename = f"{name}-{version['ver']}-{version['rel']}.{arch}.rpm"
        checksum = item.findtext("{*}checksum[@type='sha256']")
        require(version["epoch"] == "0" and filename not in packages and checksum,
                f"Ambiguous repository entry {filename}")
        packages[filename] = checksum
    return packages, index.find("{*}data[@type='appstream']") is not None


def pending(public, staged, approved):
    require(staged == public | approved and all(public.get(k, v) == v for k, v in approved.items()),
            "COPR repository delta differs from the approved release")
    require(not (public.keys() & approved.keys()) or public == staged, "Partial release in public repo")
    return public != staged


def verification_set(a, outputs, plan):
    """A mirror may still show the entire pre-promotion repository."""
    if plan and (plan["package"], plan["version"], plan["sha256"]) == (a.package, a.version, a.sha256):
        proof = plan["inspection"]
        require(proof["fingerprint"] == a.fingerprint and not outputs.keys() & proof["signed_rpms"].keys(),
                "Paired verification set conflicts with this build")
        return outputs | proof["signed_rpms"]
    return outputs


def check_build(api, a):
    require(a.build_id > 0, "Invalid build ID")
    deadline = time.monotonic() + 7200
    while True:
        build = api.build_proxy.get(a.build_id)
        require(build["id"] == a.build_id, "Wrong build ID")
        if build["state"] == "succeeded":
            break
        require(a.action == "inspect" and build["state"] not in ("failed", "canceled", "skipped")
                and time.monotonic() < deadline, f"Build {a.build_id} is {build['state']}")
        time.sleep(30)
    src = build["source_package"]
    require(same_source(a, src) and previous_build(api, a) == a.build_id,
            "Build does not match the approved upload")
    proxy = api.build_chroot_proxy
    details = proxy.get(a.build_id, CHROOT)
    directory = f"{a.build_id:08d}-{a.package}/"
    require(details["state"] == "succeeded" and details["result_url"] == PUBLIC + directory
            and proxy.get_build_config(a.build_id, CHROOT)["enable_net"] is False,
            "Unexpected COPR build target or network setting")
    return directory, build_outputs(api, a.build_id, a.package, a.version)


def signed_outputs(a, tmp, directory, files, source, key):
    database = tmp / "rpmdb"
    database.mkdir()
    keys = ["rpmkeys", "--dbpath", database]
    run(*keys, "--import", key)
    approved = {}
    for filename, (name, arch) in files.items():
        path = tmp / filename
        # Fedora's Pulp backend uses a -devel chroot suffix for staged RPMs,
        # matching copr-cli download-build for manual createrepo projects.
        with urlopen(STAGED + directory + path.name, timeout=180) as response, path.open("wb") as out:
            shutil.copyfileobj(response, out)
        checks = run(*keys, "--checksig", "--verbose", path)
        require(f"signature, key fingerprint: {a.fingerprint.lower()}: OK" in checks,
                f"Missing pinned RPM signature on {path.name}")
        identity(a, path, arch, name)
        if arch == "src":
            require(manifest(path) == manifest(source), "Rebuilt sources differ from approved upload")
        approved[path.name] = digest(path)
    return approved


def require_container():
    require(os.getenv("LINUXRELEASE_DISPOSABLE") == "1" and os.geteuid() == 0
            and any(Path(p).is_file() for p in ("/.dockerenv", "/run/.containerenv"))
            and platform.freedesktop_os_release().get("ID") == "fedora"
            and platform.freedesktop_os_release().get("VERSION_ID") == "45"
            and platform.machine() == "x86_64", "Install checks require disposable Fedora 45 x86_64 CI")


def prior_version(a, public):
    import rpm
    binary = re.compile(rf"{re.escape(a.package)}-({VERSION})\.{binary_arch(a.package)}\.rpm")
    versions = [match[1] for name in public if (match := binary.fullmatch(name))]
    older = None
    for version in versions:
        if version == a.version:
            continue
        require(rpm.labelCompare(("0", *version.split("-")), ("0", *a.version.split("-"))) < 0,
                "Downgrade or equivalent release refused")
        if older is None or rpm.labelCompare(("0", *version.split("-")), ("0", *older.split("-"))) > 0:
            older = version
    return older


def catalog_files():
    xml = CATALOG_ROOT / "xml" / f"{CATALOG_ORIGIN}.xml.gz"
    icons = {CATALOG_ROOT / "icons" / CATALOG_ORIGIN / f"{size}x{size}" / f"{app}.png": size
             for package, app in APPS.items() for size in ICON_SIZES[package]}
    return xml, icons


def validate_catalog():
    xml, icons = catalog_files()
    require(all(p.is_file() and not p.is_symlink() for p in (xml, *icons)), "Missing catalog files")
    try:
        with gzip.open(xml) as stream:
            root = ET.parse(stream).getroot()
    except (OSError, EOFError, ET.ParseError) as exc:
        raise Stop("Invalid compressed AppStream catalog") from exc
    require(root.tag == "components" and root.get("origin") == CATALOG_ORIGIN and len(root) == len(APPS),
            "Unexpected catalog origin or component count")
    for package, app in APPS.items():
        matches = [c for c in root if [e.text for e in c.findall("id")] == [app]]
        require(len(matches) == 1, f"Expected one component for {app}")
        component, = matches
        require(component.tag == "component" and component.get("type") == "desktop-application"
                and [e.text for e in component.findall("pkgname")] == [package]
                and [(e.get("type"), e.text) for e in component.findall("launchable")] ==
                [("desktop-id", app + ".desktop")], f"Wrong catalog mapping for {app}")
        actual = [(e.get("type"), e.get("width"), e.get("height"), e.text) for e in component.findall("icon")]
        expected = {("cached", str(size), str(size), app + ".png") for size in ICON_SIZES[package]}
        expected.add(("stock", None, None, app))
        require(len(actual) == len(expected) and set(actual) == expected, f"Wrong catalog icons for {app}")
    for icon, size in icons.items():
        data = icon.read_bytes()
        require(data.startswith(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + struct.pack(">II", size, size))
                and data.endswith(b"\x00\x00\x00\x00IEND\xaeB\x60\x82"), f"Invalid catalog icon {icon.name}")


def install_check(a, binary, key, prior):
    require_container()
    if a.package == CATALOG:
        xml, icons = catalog_files()
        paths = (xml, *icons)
    else:
        app = APPS[a.package]
        meta = Path(f"/usr/share/metainfo/{app}.metainfo.xml")
        desktop = Path(f"/usr/share/applications/{app}.desktop")
        paths = (meta, desktop)
    header = run("rpm", "-qp", "--nosignature", "--qf", "%{SHA256HEADER}", binary)
    require(re.fullmatch("[a-f0-9]{64}", header), "Missing RPM header checksum")
    dnf = ["dnf5", "-y"]
    repo = f"--from-repo=copr:copr.fedorainfracloud.org:{OWNER}:{PROJECT}"
    target = [repo, a.package] if a.action == "verify" else [binary]

    def uninstalled(package):
        status = subprocess.run(["rpm", "-q", package], stdout=subprocess.DEVNULL)
        require(status.returncode == 1, f"Unexpected installed package {package}")

    def absent():
        uninstalled(a.package)
        require(not any(p.exists() or p.is_symlink() for p in paths), "Expected a clean installation target")
        if a.package == CATALOG:
            for package in APPS:
                uninstalled(package)

    def installed():
        require(run("rpm", "-q", "--qf", "%{SHA256HEADER}", a.package) == header,
                "DNF did not install the signed, inspected RPM")
        if a.package == CATALOG:
            for package in APPS:
                uninstalled(package)
            run("rpm", "-V", CATALOG)
            validate_catalog()
            run("appstreamcli", "validate", "--no-net", xml)
            return
        run("desktop-file-validate", desktop)
        run("appstreamcli", "validate", "--no-net", meta)
        component = ET.parse(meta).getroot()
        require(component.findtext("id") == app
                and component.findtext("launchable[@type='desktop-id']") == desktop.name,
                "Wrong desktop or AppStream identity")

    absent()
    run("rpmkeys", "--import", key)
    if prior or a.action == "verify":
        run(*dnf, "copr", "enable", FULL)
    run(*dnf, "install", *target)
    installed()
    run(*dnf, "remove", a.package)
    absent()
    if prior:
        run(*dnf, "install", repo, f"{a.package}-{prior}.{binary_arch(a.package)}")
        require(run("rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", a.package) == prior,
                "Wrong upgrade baseline")
        run(*dnf, "upgrade", *target)
        installed()
        run(*dnf, "remove", a.package)
        absent()


def promote(api, a, evidence, public, staged, sibling=None):
    require(json.loads(a.inspection.read_text()) == evidence | dict(action="inspect"),
            "Inspection evidence does not match this release")
    # Regeneration has no compare-and-swap API. Serialize the entire release
    # workflow and allow no out-of-band writer until verify has finished.
    sibling = sibling or {}
    require(bool(sibling) == bool(getattr(a, "paired_inspection", None))
            and not sibling.keys() & evidence["signed_rpms"].keys(), "Missing or conflicting paired RPMs")
    combined = evidence["signed_rpms"] | sibling
    change = pending(public, staged, combined)
    require(previous_build(api, a, public | sibling) == a.build_id, "Build history changed before promotion")
    if change:
        api.project_proxy.regenerate_repos(OWNER, PROJECT)
    return evidence | dict(status="regeneration-requested" if change else "already-public",
                           published_set=combined)


def execute(a, tmp):
    evidence = dict(project=FULL, chroot=CHROOT, action=a.action)
    bootstrap = a.action == "submit" and a.bootstrap
    if a.action not in ("setup", "key"):
        require(valid_release(a.package, a.version)
                and re.fullmatch("[0-9a-f]{64}", a.sha256), "Invalid release version or digest")
        require(a.srpm.name.endswith(".src.rpm") and a.srpm.is_file() and not a.srpm.is_symlink(),
                "Provide a regular local .src.rpm")
        source = tmp / upload_name(a)
        shutil.copyfile(a.srpm, source)
        require(digest(source) == a.sha256, "Source digest differs from approval")
        identity(a, source, "src")
        run("rpmkeys", "--checksig", "--nosignature", source)
        manifest(source)
        evidence.update(package=a.package, version=a.version, sha256=a.sha256, upload=source.name)
        if a.action == "dry-run":
            return evidence | {"status": "local-source-checked", "copr_checked": False}
        if not bootstrap:
            require(re.fullmatch("[A-F0-9]{40}|[A-F0-9]{64}", a.fingerprint), "Invalid key fingerprint")

    api = client(a.action in ("setup", "submit", "promote"))
    project_gate(api, a.action)
    if a.action == "setup":
        return evidence | SETTINGS | dict(trusted=False)
    if not bootstrap:
        key, fingerprint = project_key(tmp)
        if a.action == "key":
            return evidence | dict(fingerprint=fingerprint, trusted=False)
        require(fingerprint == a.fingerprint, "COPR signing key differs from the approved fingerprint")
        evidence.update(fingerprint=fingerprint)

    plan = json.loads((Path(__file__).resolve().parents[1] / "policy/copr.json").read_text()).get("staging")
    if a.action == "submit":
        public, _ = repository(PUBLIC)
        staged, _ = repository(STAGED)
        if bootstrap:
            # Fedora can publish the signing key only after the first build.
            # Once staged, resume with a separately reviewed fingerprint.
            evidence.update(bootstrap=True, trusted=False)
        baseline = staging_baseline(api, a, public, plan)
        bid = previous_build(api, a, baseline)
        if bid:
            require_staging_base(baseline, staged, resuming=True)
            return evidence | dict(build_id=bid, status="resumed")
        if bootstrap:
            require(not public and not staged, "First submission requires two empty repositories")
        require_staging_base(baseline, staged)
        prior_version(a, public)
        require(binary_name(a) not in public, "Version already published")
        build = api.build_proxy.create_from_file(OWNER, PROJECT, str(source),
                                                 buildopts=dict(chroots=[CHROOT], enable_net=False))
        return evidence | dict(build_id=build["id"], status="submitted")

    directory, files = check_build(api, a)
    outputs = signed_outputs(a, tmp, directory, files, source, key)
    public, catalog = repository(PUBLIC)
    staged, _ = repository(STAGED)
    baseline = staging_baseline(api, a, public, plan)
    expected = verification_set(a, outputs, plan) if a.action == "verify" else outputs
    change = pending(baseline, staged, expected)
    if a.action == "verify":
        deadline = time.monotonic() + 600
        while change:
            require(time.monotonic() < deadline, "Public repository still lacks the inspected release")
            time.sleep(15)
            public, catalog = repository(PUBLIC)
            change = pending(public, staged, expected)

    prior = prior_version(a, public)
    evidence.update(build_id=a.build_id, signed_rpms=outputs,
                    upgrade_from=prior, fresh_install=True, removal=True)
    if a.package == CATALOG:
        evidence.update(catalog_components=APPS, applications_installed=False)
    else:
        evidence.update(appstream_id=APPS[a.package])
    if a.action == "promote":
        sibling = {k: v for k, v in baseline.items() if k not in public}
        return promote(api, a, evidence, public, staged, sibling)

    install_check(a, tmp / binary_name(a), key, prior)
    if a.action == "verify":
        evidence.update(repository_appstream_metadata=catalog)
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("setup", "key", "dry-run", "submit", "inspect", "promote", "verify"):
        action = actions.add_parser(name, allow_abbrev=False)
        action.add_argument("--evidence", required=True, type=Path)
        if name in ("setup", "key"):
            continue
        action.add_argument("--package", required=True, choices=(*APPS, CATALOG))
        action.add_argument("--version", required=True)
        action.add_argument("--srpm", required=True, type=Path)
        action.add_argument("--sha256", required=True, type=str.lower)
        if name == "submit":
            key = action.add_mutually_exclusive_group(required=True)
            key.add_argument("--bootstrap", action="store_true", help="First upload to an empty project only")
            key.add_argument("--fingerprint", type=str.upper)
        elif name != "dry-run":
            action.add_argument("--fingerprint", required=True, type=str.upper)
        if name in ("inspect", "promote", "verify"):
            action.add_argument("--build-id", required=True, type=int)
        if name == "promote":
            action.add_argument("--inspection", required=True, type=Path)
            action.add_argument("--paired-inspection", help="Separately approved sibling inspection SHA-256")
    args = parser.parse_args()
    try:
        with TemporaryDirectory() as tmp:
            evidence = execute(args, Path(tmp))
        result = json.dumps(evidence, indent=2, sort_keys=True)
        args.evidence.parent.mkdir(parents=True, exist_ok=True)
        args.evidence.write_text(result + "\n")
        print(result)
    except Stop as exc:
        sys.exit(str(exc))
    except subprocess.CalledProcessError as exc:
        sys.exit(f"{exc.cmd[0]} failed during {args.action} (exit {exc.returncode})")
    except Exception as exc:
        # COPR transport errors may include request details. Never dump them.
        sys.exit(f"COPR {args.action} failed ({type(exc).__name__})")


if __name__ == "__main__":
    main()
