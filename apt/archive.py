"""Stage, sign and validate APT archives. Each output must be a new directory."""

import argparse
import base64
from contextlib import contextmanager
from dataclasses import dataclass, replace
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
VERSION = r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}-[1-9][0-9]*"
PACKAGES = "main/binary-amd64/Packages"
INDEXES = (PACKAGES, "main/dep11/Components-amd64.yml",
           "main/dep11/icons-64x64.tar", "main/dep11/icons-128x128.tar")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path, algorithm="sha256"):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, algorithm).hexdigest()


def checksums(path):
    result = {}
    for line in path.read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64}) [ *](\S+)", line)
        require(match and match[2] not in result, f"Invalid or duplicate entry in {path}")
        result[match[2]] = match[1]
    return result


@dataclass(frozen=True)
class Policy:
    package: str
    component: str
    label: str
    distribution_field: str
    url: str
    fingerprint: str
    targets: list[str]
    armor: str
    sources: dict[str, str]

    @property
    def keyring(self):
        lines = self.armor.split("\n\n", 1)[1].splitlines()
        data = "".join(line for line in lines if not line.startswith(("=", "-")))
        return base64.b64decode(data, validate=True)

    def source(self, target):
        inline = "".join(" " + (line or ".") + "\n" for line in self.armor.splitlines())
        return (f"Types: deb\nURIs: {self.url}/{target}\nSuites: {target.split('/')[1]}\n"
                f"Components: main\nArchitectures: amd64\nSigned-By:\n{inline}").encode()


def policy(app):
    require(re.fullmatch("[a-z0-9-]+", app), "Invalid application name")
    path = HERE / "policy" / app
    registered = json.loads((HERE.parent / "policy/apps.json").read_text())[app]
    config = Policy(package=registered["package"], component=registered["app_id"],
                    **json.loads((path / "policy.json").read_text()),
                    armor=(path / "public-key.txt").read_text(),
                    sources=checksums(path / "sources.sha256"))
    require([pair.split("/")[1] for pair in config.targets] ==
            [suite for suite in registered["targets"] if suite != "fedora"], "APT suite registration mismatch")
    expected = {f"apt/{target}/{config.package}.sources": hashlib.sha256(config.source(target)).hexdigest()
                for target in config.targets}
    require(expected == config.sources, "Public source file or key changed")
    return config


@dataclass(frozen=True)
class Target:
    app: Policy
    target: str
    version: str

    def __post_init__(self):
        require(self.target in self.app.targets, f"Unsupported suite: {self.target}")
        require(re.fullmatch(VERSION, self.version), "Expected stable version and revision, e.g. 0.2.3-1")

    @property
    def suite(self):
        return self.target.split("/")[1]

    @property
    def asset(self):
        return f"{self.app.package}_{self.version}.{self.suite}_amd64.deb"

    @property
    def pool(self):
        name = self.app.package
        return Path("pool/main") / name[0] / name / f"{name}_{self.version}~{self.suite}_amd64.deb"

    @property
    def metadata(self):
        return {"Package": self.app.package, "Version": f"{self.version}~{self.suite}",
                "Architecture": "amd64", self.app.distribution_field: self.target}

    @property
    def release(self):
        return {"Suite": self.suite, "Codename": self.suite, "Components": "main",
                "Label": self.app.label, "Origin": self.app.label, "Architectures": "amd64"}


def release_set(app, version, manifest):
    hashes = checksums(manifest)
    targets = [Target(app, pair, version) for pair in app.targets]
    require({name for name in hashes if name.endswith(".deb")} == {t.asset for t in targets},
            "Expected exactly one checksum per target DEB for this version")
    return [(t, hashes[t.asset]) for t in targets]


@contextmanager
def stage(output):
    require(not output.exists() and not output.is_symlink(), f"Output already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        root = Path(tmp).resolve() / "apt"
        root.mkdir()
        yield root
        # Keep the existing archive untouched on failure or concurrent staging.
        subprocess.run(["mv", "-Tn", "--", root, output], check=True)
        require(not root.exists(), f"Output already exists: {output}")


def fields(path):
    """Read exactly one Debian control paragraph, rejecting ambiguous duplicates."""
    result = {}
    key = None
    for line in path.read_text().rstrip("\n").split("\n"):
        if line.startswith((" ", "\t")) and key:
            result[key] += "\n" + line
        else:
            key, sep, value = line.partition(":")
            require(sep and re.fullmatch("[A-Za-z0-9-]+", key)
                    and key.lower() not in {k.lower() for k in result}, f"Invalid field in {path}")
            result[key] = value.strip()
    return result


def check_package(deb, target):
    for name, value in target.metadata.items():
        actual = subprocess.check_output(["dpkg-deb", "--field", deb, name], text=True).rstrip("\n")
        require(actual == value, f"Wrong {name} in {deb}, expected {value}")


def index_package(repo, dist, target):
    import catalog

    (dist / PACKAGES).parent.mkdir(parents=True)
    (dist / "main/dep11").mkdir()
    with (dist / PACKAGES).open("wb") as packages:
        subprocess.run(["apt-ftparchive", "packages", "pool"], cwd=repo, stdout=packages, check=True)
    catalog.compose(repo / target.pool, target.app, dist / "main/dep11")


def prepare(root, target, deb, expected):
    repo = root / target.target
    dist = repo / "dists" / target.suite
    pool = repo / target.pool
    pool.parent.mkdir(parents=True)
    require(deb.is_file() and not deb.is_symlink(), f"Expected a regular file: {deb}")
    shutil.copyfile(deb, pool)
    require(digest(pool) == expected, f"Checksum mismatch for {deb}")
    check_package(pool, target)
    index_package(repo, dist, target)
    for name in INDEXES:
        with (dist / (name + ".gz")).open("wb") as gz:
            subprocess.run(["gzip", "-nc", dist / name], stdout=gz, check=True)
    options = []
    for key, value in target.release.items():
        options.extend(["-o", f"APT::FTPArchive::Release::{key}={value}"])
    release = subprocess.check_output(["apt-ftparchive", *options, "release", dist], cwd=repo)
    (dist / "Release").write_bytes(release)


def check_release(dist, target):
    release = fields(dist / "Release")
    for key, value in target.release.items():
        require(release.pop(key, None) == value, f"Wrong {key} in {dist}/Release")
    require(release.pop("Date", None) and {"SHA256", "SHA512"} <= release.keys()
            <= {"MD5Sum", "SHA1", "SHA256", "SHA512"}, f"Unexpected Release fields in {dist}")
    files = {name + suffix for name in INDEXES for suffix in ("", ".gz")}
    for algorithm, block in release.items():
        algo = "md5" if algorithm == "MD5Sum" else algorithm.lower()
        expected = sorted([[digest(dist / f, algo), str((dist / f).stat().st_size), f] for f in files])
        require(sorted(row.split() for row in block.strip().splitlines()) == expected,
                f"Wrong {algorithm} index set, size or hash in {dist}/Release")
    for name in INDEXES:
        raw = dist / name
        require(0 < raw.stat().st_size < 16 * 1024**2, f"Unexpected size for {raw}")
        with gzip.open(dist / (name + ".gz")) as gz:
            require(gz.read(raw.stat().st_size + 1) == raw.read_bytes(), f"Wrong compressed {raw}")


def check_signatures(repo, dist, target):
    app = target.app
    key = repo / f"{app.label.lower()}-archive-keyring.gpg"
    source = repo / f"{app.package}.sources"
    require(key.read_bytes() == app.keyring and source.read_bytes() == app.source(target.target),
            f"Unexpected public key or source in {repo}")
    for inline in (True, False):
        args = ["--output", "-", dist / "InRelease"] if inline else [dist / "Release.gpg", dist / "Release"]
        with tempfile.TemporaryDirectory() as home:
            result = subprocess.run(["gpgv", "--homedir", home, "--keyring", key.resolve(),
                                     "--status-fd", "2", *args], capture_output=True)
        signers = re.findall(rb"^\[GNUPG:\] VALIDSIG ([A-F0-9]+) ", result.stderr, re.MULTILINE)
        require(result.returncode == 0 and signers == [app.fingerprint.encode()],
                f"Signature or fingerprint failed for {args[0] if not inline else args[-1]}")
        if inline:
            require(result.stdout == (dist / "Release").read_bytes(), f"InRelease differs from Release in {dist}")


def files(root):
    require(root.is_dir() and not root.is_symlink(), f"Expected directory: {root}")
    found = set()
    for path in root.rglob("*"):
        require(not path.is_symlink() and (path.is_dir() or path.is_file()), f"Unexpected file: {path}")
        if path.is_file():
            found.add(path.relative_to(root))
    return found


def version_number(version):
    return tuple(map(int, re.split("[.-]", version)))


def check_contents(pool, target, dist):
    """Independently bind dependency fields, desktop metadata and icons to the release DEB."""
    check_package(pool, target)
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        rebuilt = repo / "dists" / target.suite
        (repo / target.pool).parent.mkdir(parents=True)
        shutil.copyfile(pool, repo / target.pool)
        index_package(repo, rebuilt, target)
        require(fields(dist / PACKAGES) == fields(rebuilt / PACKAGES), f"Package fields differ for {pool}")
        for name in INDEXES[1:]:
            actual, expected = dist / name, rebuilt / name
            if name.endswith(".yml"):
                # AppStream versions can serialize identical DEP-11 data with different quoting.
                xml = [repo / "actual.xml", repo / "expected.xml"]
                for source, dest in zip((actual, expected), xml):
                    subprocess.run(["appstreamcli", "convert", source, dest], check=True)
                actual, expected = xml
            require(actual.read_bytes() == expected.read_bytes(), f"Catalog differs from package: {name}")


def validate(root, targets, *, signed, historical=False, deep=False):
    remaining = files(root)
    for target, expected in targets:
        app = target.app
        repo = root / target.target
        dist = repo / "dists" / target.suite
        pool = repo / target.pool
        required = [pool, dist / "Release"]
        required.extend(dist / (name + suffix) for name in INDEXES for suffix in ("", ".gz"))
        if signed:
            required.extend([dist / "InRelease", dist / "Release.gpg", repo / f"{app.package}.sources",
                             repo / f"{app.label.lower()}-archive-keyring.gpg"])
        for path in required:
            require(path.relative_to(root) in remaining, f"Missing {path}")
            remaining.remove(path.relative_to(root))
        if signed:
            check_signatures(repo, dist, target)
        check_release(dist, target)
        index = fields(dist / PACKAGES)
        require(digest(pool) == expected, f"Package checksum mismatch: {pool}")
        metadata = {**target.metadata, "Filename": str(target.pool), "Size": str(pool.stat().st_size),
                    "SHA256": expected, "SHA512": digest(pool, "sha512")}
        for key, value in metadata.items():
            require(index.get(key) == value, f"Wrong {key} in {dist}/{PACKAGES}")
        if historical:
            for older in pool.parent.glob("*.deb"):
                if older != pool:
                    old = re.fullmatch(rf"{re.escape(app.package)}_({VERSION})~{target.suite}_amd64\.deb", older.name)
                    require(old and version_number(old[1]) < version_number(target.version),
                            f"Unexpected or newer pool entry: {older}")
                    remaining.remove(older.relative_to(root))
        if deep:
            check_contents(pool, target, dist)
    require(not remaining, f"Unexpected files in archive: {remaining}")


def sign(unsigned, output, targets, home):
    """No dpkg, AppStream, private-key import/export, or package execution in this step."""
    require(home.is_absolute() and home.is_dir(), "Set GNUPGHOME to an existing absolute directory")
    validate(unsigned, targets, signed=False)
    with stage(output) as root:
        shutil.copytree(unsigned, root, dirs_exist_ok=True)
        for target, _ in targets:
            app = target.app
            repo = root / target.target
            dist = repo / "dists" / target.suite
            (repo / f"{app.label.lower()}-archive-keyring.gpg").write_bytes(app.keyring)
            (repo / f"{app.package}.sources").write_bytes(app.source(target.target))
            signer = ["gpg", "--no-options", "--batch", "--homedir", home,
                      "--local-user", app.fingerprint + "!", "--digest-algo", "SHA256"]
            subprocess.run([*signer, "--clearsign", "--output", dist / "InRelease", dist / "Release"], check=True)
            subprocess.run([*signer, "--armor", "--detach-sign", "--output", dist / "Release.gpg",
                            dist / "Release"], check=True)
        validate(root, targets, signed=True)


def current(previous, targets):
    """Validate the current archive and refuse any downgrade or replacement."""
    files(previous)
    prior = []
    for target, expected in targets:
        index = fields(previous / target.target / "dists" / target.suite / PACKAGES)
        old = replace(target, version=index["Version"].removesuffix("~" + target.suite))
        require(version_number(old.version) <= version_number(target.version), "Refusing release rollback")
        require(old.version != target.version or index["SHA256"] == expected, "Refusing to overwrite a pool file")
        prior.append((old, index["SHA256"]))
    require(len({t.version for t, _ in prior}) == 1, "Existing suites disagree on version")
    validate(previous, prior, signed=True, historical=True)
    return prior[0][0].version == targets[0][0].version


def merge(signed, previous, output, targets):
    """Verify both snapshots before allowing pool retention or replacing current indexes."""
    validate(signed, targets, signed=True)
    current(previous, targets)
    with stage(output) as root:
        shutil.copytree(signed, root, dirs_exist_ok=True)
        for target, _ in targets:
            src = previous / target.target / target.pool.parent
            for deb in src.glob("*.deb"):
                dest = root / deb.relative_to(previous)
                if not dest.exists():
                    shutil.copyfile(deb, dest)
        validate(root, targets, signed=True, historical=True)


@contextmanager
def rehearsal_key(app):
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        gpg = ["gpg", "--batch", "--no-options", "--homedir", home]
        try:
            subprocess.run([*gpg, "--passphrase", "", "--quick-generate-key",
                            "Archive test <test@example.invalid>", "rsa3072", "sign", "1d"], check=True)
            keys = subprocess.check_output([*gpg, "--with-colons", "--list-keys"], text=True)
            fingerprint = next(line.split(":")[9] for line in keys.splitlines() if line.startswith("fpr:"))
            armor = subprocess.check_output([*gpg, "--armor", "--export", fingerprint], text=True)
            yield replace(app, fingerprint=fingerprint, armor=armor, url="https://example.invalid/apt",
                          sources={}), home
        finally:
            subprocess.run(["gpgconf", "--homedir", home, "--kill", "gpg-agent"], check=False)


def rehearse(unsigned, targets, destination=None):
    with tempfile.TemporaryDirectory() as tmp, rehearsal_key(targets[0][0].app) as (app, home):
        test = [(replace(target, app=app), sha) for target, sha in targets]
        signed = destination or Path(tmp) / "signed"
        sign(unsigned, signed, test, home)
        validate(signed, test, signed=True, deep=True)
        if not destination:
            merge(signed, signed, Path(tmp) / "merged", test)


def public(targets, app_name):
    require(Path("/.dockerenv").is_file() and os.geteuid() == 0, "Run only inside a disposable Docker container")
    info = platform.freedesktop_os_release()
    pair = f"{info['ID']}/{info['VERSION_CODENAME']}"
    for target, expected in targets:
        if target.target == pair:
            app = target.app
            source = f"{pair}/{app.package}.sources"
            subprocess.run(["bash", HERE / "public.sh", app.package, app.component, target.metadata["Version"],
                            f"{app.url}/{source}", app.sources["apt/" + source], expected, app_name], check=True)
            return
    raise ValueError(f"Unsupported distribution: {pair}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for action in ("prepare", "sign", "verify", "merge", "rehearse", "public", "local"):
        sub = commands.add_parser(action)
        sub.add_argument("--app", required=True)
        if action == "local":
            sub.add_argument("deb", type=Path)
        else:
            sub.add_argument("--version", required=True)
            sub.add_argument("--checksums", required=True, type=Path)
        if action in ("prepare", "rehearse"):
            sub.add_argument("--packages", type=Path, required=True)
        if action in ("sign", "verify", "merge"):
            sub.add_argument("--input", type=Path, required=True)
        if action in ("local", "prepare", "sign", "merge"):
            sub.add_argument("--output", type=Path, required=True)
        if action == "merge":
            sub.add_argument("--previous", type=Path, required=True)
        if action == "public":
            sub.add_argument("--disposable", action="store_true", required=True)
    args = parser.parse_args()
    app = policy(args.app)
    if args.command == "local":
        def field(name):
            return subprocess.check_output(["dpkg-deb", "--field", args.deb.resolve(), name], text=True).strip()
        target = Target(app, field(app.distribution_field), field("Version").split("~")[0])
        expected = digest(args.deb)
        with tempfile.TemporaryDirectory() as tmp:
            prepare(Path(tmp), target, args.deb, expected)
            rehearse(Path(tmp), [(target, expected)], args.output)
        return

    targets = release_set(app, args.version, args.checksums)
    if args.command in ("prepare", "rehearse"):
        require({path.name for path in args.packages.glob("*.deb")} == {t.asset for t, _ in targets},
                "Unexpected set of DEBs")
        with tempfile.TemporaryDirectory() as tmp:
            out = args.output if args.command == "prepare" else Path(tmp) / "unsigned"
            with stage(out) as root:
                for target, expected in targets:
                    prepare(root, target, args.packages / target.asset, expected)
                validate(root, targets, signed=False)
            if args.command == "rehearse":
                rehearse(out, targets)
    elif args.command == "sign":
        sign(args.input, args.output, targets, Path(os.environ.get("GNUPGHOME", "")))
    elif args.command == "verify":
        validate(args.input, targets, signed=True, deep=True, historical=True)
    elif args.command == "merge":
        merge(args.input, args.previous, args.output, targets)
    elif args.command == "public":
        public(targets, args.app)
    print(f"{args.command} passed for {app.package} {args.version} ({len(targets)} suites)")


if __name__ == "__main__":
    os.umask(0o022)
    os.environ["LC_ALL"] = "C"
    try:
        main()
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as exc:
        sys.exit(f"APT archive failed: {exc}")
