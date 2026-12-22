# LinuxRelease

Build and review Linux packages for [BatCave](https://github.com/TheGreenCedar/BatCave) and [Speakerdesk](https://github.com/TheGreenCedar/Speakerdesk) from one place. Each app owns its recipes, version and product tests. LinuxRelease checks the exact files and handles signing and delivery after separate owner approval.

## Install on Fedora 45 x86-64

Enable the [shared COPR repository](https://copr.fedorainfracloud.org/coprs/thegreencedar/linux/) once. For KDE Discover and GNOME Software, install the shared catalog.

```sh
sudo dnf copr enable thegreencedar/linux
sudo dnf install --refresh thegreencedar-appstream
```

Close and reopen your software center, then search for **BatCave Monitor** or **Speakerdesk**. The catalog contains the listings and icons. Each app installs separately. Keep the repository enabled for installs and updates.

For a direct terminal install, enable the repository and skip the catalog. Keep only the package names you want.

```sh
sudo dnf install batcave-monitor speakerdesk
```

When DNF asks to import the project signing key, compare the full fingerprint with the [pinned fingerprint](policy/copr.json). Both apps receive updates through DNF.

## Prepare a candidate

From a current checkout of this repository, use Python 3.11+ and the owner's authenticated GitHub CLI. Pick one app.

```sh
python3 -m scripts.candidate batcave --build
python3 -m scripts.candidate speakerdesk --build
```

The command starts that app's package workflow on `main`, waits for the [shared review](https://github.com/TheGreenCedar/LinuxRelease/actions/workflows/review.yml) and saves a local record in [policy/candidates](policy/candidates). It prints the GitHub run links and the record hash. It never grants approval, commits a change or publishes an app.

Use `--run PRODUCER_RUN_ID` instead of `--build` to reuse an existing package build. Use `--review REVIEW_RUN_ID` to resume a shared review. A different build needs a new packaging revision once a version is registered.

| App | Packages checked | Distribution options |
| --- | --- | --- |
| [BatCave](https://github.com/TheGreenCedar/BatCave/actions/workflows/linux-distribution.yml) | Fedora 45 source and binary RPMs, Debian 12 and 13 and Ubuntu 24.04 and 26.04 DEBs | Shared Fedora COPR, [existing signed APT repositories](https://thegreencedar.github.io/BatCave/), optional Linux-only downloads |
| [Speakerdesk](https://github.com/TheGreenCedar/Speakerdesk/actions/workflows/linux-build.yml) | Fedora 45 source and binary RPMs | Shared Fedora COPR, optional Linux-only downloads |

## What the review proves

The pinned [handoff action](action.yml) checks package headers, versions and architecture. It stores only the selected native packages and their receipt in each `linuxrelease-*` artifact for 30 days. The [registry](policy/apps.json) defines each producer, workflow and target. The central review checks the successful owner run, exact source, run attempt, artifact IDs, archive digests, package names, sizes and SHA-256 hashes.

Fedora review checks the source RPM offline. COPR builds and signs a separate binary after approval. BatCave review also rehearses APT signing with a disposable key. The candidate command tests all four live APT sources and upgrades real installed copies to any newer candidate in disposable containers.

The records keep `public_ready` false. Desktop testing, redistribution review and publication decisions remain separate. Existing Apple, portable Linux and in-app update channels keep their own delivery paths.

## Release operations

[Maintaining the software center catalog](fedora/catalog/README.md) covers the metadata package shared by both apps.

[Setup and release guide](setup/README.md) covers the one Fedora credential, the existing BatCave signing key, destination approvals, retries and verification. [Approval policy](policy/approvals.json) starts empty. No producer receives a signing key or COPR credentials.

Run the offline tests on Linux with Python 3.11+ and GnuPG.

```sh
python3 -m unittest discover -s tests -v
```
