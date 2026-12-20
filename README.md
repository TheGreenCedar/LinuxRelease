# LinuxRelease

BatCave and Speakerdesk use one set of checks for Linux packages. Each application builds and tests its own release. This repository validates the handoff and keeps publishing credentials out of the build.

| Producer | Supported inputs |
| --- | --- |
| [BatCave](https://github.com/TheGreenCedar/BatCave) | Fedora 45 source and binary RPMs, Debian 12 and 13 and Ubuntu 24.04 and 26.04 DEBs |
| [Speakerdesk](https://github.com/TheGreenCedar/Speakerdesk) | Fedora 45 source and binary RPMs |

The [producer action](action.yml) accepts a directory containing one target's exact files. It checks package headers, version, architecture and repository identity, then stores the files and a hash manifest in a GitHub Actions artifact for 30 days. The [registry](policy/apps.json) limits the allowed repositories, workflows and targets. Pin the action to a full reviewed commit.

An artifact is a candidate. A release requires separate approval for each application and destination. The producer receives no signing or publishing credentials.

Run the offline tests with `python3 -m unittest discover -s tests -v`.
