# Fedora software center catalog

[Install the catalog](../../README.md#install-on-fedora-45-x86-64) once to browse both applications. COPR still supplies all packages and signatures. Its [Pulp storage backend lacks AppStream publication](https://github.com/fedora-copr/copr/issues/3499#issuecomment-2515183329). Enabling the project flag or regenerating the repository cannot add the missing index. The noarch RPM supplies the catalog directly in `/usr/share/swcatalog`.

## Refresh the listings

Use a new catalog revision when the shipped descriptions, launchers, release notes or icons change. The stores resolve available versions and dependencies from DNF.

1. Review the two signed public Fedora binaries. Update [sources.json](sources.json) with the published versions, build IDs and inspected SHA-256 values. Keep the package names and component IDs in [the shared registry](../../policy/apps.json).
2. Increment the spec release and changelog **before building**. For a new upstream catalog version, also update the archive directory name in the composer. Run the following on Fedora 45 with Python 3, RPM build tools, cpio and appstream-compose. Start in the repository root. Set `packages` to a directory containing the exact signed binaries and `key` to the project public key. The composer verifies both RPM signatures against the pinned fingerprint before extracting their metadata, launchers, icons and licenses.

```sh
python3 fedora/catalog/compose.py "$packages" "$key" out/catalog
rpmbuild --define "_topdir $PWD/out/catalog/build" \
  --define "_sourcedir $PWD/out/catalog" \
  --define "_buildhost linuxrelease" \
  --define "source_date_epoch_from_changelog 1" \
  --define "use_source_date_epoch_as_buildtime 1" \
  -ba fedora/catalog/thegreencedar-appstream.spec
```

3. Review the small source RPM in `out/catalog/build/SRPMS`, verify the spec and source contents, and register it under `fedora/catalog` with its exact version and SHA-256 in [catalog.json](../../policy/catalog.json). Keep `approval` null until authorized. Only the reviewed source RPM is tracked.
4. On a clean Fedora desktop with the project enabled and neither app installed, check the baseline, install the locally built catalog and reopen each store. Search by name. Confirm the displayed app, icon, version, package and Install action. Verify that removing the catalog removes its files and leaves applications alone.
5. Use the [Fedora workflow](https://github.com/TheGreenCedar/LinuxRelease/actions/workflows/fedora.yml) with `catalog` and the registered version including the revision. Follow the [protected release process](../../setup/README.md). The catalog has a separate single-use approval in its registration. For `submit`, set `action` to `submit` and `sha256` to the source hash. Clear the grant on acceptance. Run `inspect` on the returned build, compare all payload digests and repeat the store checks on the signed RPM.
6. For an approved promotion set `action` to `promote`, retain the same source hash and include the numeric `build_id` and exact `inspection_sha256`. Run `promote`. Check the public verification receipt, repeat both searches after installing the catalog from live DNF, then clear the grant. The catalog cannot bootstrap trust or be promoted alongside pending app builds.

The verification receipt distinguishes the installed catalog from the repository's native AppStream index. On Pulp, `repository_appstream_metadata` can remain false even when the installed catalog works.
