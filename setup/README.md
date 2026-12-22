# Owner setup and release guide

Use one Fedora project for both apps. Keep the existing APT signing key and trust chain in BatCave. Building and reviewing packages requires neither of those credentials.

## One-time Fedora setup

1. After the `thegreencedar` Fedora account is active, obtain its [COPR API configuration](https://copr.fedorainfracloud.org/api/). Store the complete configuration as the single environment secret `COPR_CONFIG` in [LinuxRelease → copr](https://github.com/TheGreenCedar/LinuxRelease/settings/environments/31490249204/edit). Restrict deployment to `main`. Keep the configuration out of repository files, chat and command arguments.
2. From [Fedora COPR](https://github.com/TheGreenCedar/LinuxRelease/actions/workflows/fedora.yml) on LinuxRelease `main`, run `setup` once as the owner. This creates or checks `thegreencedar/linux` for Fedora 45 x86-64 with build networking disabled, AppStream requested and [manual repository updates](https://docs.copr.fedorainfracloud.org/user_documentation.html#creating-repositories-manually). The app selector is ignored for setup and key inspection. Other project writers and additional build targets block changes.
3. Use `key` to read the project's public fingerprint when available. Confirm the fingerprint independently through the owner account before recording it in [copr.json](../policy/copr.json). A downloaded key alone never establishes trust. For an empty project whose key appears only after its first build, follow the first-upload rule below.

If the configuration already exists on the owner's computer, the following command can store it directly in GitHub. It replaces the environment secret.

```sh
gh secret set COPR_CONFIG --repo TheGreenCedar/LinuxRelease --env copr < "$HOME/.config/copr"
```

## Review and authorization

Use the [candidate command](../README.md#prepare-a-candidate). Inspect the exact producer run, product QA, bundled dependencies, redistribution notices and review receipts. Commit the reviewed candidate record to LinuxRelease `main`. Registration alone permits no publication. Expired or replaced producer artifacts block a new delivery. Use a new packaging revision for a new build.

The owner approves one app, version and destination at a time by adding a record to [approvals.json](../policy/approvals.json) on LinuxRelease `main`. The following is a template with deliberately invalid placeholders.

```json
{
  "app": "speakerdesk",
  "version": "VERSION-REVISION",
  "destination": "copr-submit",
  "record_sha256": "RECORD_HASH_PRINTED_BY_THE_CANDIDATE_COMMAND",
  "qa": "https://github.com/TheGreenCedar/Speakerdesk/actions/runs/PRODUCER_RUN_ID"
}
```

Use the printed record hash, which covers canonical JSON. The file's whitespace does not affect it. The QA URL must identify the exact successful producer run. Duplicate grants fail closed. Remove the grant to prevent future use. This does not undo an existing publication.

| Destination | Authorized action | Additional requirements |
| --- | --- | --- |
| `copr-submit` | Upload one source RPM and request a public build | Pinned project key, or `"bootstrap": true` for the first upload to empty repositories before the key exists |
| `copr-promote` | Add the inspected build to the public DNF repository | Numeric `build_id` and the exact `inspection_sha256` printed by `inspect` |
| `apt` | Sign and deploy the four BatCave suites | Owner dispatch on the protected tag for the reviewed source |
| `github` | Create a separate Linux-only release in the producer repository | Current clean LinuxRelease main checkout and owner GitHub CLI login |

## Fedora runs

The [Fedora workflow](https://github.com/TheGreenCedar/LinuxRelease/actions/workflows/fedora.yml) defaults to `dry-run`. Select the registered app and version, including the packaging revision without the `.fc45` suffix. Run one project operation at a time and avoid manual changes in COPR while a release is pending.

1. **Dry run.** Verify the source RPM with networking disabled. This contacts no COPR account.
2. **Submit.** After upload approval, run `submit` and save the build ID. **The source, build logs and results become public on submission.** Manual repository updates control DNF availability. An identical retry reuses the recorded build. For the first upload, confirm and record the project key before continuing.
3. **Inspect.** Supply the build ID to `inspect`. It waits for the Fedora rebuild, compares source file digests, checks the pinned signatures on every output, verifies the repository change and tests install, upgrade when a prior version exists, and removal. Review the signed RPM hashes and desktop metadata in `fedora-check`. Record the printed inspection hash for promotion.
4. **Promote.** With the separate promotion grant, select `promote` for that build. A credential-free runner repeats inspection. The writer checks the exact signed results and refuses unrelated pending changes before requesting regeneration. The next job installs from the public repository in a fresh Fedora container. Retry `verify` directly if only public verification needs to run again.

### Testing two builds before publication

Inspect the first build and retain its complete `inspect.json`. To stage a second build against that exact set, add a `staging` entry to `policy/copr.json` alongside the fingerprint. Use the second source RPM’s `package`, `version` (including `.fc45`) and `sha256`, plus the first receipt as `inspection`. Approve only the second submission. The workflow checks the first build and staged RPM hashes before uploading and during inspection. Remove the grant after submission.

COPR publishes the entire project in one update. After both inspections pass and the owner approves the complete set, add a separate `copr-promote` grant for each exact build and its inspection hash. Run `promote` on the **second** candidate. The workflow repeats its inspection, checks both grants, checks the first build against the recorded receipt and refuses any other change. A single grant cannot publish the pair.

After the automatic public install test for the second package, run `verify` on the first. Compare both public receipts with the approved hashes. Remove the grants and `staging` entry once complete, retaining the key fingerprint. If regeneration succeeded but a public check failed, retry `verify` without regenerating.

### Credential isolation

Only the setup, submit and promote operations receive the environment credential. A failed or divergent build requires investigation. Never regenerate around an unexplained pending package. A successful DNF transaction leaves graphical software-center discovery and real desktop behavior to be tested separately.

## BatCave APT

The existing [install page](https://thegreencedar.github.io/BatCave/), `gh-pages` repository paths, source files and signing fingerprint stay fixed. The [trust policy](../apt/policy/batcave) contains only public material. The signing job uses the existing `BATCAVE_APT_SIGNING_KEY_B64` in BatCave's [apt-signing environment](https://github.com/TheGreenCedar/BatCave/settings/environments/31486326980/edit). Never duplicate it in LinuxRelease.

Run [BatCave APT](https://github.com/TheGreenCedar/BatCave/actions/workflows/linux-apt.yml) on `main` with the registered version and `publish` off to rehearse. For an approved release, create the exact tag `apt-sign-VERSION-REVISION` at the registered producer commit. Permit only that reviewed tag in the signing environment and dispatch from it with `publish` on. Keep the tag restriction narrow.

The reusable workflow reads current registration and approval data while using pinned executable code. It prepares indexes before the key is loaded, signs in the protected environment, checks the result on a separate runner and preserves older package files on Pages. Repeating the same operation verifies an existing signed archive and can resume deployment without another signature. Check all four public install, upgrade and removal jobs before announcing availability.

## Optional direct downloads

Run `python3 -m scripts.direct --app APP --version VERSION-REVISION` for an offline plan. Only add `--publish` for a separately approved upload from a clean LinuxRelease `main` checkout. Use a Linux host with `gh`, `git`, `curl`, `rpm` and, for BatCave, `dpkg-deb`. Run only one publisher at a time.

The command stages unsigned native packages and `SHA256SUMS.txt` as a draft under `linux-VERSION-REVISION`. It resumes a matching incomplete draft, refuses conflicting tags or assets and verifies the final public downloads. It preserves the existing latest release. A published tag is read-only. The historical BatCave `linux-0.2.3-1` record is retained for verification.
