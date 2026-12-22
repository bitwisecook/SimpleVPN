# Releasing SimpleVPN

This is the runbook for cutting a signed, notarized, double-click installer DMG release
via GitHub Actions (`.github/workflows/release.yml`).

Two build paths exist and serve different purposes:

- **`Tools/build-notarize-install.sh`** — the local live-test path. Builds,
  notarizes, staples, and installs straight to `/Applications` so you can
  confirm the system extension activates on this Mac. Not used by CI.
- **`Tools/build-release-dmg.sh`** — the distribution path. Builds, notarizes
  + staples the `.app`, packages it into a DMG, notarizes + staples the DMG
  too, and stops (does not install anywhere). This is what CI runs, and it is
  written to behave identically whether run by hand or by the workflow.

Release builds require an Apple silicon Mac with Xcode 27.2 or later and
produce a universal DMG for Intel and Apple silicon Macs running macOS Tahoe
26 or later. `Tools/verify-macos-compatibility.sh` checks both architectures
and the minimum macOS version in the app, extension, framework and helpers.
Before shipping Intel support, test the notarized build on an Intel Mac
running Tahoe 26.7.3. Launch the app, approve its extension, connect and
disconnect a VPN, and confirm traffic flows through the tunnel.

## Required GitHub secrets

Set these under **Settings > Secrets and variables > Actions > Repository
secrets**. Nothing here is optional — `release.yml` fails fast with a clear
message if any is missing.

| Secret | What it is |
|---|---|
| `DEVID_APP_CERT_P12_BASE64` | base64 of the exported `Developer ID Application: James Deucker (QVUFB5676H)` certificate + private key, as a `.p12` |
| `DEVID_APP_CERT_P12_PASSWORD` | the password the `.p12` was exported with |
| `CI_KEYCHAIN_PASSWORD` | any strong random string — password for the throwaway keychain `import-signing.sh` creates fresh on every run and destroys at the end |
| `PROFILE_APP_BASE64` | base64 of the `SimpleVPN App DirectDist.provisionprofile` |
| `PROFILE_TUNNEL_BASE64` | base64 of the `SimpleVPN Tunnel DirectDist.provisionprofile` |
| `ASC_API_KEY_P8_BASE64` | base64 of the App Store Connect API `.p8` private key used for notarization |
| `ASC_API_KEY_ID` | that key's Key ID |
| `ASC_API_ISSUER_ID` | that key's Issuer ID |
| `SPARKLE_ED_PRIVATE_KEY` | the Sparkle EdDSA private key, fed to `sign_update --ed-key-file -` to sign the DMG for the appcast. **This one does NOT fail fast** — the appcast step runs after signing and notarization, so a missing value wastes a whole release run under `set -euo pipefail`. |

`gh release create` needs no secret of its own — it authenticates with the
workflow's built-in `${{ github.token }}`, scoped by the job's
`permissions: contents: write`.

### Producing each secret value

**The Developer ID Application certificate.** This cannot be created via the
App Store Connect API (it 403s) — per `AGENTS.md`, only the account holder can
create it, in Xcode ▸ Settings ▸ Accounts ▸ Manage Certificates. Once it
exists in your login keychain:

```sh
# Export from Keychain Access (or `security export`) as DeveloperIDApplication.p12
# with a password, then:
base64 -i DeveloperIDApplication.p12 | pbcopy
# paste into the DEVID_APP_CERT_P12_BASE64 secret
```

Set `DEVID_APP_CERT_P12_PASSWORD` to whatever password you exported it with.

**Provisioning profiles.** `SimpleVPN App DirectDist` and
`SimpleVPN Tunnel DirectDist` can be created/downloaded via the ASC API or
Xcode's UI (unlike the certificate itself, profiles are scriptable). Download
each `.provisionprofile` / `.mobileprovision` file, then:

```sh
base64 -i "SimpleVPN App DirectDist.provisionprofile" | pbcopy
# paste into PROFILE_APP_BASE64

base64 -i "SimpleVPN Tunnel DirectDist.provisionprofile" | pbcopy
# paste into PROFILE_TUNNEL_BASE64
```

To confirm which profile is which (or debug a "Name mismatch" failure from
`Tools/ci/import-signing.sh`), read a profile's embedded name and expiry
locally:

```sh
security cms -D -i "SimpleVPN App DirectDist.provisionprofile" | plutil -extract Name raw -
security cms -D -i "SimpleVPN App DirectDist.provisionprofile" | plutil -extract ExpirationDate raw -
```

**The App Store Connect API key.** This is the same `.p8` the `asc` CLI and
`~/.asc/credentials.json` use locally for notarization
(`~/.asc/AuthKey_<keyID>.p8`). Find the Key ID and Issuer ID in App Store
Connect ▸ Users and Access ▸ Integrations ▸ Keys, or read them out of
`~/.asc/credentials.json` on a Mac that already has `asc auth login` set up.

```sh
base64 -i AuthKey_XXXXXXXXXX.p8 | pbcopy
# paste into ASC_API_KEY_P8_BASE64; the "XXXXXXXXXX" part is ASC_API_KEY_ID
```

**`CI_KEYCHAIN_PASSWORD`** — just generate a random string, e.g.
`openssl rand -base64 32`. It only ever protects a keychain that exists for
the lifetime of one job run on an ephemeral runner.

## Cutting a release

```sh
git tag -a v0.7-476 -m "SimpleVPN 0.7-476"
git push origin v0.7-476
```

Tag releases as `v<major>.<minor>-<build>` on `main`. Use the next number after
the checked-in `BUILDNUMBER`. The universal release asset uses the filename
`SimpleVPN-<version>-<build>-universal.dmg`. The workflow checks that the
signed app's build number matches the tag. Every Xcode Build action—Run, Test, Profile, Archive,
local distribution and CI distribution—first builds the `BuildNumber` legacy
dependency. It calls `Tools/bump-build-number.sh` exactly once, advancing the
committed `BUILDNUMBER` file and `project.yml` together. Clean does not consume
a number.

Xcode freezes `CURRENT_PROJECT_VERSION` before scheme pre-actions run, so a
normal pre-build bump would affect only the next artifact. To avoid that
off-by-one trap, the app and packet-tunnel targets stamp the newly allocated
number into their generated Info.plists in final build phases, before Xcode
signs them. Each phase declares the generated plist as an input, which orders
it after Xcode's `ProcessInfoPlistFile` task. Xcode's script sandbox must be
disabled on those two targets because it makes declared inputs read-only;
without that narrow exception the in-place stamp is denied. Distribution
scripts read `CFBundleVersion` back from the produced app; the release workflow
uses that exact value as the appcast's
`sparkle:version`. `github.run_number` and machine-local fallback counters are
deliberately not used.

The Sparkle appcast is generated in the same job: it is written to
`build/dist/appcast.xml`, uploaded as an artifact, and served from
`releases/latest/download/appcast.xml`.

## Rehearsing without publishing

Run the workflow manually from the Actions tab (or `gh workflow run release.yml
-f dry_run=true`). This exercises the entire pipeline — engine build/cache,
signing import, build, both notarization passes, DMG packaging, verification
— and uploads the DMG as a workflow artifact, but skips `gh release create` so
nothing public is published. Useful before a real tag, or to warm the engines
cache ahead of a release (see below).

## Keeping the engines cache warm

`Tools/build-*-xcframework.sh` compile three third-party C/C++ libraries from
source and are the slow part of a cold build (20-45 minutes). GitHub evicts an
`actions/cache` entry unused for 7 days; since tags are typically cut less
often than that, `.github/workflows/engines-cache.yml` runs weekly (Mondays,
04:17 UTC) purely to touch that cache entry so it stays warm. It can also be
triggered by hand (`workflow_dispatch`) right before cutting a release. A
release build never *depends* on the cache being warm — the `engines` job in
`release.yml` is a complete cold-build path on its own — but a cache hit is
the difference between a ~10-25 minute release build and a ~1 hour one.

## When notarization is rejected

`Tools/lib/notary.sh`'s `notary_submit` prints the full `notarytool submit
--wait` output, and if the status isn't `Accepted`, automatically fetches and
prints `xcrun notarytool log <submission-id>` before failing the step — so the
actual rejection reason (an unsigned nested binary, a missing hardened-runtime
flag, etc.) is right there in the workflow log, not something you have to go
fetch by hand afterward.

There is deliberately no automatic retry around a notary *submission* itself
(as opposed to the codesign `--timestamp` retry, which does retry — see
`build_once` in `Tools/build-release-dmg.sh`): retrying a submission blindly
risks two submissions racing or double-charging Apple's build-info logging.
If Apple's notary service is transiently down or slow, just re-run the failed
job from the Actions tab; the DMG artifact is uploaded on failure too, so nothing
already built is lost.

## What CI cannot validate

A green `release.yml` run proves the DMG is correctly signed, notarized, and
Gatekeeper-passing. It does **not** prove the system extension activates —
that requires a real Mac: install the DMG, launch the app from
`/Applications`, and approve the extension in **System Settings ▸ General ▸
Login Items & Extensions**. Every release still needs that manual smoke test
(see `AGENTS.md`'s local runbook) before being announced as good; CI is not a
substitute for it.

## Provisioning profile expiry

Both `SimpleVPN App DirectDist` and `SimpleVPN Tunnel DirectDist` expire
annually. `Tools/ci/import-signing.sh` warns in the job log if either profile
is within 30 days of expiring, but does **not** renew them. Profiles can be
regenerated via the ASC API; the Developer ID Application **certificate**
cannot (403 — must be done by the account holder in Xcode). If the
certificate itself has expired, CI is blocked until that manual step happens
and the `DEVID_APP_CERT_P12_BASE64` / `DEVID_APP_CERT_P12_PASSWORD` secrets
are re-exported and updated.

## Known risks (read before relying on this pipeline)

### 0.6 distribution record

Version 0.6 was built locally using Xcode 27.2 and macOS SDK 27.2. Initial build
458 was withdrawn and replaced by build 460 under tag `v0.6` to fix the
installer's retained-lock launch handoff. The hosted release run
[`41486700545`](https://github.com/bitwisecook/SimpleVPN/actions/runs/41486700545)
stopped before signing because its selected Xcode 26.6 only provided SDK 26.5.
`Tools/build-release-dmg.sh 0.6` completed locally instead. Both the app and DMG
were notarized, stapled, and accepted by Gatekeeper; both notary logs had no
issues. The DMG's Sparkle signature was checked against the existing updater key.
The initial DMG passed all three installed-app smoke tests. The replacement
passed all 14 installer regression tests and a live upgrade from build 458:
the installer automatically opened the exact `/Applications/SimpleVPN.app`
build 460, exited its helper, ejected the source image, and cleaned up its
download. About independently reported 0.6 (460), and macOS registered the exact
0.6/460 extension as activated and enabled. Optional DNS proxy query
capture remains a separate live acceptance check; these smoke tests do not
enable that proxy or establish live query forwarding.

The hosted runner used then did not provide SDK 27.2. The workflows now run on
the `xcode-27` image.

### How releases are published today

Releases 0.9 to 0.13 were built, notarized and signed for Sparkle on a local
Mac with `Tools/build-release-dmg.sh`, then published with `gh release create`.
Pushing the tag also starts `release.yml`. Cancel that run once the GitHub
release exists: it would build a second DMG and then fail to create a release
that is already there.

### Pipeline risks

- **Runner availability.** The `engines` and `release` jobs run on GitHub's
  `xcode-27` image and select Xcode 27.3. GitHub has sometimes failed to assign
  that runner ("The job was not acquired by Runner of type hosted"), with no
  steps run and no log. Rerun the workflow, or release locally.
- **Homebrew version pins.** `BREW_PINS` in
  `Tools/build-openvpn3-xcframework.sh` stops a cold engine build when Homebrew
  has moved to a newer asio, fmt or xxhash. Bump the pin and rebuild.
- **Metal Toolchain.** Xcode does not include it. After installing or updating
  Xcode, run `xcodebuild -downloadComponent MetalToolchain`, or the globe
  shaders will not compile.
- **The `OPENSSL_PIN` drift guard.** All three engine scripts require the same
  OpenSSL version. On a cache miss, CI runs
  `Tools/ci/install-pinned-openssl.sh`, which delegates to
  `Tools/build-openssl.sh` to build SHA-256-verified upstream source for macOS 26.
  Local builds use the same repository-local installation; no Homebrew tap is
  needed. Changing OpenSSL requires rebuilding all three engine archives.
- **Cache eviction is the default case, not the edge case.** Tags are cut far
  less often than the 7-day cache eviction window, so `engines-cache.yml`
  mitigates but does not eliminate the "next release pays for a cold engine
  build" scenario.
- **Secrets exposure surface.** The `release` job decodes a Developer ID
  private key onto the runner's disk for the job's duration. Keep the
  workflow's trigger tag-only — never add a `pull_request` trigger to
  `release.yml`.

The DMG packaging step uses `dmgbuild==2.0.0` on PATH. Install it in a Python virtual environment for local release builds. CI installs it before packaging.
