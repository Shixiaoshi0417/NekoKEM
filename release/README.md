# Build workflows and Android signing

GitHub Actions has four workflow definitions:

- `ci.yml` (`CI`) builds and tests pull requests targeting any branch, pushes to
  `main`, and manual runs. It contains the Linux Core/analyzer/sanitizer/fuzz
  suite, x86_64/aarch64 release-package and installer tests, Android JVM and
  API 26/29/35/36 device tests, native Windows CLI security/interoperability/performance
  checks, the Windows Compose GUI bridge/screenshot/installer checks, and native macOS
  arm64 CLI/Core/sanitizer/filesystem/interoperability and GUI/app/package checks,
  plus Linux x86_64/ARM64 Compose GUI bridge, screenshot, ELF/package and
  installed-window checks.
- `release.yml` (`Release`) builds artifacts only when run by hand. It
  produces Linux x86_64/aarch64 archives, a signed Android arm64 APK, and Windows
  CLI/GUI packages, macOS arm64 CLI/GUI packages and Linux x86_64/ARM64 GUI
  `.deb`/`.rpm`/portable archives/AppImages/Flatpak bundles. Regression suites run in CI. Source checksums, dependency
  versions, compiler hardening, binary imports/protections,
  icons, APK identity/signature and package checksums remain build requirements.
  Its final job selects the 22 public packages and their `SHA256SUMS.txt` with
  `.github/scripts/release_assets.py` and attests each with GitHub build
  provenance (`actions/attest-build-provenance`), binding it to this run, this
  workflow and the built commit. Release never reads or writes an Actions
  cache: OpenSSL, Rust and Gradle dependencies are built or fetched from
  scratch in every run, so nothing a CI run stored can reach a release package
  or its attestation.
- `publish.yml` (`Publish`) turns one successful Release run of `main` into a
  GitHub Release. It runs only from `main` and only by hand.
- `fuzz.yml` (`Fuzz`) runs long AFL++ sessions against the four parser and
  decryption harnesses every Sunday, by hand, or for one minute per target when
  the workflow itself changes.

The shared Linux/Windows/macOS CLI build scripts default to `NEKOKEM_BUILD_TESTS=1`.
Release sets it to `0`, which omits the Linux cryptographic smoke test and Windows
test executables and macOS regression suites while retaining the required dependency and artifact checks.
CI verifies that both modes produce identical CLI binaries/packages.

Run Release from the Actions page or with `gh workflow run release.yml --ref main`.
Build artifacts are available on that run; this workflow only builds, attests and
uploads artifacts to Actions. Publishing is a separate maintainer step:

1. Merge the version bump and `release/<tag>.md` (Chinese first, English below,
   with the `<!-- RELEASE_ZH_METADATA -->` and `<!-- RELEASE_EN_METADATA -->`
   placeholders) into `main`, then wait for that commit's CI run.
2. Run Release on `main` for the same commit.
3. Run Publish: `gh workflow run publish.yml --ref main -f tag=v6.1.0 -f ci_run=<CI run ID> -f release_run=<Release run ID>`.
4. Point the Arch Linux package at the published release:
   `python3 scripts/update_arch_package.py 6.1.0` reads that release's
   `SHA256SUMS.txt` and rewrites `linux/arch/PKGBUILD` and `linux/arch/.SRCINFO`;
   commit the result. To publish on the AUR, copy `PKGBUILD`, `.SRCINFO` and
   `nekokem.desktop` into the `nekokem-bin` AUR repository and push.
5. Point the Flatpak manifest at the same release:
   `python3 scripts/update_flatpak_manifest.py 6.1.0` rewrites the archive URLs
   and checksums in `linux/flatpak/io.github.shixiaoshi0417.NekoKEM.json` and
   adds the release to the AppStream metadata; commit the result. A Flathub
   repository, once it exists, takes the same manifest (see
   [linux/flatpak/README.md](../linux/flatpak/README.md)).

Publish checks that both runs succeeded on the same `main` commit, that the CI
run came from a push to `main` or a manual run and the Release run from a manual
run (a pull-request run tests a merge tree, not the commit it reports), downloads the
Release artifacts and verifies the internal checksums, every package's version,
source commit and run, the APK's signer and identity, and that every public asset
carries this Release run's attestation. It fills the build records into the notes
from the built commit, creates a draft, checks every uploaded digest and only then
publishes the release. Uploads and edits use the returned release ID, and every
release-list page is checked. Only the highest published stable semantic version
is marked Latest; publishing an older version preserves the existing Latest.
An interrupted upload can resume from an exact partial draft. Verification or
API failures restore that release to a draft; if recovery itself fails, the log
names its release ID and reports that its status needs manual inspection. A
release that was already published before the run is never modified. Windows
CLI and GUI package metadata includes the application version, which Publish
checks along with the source commit and build run.

CI runs `scripts/check_versions.py` and mutation tests before its Linux suite.
The application version in `desktop/bridge/Cargo.toml` (the library every desktop app
shares) is compared with CLI, Android, the bridge lockfile, the Compose and SwiftUI apps, packaging declarations,
Android signing version/name/code and all five Android display strings. This
check changes no application, Core or container version.

## Toolchain version policy

CI and Release explicitly select Rust `1.99.0`, Node.js `24.21.0` and Python
`3.13.16`. OpenSSL is `4.1.1`. The Android app is built with build-tools `36.0.0`; the APK
is signed and verified with build-tools `35.0.0`. Their existing checksum/SDK checks
stay in place. Publish uses exactly build-tools
`35.0.0` even when a runner also has a newer version. The Publish token is
available only to the publication step. Windows OpenSSL caches are saved only
after successful build steps; Release continues to use no caches.

MSYS2 deliberately retains `update: true`: its rolling repository does not
maintain an installable, supported set of historical package versions, and
partially upgrading its runtime and UCRT64 compiler packages can break their
ABI or dependency relationships. The setup action is pinned by commit, the
installed compiler version identifies the OpenSSL cache and is recorded in
Windows CLI/GUI build metadata, and native CI checks validate the resulting
packages. Runner system packages, JDK 17 security updates, platform-tools and
SDK command-line tools likewise follow the supported runner/repository updates;
the API 26/29/35/36 tests, native compiler checks and pinned NDK/CMake/build-tools
validate these boundaries. These components are intentionally not claimed to
form a fully reproducible toolchain snapshot.

Android is built in two jobs. `build-apk` runs Gradle with
`-PnekokemUnsignedRelease=true` and no signing material, and its Gradle cache
is disabled. `signed-apk` then signs that APK with `apksigner` (APK Signature
Scheme v2, as every release since v3.2.0) in a job that runs no build code.
It first checks that the downloaded APK has the SHA-256 `build-apk` recorded,
since another job of the same run could replace a named artifact. Only the
signing step receives the secrets, in its own environment and never through
`GITHUB_ENV`; `.github/scripts/sign_android_release.py sign` keeps them in a
private temporary directory removed before the step ends. A later step without
any secret (`sign_android_release.py verify`) checks that signing changed no
APK entry and verifies the signer, identity, ABI and 16 KB alignment, so the
tools that parse the APK never run beside the key. CI runs the same path on
every change with a throwaway key.

Only `signed-apk` uses the GitHub Environment named `NekoKEM`, and only when
Release runs on `main`. Set the Environment's deployment branches to `main`
only (Settings → Environments → NekoKEM → Deployment branches and tags →
Selected branches), so a workflow edited on any other branch cannot reach the
secrets. The Environment requires:

- `NEKOKEM_RELEASE_KEYSTORE_BASE64`: base64 of the PKCS12 signing keystore.
- `NEKOKEM_RELEASE_STORE_PASSWORD`
- `NEKOKEM_RELEASE_KEY_ALIAS`
- `NEKOKEM_RELEASE_KEY_PASSWORD`

Normal Release builds always use the existing signing identity. The APK signer
must match the certificate published with v3.2.0; missing or mismatched credentials
fail the build. Key rotation requires a separate, explicitly authorized maintainer
operation and a migration warning because a new key cannot update existing APKs.
The job retains the Environment's approval and branch protection rules.

The Android artifact contains the signed APK and its public build metadata.
Normal releases sign with the existing key and produce no recovery envelope;
keep your own offline backup of that keystore, because Environment secrets
cannot be read back. Only an explicitly authorized rotation, which creates a
new key inside the run, adds `signing-recovery.p7m`: a CMS envelope encrypted
with AES-256-GCM and RSA-OAEP/SHA-256 to the pinned public recovery recipient.
Actions artifacts of this public repository can be downloaded by anyone, so
that envelope is public ciphertext whose secrecy rests on the recipient's
RSA-4096 private key, which stays outside the repository; download and decrypt
it promptly and let the artifact expire. Plaintext signing keys/passwords and
the recovery private key must never be uploaded. Plaintext signing material is
removed even when the job fails.

Releases up to v5.0.0 contain 14 packages, with the earlier Tauri desktop app.
From v5.1.0, the desktop packages are the Compose (Windows, Linux) and
SwiftUI (macOS) apps, and the Windows installer joins them, for 15 packages up
to v5.2.0. From v6.0.0, releases add an AppImage and a Flatpak bundle for each Linux
architecture and a Windows EXE installer, for 20 packages; from v6.1.0,
releases add the unsigned iOS IPA, for 21; the next release adds the
unsigned iOS 12 legacy IPA, for 22:

| Platform | Public assets |
|---|---|
| Android ARM64 | `app-release.apk` |
| Windows x64 | `NekoKEM-windows-x86_64.zip`, `NekoKEM-Windows-GUI.zip`, `NekoKEM-Windows-GUI.msi`, `NekoKEM-Windows-GUI.exe` |
| macOS Apple Silicon | `NekoKEM-macos-arm64.tar.gz`, `NekoKEM-macos-arm64-GUI.zip`, `NekoKEM-macos-arm64-GUI.dmg` |
| iOS / iPadOS arm64 | `NekoKEM-iOS-arm64-unsigned.ipa`, `NekoKEM-iOS-legacy-arm64-unsigned.ipa` |
| Linux x86_64 | `NekoKEM-linux-x86_64.tar.gz`, `NekoKEM-linux-x86_64-GUI.deb`, `NekoKEM-linux-x86_64-GUI.rpm`, `NekoKEM-linux-x86_64-GUI.tar.gz`, `NekoKEM-linux-x86_64-GUI.AppImage`, `NekoKEM-linux-x86_64-GUI.flatpak` |
| Linux ARM64 | `NekoKEM-linux-aarch64.tar.gz`, `NekoKEM-linux-aarch64-GUI.deb`, `NekoKEM-linux-aarch64-GUI.rpm`, `NekoKEM-linux-aarch64-GUI.tar.gz`, `NekoKEM-linux-aarch64-GUI.AppImage`, `NekoKEM-linux-aarch64-GUI.flatpak` |

Publish only packages from the successful Release run for the exact CI-validated
source; the Publish workflow enforces this. One more asset, top-level
`SHA256SUMS.txt`, lists all the packages. The notes record the source commit,
CI/Release run links, Android signer and public asset hashes, as in the
[Chinese-then-English v6.1.0 notes](v6.1.0.md). Releases after v4.1.0 also carry
build provenance attestations; v4.1.0 and earlier do not.
A rotation's encrypted signing recovery envelope is never selected for
publication; **do not attach it to the public GitHub Release**. Windows application EXEs and
the installers are unsigned.

Android v6.1.0 uses versionCode `19`, keeps the v3.2.0/v3.3.0 signing identity and
supports an in-place update. Only old-signer v3.1.x installations need backup
verification and uninstall/reinstall. Keep the existing square artwork for Android,
use transparent outer white areas for Windows EXE icons, reuse those PNGs for
macOS/Linux, and use a separate rounded image for README display.

The v3.2.0 bootstrap key rotation and publication records remain historical audit
data. Their one-time workflows and hard-coded publication automation have been
retired in favor of these two entry points.

## Desktop build artifacts

`desktop/scripts/package-desktop.py` checks each built desktop app and writes its
packages, `gui-SHA256SUMS.txt` and build records (source commit, run, version). CI
runs the same commands on every pull request, installs the DEB on Ubuntu 24.04 and
the RPM on Fedora 44, installs the Windows app with the EXE installer, and starts
the packaged apps, the AppImage through FUSE; Release only builds and checks.
See the [desktop GUI documentation](../desktop/README.md).

Windows x64 (Compose Multiplatform, `windows-2022`):

- `NekoKEM-Windows-GUI.msi`: the installer, with a Start menu entry.
- `NekoKEM-Windows-GUI.exe`: an installer program that carries the same MSI and
  runs `msiexec` with its arguments, for those who expect a setup EXE.
- `NekoKEM-Windows-GUI.zip`: the same application folder with `build-metadata.json`.

The bridge is one DLL without MinGW or OpenSSL runtime DLLs. Nothing is
Authenticode signed.

macOS Apple Silicon (`macos-26` for the SwiftUI app and its macOS 26 SDK; the CLI
stays on `macos-15`):

- `NekoKEM-macos-arm64.tar.gz`: native CLI and Terminal menu launcher.
- `NekoKEM-macos-arm64-GUI.zip`: `NekoKEM.app` and `build-metadata.json`.
- `NekoKEM-macos-arm64-GUI.dmg`: a disk image of the same folder.

The app runs on macOS 13 or newer and is arm64 only. OpenSSL 4.1.1 is statically
linked with arm64 assembly acceleration; macOS system libraries and frameworks
remain runtime dependencies. CLI and GUI use ad-hoc signatures, with no Developer
ID or Apple notarization: the build verifies their structure and integrity, which
does not authenticate the publisher or guarantee Gatekeeper acceptance. See
[macOS usage](../macos/README.md) and [filesystem boundaries](../macos/SECURITY-DESIGN.md).

iOS and iPadOS arm64 (`xcode-27`, iOS 27.1 SDK or newer, minimum iOS 16):

- `NekoKEM-iOS-arm64-unsigned.ipa`: `Payload/NekoKEM.app` with `build-metadata.json`,
  built from the macOS app's SwiftUI sources with `swiftc`.

The IPA is deliberately unsigned, with no provisioning profile or entitlements:
sideloading tools such as AltStore, SideStore and TrollStore sign it on
installation. `release_assets.py` checks its source commit, version and that it
is the unsigned build. See [iOS usage](../ios/README.md).

iOS and iPadOS 12.2 to 15 arm64 (`xcode-27`, deployment target iOS 12.2):

- `NekoKEM-iOS-legacy-arm64-unsigned.ipa`: `Payload/NekoKEM.app` with `build-metadata.json`,
  the UIKit app in `ios-legacy/Sources` built with `swiftc` against a bridge,
  Core and OpenSSL built for iOS 12.2.

`release_assets.py` checks its source commit, version, that it is unsigned and
that it starts at iOS 12.2. See [iOS legacy usage](../ios-legacy/README.md).

Linux x86_64 and ARM64 (Compose Multiplatform, native Ubuntu 24.04 runners), for
each architecture:

- `NekoKEM-linux-<architecture>-GUI.deb` and `.rpm`: the application under
  `/opt/nekokem` with a desktop entry. Both depend on Noto Sans CJK and curl; the
  RPM names the font package of Fedora and of openSUSE. Neither is developer signed.
- `NekoKEM-linux-<architecture>-GUI.tar.gz`: the same application folder with
  `build-metadata.json`, started with `bin/NekoKEM`.
- `NekoKEM-linux-<architecture>-GUI.AppImage`: the same folder, with a desktop
  entry, icon and `build-metadata.json`, as a zstd SquashFS image after the
  AppImage type 2 runtime. The runtime is a pinned release of AppImage's
  type2-runtime, accepted only with its release signature and pinned SHA-256;
  its SHA-256 is recorded in `gui-build-metadata.json`. Not developer signed.
- `NekoKEM-linux-<architecture>-GUI.flatpak`: a single-file Flatpak bundle
  (`io.github.shixiaoshi0417.NekoKEM`) built by `linux/flatpak/build-flatpak.sh`
  from this run's GUI folder archive and static CLI archive, on the Freedesktop
  26.08 runtime from Flathub. It names Flathub as the runtime's source, so
  `flatpak install` fetches the runtime from there. Its checksum is appended to
  the architecture's `gui-SHA256SUMS.txt`. Not GPG signed.

The app carries its Java runtime. The bridge links the pinned static PIC OpenSSL
4.1.1 with hidden symbols; the packaging script requires that it needs no system
OpenSSL and keeps immediate binding, read-only relocations and a non-executable
stack, and that the project and OpenSSL licences are in the package. The fully
static CLI archives are built as before. Other distributions and native Wayland
are not established by the CI tests. Android signing material is not used.

Every published desktop package is included in top-level `SHA256SUMS.txt`;
historical assets remain unchanged.
