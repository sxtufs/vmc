VMPacker is an Android APK protection tool that virtualizes eligible DEX methods and executes them through a native runtime. It rebuilds and signs processed APKs with runtime integrity and signature verification.

[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)

## Features

- **DEX Virtualization** — Moves eligible DEX method bodies into virtualized containers and replaces their original implementations with native stubs.
- **Native Runtime** — Executes virtualized methods through a native interpreter using JNI and libffi.
- **Enciphered Strings** — The string section stays unreadable even after the container is decrypted; the runtime decodes one string when it is first used, so the table is never present whole.
- **APK Integrity Verification** — Verifies APK signing data and content digests before initializing the virtual machine.
- **Startup Gate** — Refuses to start a packed app that is marked debuggable, has a tracer attached, or shows two independent instrumentation indicators; the refusal is generic and says nothing about which check failed.
- **R8/ProGuard Mapping** — Supports mapping files to resolve original class and method names during method selection and preview.
- **Package and Class Preview** — Inspects candidate packages and classes and allows exclusions to be configured before packing.
- **Flexible Signing** — Supports generated signing identities, persistent named identities, and custom JKS signing keys.
- **Multiple ABIs** — Supports `arm64-v8a`, `armeabi-v7a`, `x86_64`, and `x86`.
- **Authenticated Containers** — Uses compression, cryptographic authentication, and other transformations to protect virtualized method data.
- **Output Verification** — Reads every finished APK back before reporting success: dex headers, per-dex checksum and signature, container structure, the native runtime for each ABI, the loader class in the dexes, and the Application the manifest names.
- **Split and Bundle Input** — Accepts `.apk`, `.apks`/`.xapk`/`.apkm` split sets, and `.aab` bundles, which are converted to a signed APK.

## How It Works

1. Select an input APK.
2. VMPacker analyzes the manifest and DEX files to identify eligible methods.
3. Selected methods are replaced with native stubs, while their virtualized implementations are stored in VMC containers.
4. The APK is rebuilt with the modified DEX files, container assets, and required native libraries.
5. The output APK is signed and verified before the operation is reported as successful.

Not every method is eligible for virtualization. Some methods remain ordinary ART/Dalvik code to preserve compatibility.

## Compatibility

| Feature | Support |
| --- | --- |
| APK input | Supported, subject to compatibility requirements |
| Android App Bundle (`.aab`) | Supported: the base module is rebuilt into an installable APK; feature modules are re-signed but not virtualized |
| Split APK sets (`.apks`, `.xapk`, `.apkm`) | Supported: base APK packed, config splits re-signed, output is a `.apks` zip |
| R8/ProGuard mapping | Supported |
| Minimum Android API | 26 |
| Native ABIs | `arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86` |

The input APK must contain a binary `AndroidManifest.xml` and contiguous DEX files. Required native runtime libraries must be available for the supported ABIs.

The runtime verifier supports APK v2/v3 signature verification. APK v3.1 signing blocks and proof-of-rotation attributes are not currently supported.

## Usage

1. Open VMPacker and select an APK.
2. Optionally import the corresponding R8/ProGuard mapping file.
3. Scan and preview the candidate packages and classes.
4. Configure exclusions for items you do not want virtualized.
5. Select a generated signing identity or import a custom JKS key if needed.
6. Tap **PACK** to process the APK.
7. Check the application log for the output location.

The original APK signature is not preserved. VMPacker signs the rebuilt APK with the selected signing identity.

## Building from Source

### Requirements

- JDK 17
- Android SDK platform 36
- Android build-tools 36.0.0
- Android NDK `30.0.16248370`
- Python 3 and the required native build tools

The Gradle wrapper (`./gradlew`, Gradle 9.6.1) is included, so no system Gradle is needed. The native runtime must be built separately, and its libraries must be placed in `app/src/main/assets/vmp/` before building the application.

Build the Android application with:

```bash
./gradlew --no-daemon assembleRelease
```

Run the unit tests and lint with:

```bash
./gradlew testDebugUnitTest lintDebug
```

`testDebugUnitTest` covers the JVM-only packer logic (selection policy, naming, ABI preflight, cache keys, opcode exclusions) and needs the Android SDK installed. The resulting APK is unsigned unless release signing is configured (see below). Refer to the native build scripts and GitHub Actions workflows for the complete build process.

CI is one workflow, `.github/workflows/ci.yml`. Its `changes` job reads the diff and enables only the lanes the push needs: `native` builds and verifies the runtime for all four ABIs, `jvm` compiles the pure-JVM packer sources and runs the format and mutation-fuzz checks, `app` runs the unit tests and lint and assembles the unsigned release APK, and `smoke` takes the runtime from that same run and compiles the app together with its instrumentation sources, so a broken `PackLaunchTest`, a fixture that no longer compiles or a runtime the app cannot link fails in a couple of minutes. `smoke` does not boot an emulator: the runner pool has no `/dev/kvm` and a software-emulated boot is too slow to be useful. The on-device run is local — plug in a phone with USB debugging on and run `./gradlew :app:connectedDebugAndroidTest`. That test packs `app/src/androidTest/assets/sample.apk`, installs the result and requires the launched app to keep running and to log a conformance score. That score is computed inside the packed app from branch chains, packed and sparse switches, two catch handlers, a finally block, wide arithmetic, arrays and an interface call; `PackLaunchTest` recomputes it from the same algorithm and also requires at least eight of the probe's methods to be virtualized, so a VM that mis-executes or silently skips work fails instead of passing on a launch. Regenerate the fixture with `ANDROID_HOME=... ./ci/fixture/build.sh` after changing its sources.

### Version and signing

`versionName`/`versionCode` come from the nearest `vX.Y.Z` git tag (`X.Y.Z` → `X*10000 + Y*100 + Z`); with no tag the build reports `1.0.0`.

Release signing is read from environment variables or a gitignored `keystore.properties` at the repository root:

| Environment variable | `keystore.properties` key |
| --- | --- |
| `VMP_KEYSTORE_PATH` | `storeFile` |
| `VMP_KEYSTORE_PASSWORD` | `storePassword` |
| `VMP_KEY_ALIAS` | `keyAlias` |
| `VMP_KEY_PASSWORD` | `keyPassword` (defaults to `storePassword`) |

CI sets these from repository secrets; without them the release build still runs and stays unsigned.

## Limitations

- Rewritten dex files keep the version their input carried, so a packed app runs on the same Android releases the unpacked one did; the injected loader class is written at dex 035.
- Output verification proves the file is structurally what a device expects. It does not install or launch the app.
- Only methods accepted by the current virtualization policy are processed.
- Certain DEX opcode families are intentionally excluded from virtualization. `invoke-custom` and `invoke-polymorphic` are lifted into a same-class helper before packing, so the method body around them is still virtualized; methods using `const-method-handle` / `const-method-type` stay native.
- Missing native runtime libraries cause packing to fail.
- Backup behavior may remain platform-defined when the input manifest does not explicitly specify `android:allowBackup`.
- Protection does not prevent all static analysis, dynamic instrumentation, memory inspection, or reverse engineering.

## Third-Party Notices

VMPacker uses [miniz](https://github.com/richgel999/miniz), a lightweight compression library licensed under the MIT License.

## License

VMPacker is licensed under the [GNU General Public License v3.0](LICENSE).

VMPacker provides an additional layer of application protection, not a guarantee of complete security. Only process applications you have permission to modify and redistribute.