#!/usr/bin/env bash
# Builds the smoke-pack fixture APK from ci/fixture into the instrumentation assets.
# Needs ANDROID_HOME with build-tools and a platform; no Gradle, no network.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
sdk="${ANDROID_HOME:?set ANDROID_HOME}"
bt="$(ls -d "$sdk"/build-tools/* | sort -V | tail -1)"
platform="$(ls -d "$sdk"/platforms/android-* | sort -V | tail -1)"
android_jar="$platform/android.jar"

out="$root/app/src/androidTest/assets/sample.apk"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

"$bt/aapt2" link \
  -o "$work/base.apk" \
  --manifest "$here/AndroidManifest.xml" \
  -I "$android_jar" \
  --min-sdk-version 26 \
  --target-sdk-version 34

javac --release 11 -nowarn \
  -classpath "$android_jar" \
  -d "$work/classes" \
  "$here/src/com/vmp/probe/ProbeActivity.java" \
  "$root/app/src/androidTest/java/com/vmp/probe/Conformance.java"

"$bt/d8" --min-api 26 --lib "$android_jar" --output "$work" \
  $(find "$work/classes" -name '*.class')

mkdir -p "$work/zip" "$(dirname "$out")"
cp "$work/classes.dex" "$work/zip/classes.dex"
(cd "$work/zip" && zip -q "$work/base.apk" classes.dex)

"$bt/zipalign" -f 4 "$work/base.apk" "$out"
echo "wrote $out ($(stat -c %s "$out") bytes)"
