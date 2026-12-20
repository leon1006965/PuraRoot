#!/bin/sh
set -e
cd "$(dirname "$0")"
SDK=$HOME/Android/Sdk
BT=$SDK/build-tools/36.0.0
JAR=$SDK/platforms/android-37.0/android.jar
rm -rf build; mkdir -p build/classes

echo "[1/6] aapt2 compile"
$BT/aapt2 compile --dir res -o build/res.zip

echo "[2/6] aapt2 link"
$BT/aapt2 link -o build/base.apk -I "$JAR" \
  --manifest AndroidManifest.xml \
  --auto-add-overlay \
  --min-sdk-version 29 --target-sdk-version 35 \
  --version-code 1 --version-name 1.0 \
  --java build/gen \
  -A assets \
  build/res.zip

echo "[3/6] javac"
javac -nowarn -source 8 -target 8 -cp "$JAR" \
  -d build/classes $(find src build/gen -name '*.java') 2>&1 \
  | grep -v "bootstrap class path\|deprecat" || true

echo "[4/6] d8"
mkdir -p build/dex
$BT/d8 --release --lib "$JAR" --min-api 29 \
  $(find build/classes -name '*.class') --output build/dex

echo "[5/6] pack + zipalign"
cp build/base.apk build/app.apk
(cd build/dex && zip -q -j ../app.apk classes.dex)
$BT/zipalign -f 4 build/app.apk build/app-aligned.apk

echo "[6/6] sign"
KS=$HOME/.puraroot.keystore
if [ ! -f "$KS" ]; then
  keytool -genkeypair -keystore "$KS" -alias puraroot \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -storepass puraroot -keypass puraroot \
    -dname "CN=PuraRoot, OU=Root" >/dev/null 2>&1
fi
$BT/apksigner sign --ks "$KS" \
  --ks-pass pass:puraroot --key-pass pass:puraroot \
  --out build/PuraRoot.apk build/app-aligned.apk

echo "OK: build/PuraRoot.apk"
