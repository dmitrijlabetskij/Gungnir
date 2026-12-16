#!/usr/bin/env bash
set -euo pipefail

android_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(dirname "$android_dir")"
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
tool_dir="$sdk/build-tools/${ANDROID_BUILD_TOOLS:-35.0.0}"
platform="$sdk/platforms/android-35/android.jar"
out="$root/dist"
go_bin="${GO_BIN:-go}"
javac="${JAVA_HOME:+$JAVA_HOME/bin/}javac"
keytool="${JAVA_HOME:+$JAVA_HOME/bin/}keytool"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
umask 077

for path in "$platform" "$tool_dir/aapt2" "$tool_dir/d8" "$tool_dir/apksigner" "$tool_dir/zipalign"; do
    if [[ ! -f "$path" ]]; then
        echo "Не найден $path. Укажите Android SDK с API 35 и Build Tools 35.0.0." >&2
        exit 1
    fi
done

usque_revision=6aa03fc97d12848dce34eedbd187fb1077b5d1ea
xray_version=v26.11.9
download() {
    local supplied="$1" url="$2" output="$3" digest="$4"
    if [[ -n "$supplied" ]]; then
        cp -- "$supplied" "$output"
    else
        curl --disable --fail --show-error --silent --location --proto '=https' --proto-redir '=https' \
            --retry 2 --connect-timeout 10 --max-time 100 "$url" -o "$output"
    fi
    printf '%s  %s\n' "$digest" "$output" | sha256sum --check
}
download "${USQUE_ARCHIVE:-}" "https://codeload.github.com/Diniboy1123/usque/tar.gz/$usque_revision" \
    "$work/usque.tar.gz" ac5224f39a8d23a50d7318955ff8ef24b54d4cb49316c0df17cb3d265685d2e2
download "${XRAY_ANDROID_ARCHIVE:-}" "https://github.com/XTLS/Xray-core/releases/download/$xray_version/Xray-android-arm64-v8a.zip" \
    "$work/xray.zip" edcefc25b9b3195b11e18624c8269a969d6aabc39c6298a9a5ab29de15d46f3b

download "${SING_ANDROID_ARCHIVE:-}" "https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-android-arm64.tar.gz" \
    "$work/sing.tar.gz" fb3a6c5197f4044f82c8fd75e01ce14c28b6abdd4c3df84bb987d41a962a320f

mkdir -p "$work/usque/androidport" "$work/stage/lib/arm64-v8a" "$work/classes" \
    "$work/stage/assets/licenses" "$work/stage/assets/loyalsoldier" "$out"
catalog_release=https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/202612032204
download "${GEOSITE_DAT:-}" "$catalog_release/geosite.dat" "$work/stage/assets/loyalsoldier/geosite.dat" \
    588e797a3ea26dabfe6f3795a06c53568746297a89528534b53214f7b89bfece
download "${GEOIP_DAT:-}" "$catalog_release/geoip.dat" "$work/stage/assets/loyalsoldier/geoip.dat" \
    00e3003d790c8e28cc5a177d296226dc0f630c296382abd00e6222064ecdc5a0
tar -xzf "$work/usque.tar.gz" -C "$work/usque" --strip-components=1
cp -- "$android_dir"/native/*.go "$work/usque/androidport/"
python3 "$android_dir/native/adapt-usque.py" "$work/usque"
(
    cd "$work/usque"
    "$go_bin" mod edit -require=github.com/amnezia-vpn/amneziawg-go/v3@v3.1.20261117-0.20261209175726-1015ffbe5c7c
    cat "$android_dir/native/awg.go.sum" >> go.sum
    "$go_bin" test ./androidport
    GOOS=android GOARCH=arm64 CGO_ENABLED=0 "$go_bin" build -trimpath -buildvcs=false -ldflags="-s -w" \
        -o "$work/stage/lib/arm64-v8a/libwarp_android.so" ./androidport
)
unzip -p "$work/xray.zip" xray > "$work/stage/lib/arm64-v8a/libwarp_xray.so"
tar -xOzf "$work/sing.tar.gz" sing-box-1.14.4-android-arm64/sing-box > "$work/stage/lib/arm64-v8a/libwarp_sing.so"
tar -xOzf "$work/sing.tar.gz" sing-box-1.14.4-android-arm64/LICENSE > "$work/stage/assets/licenses/sing-box.txt"
cp "$root/LICENSE" "$work/stage/assets/licenses/Gungnir.txt"
cp "$work/usque/LICENSE.md" "$work/stage/assets/licenses/usque.txt"
unzip -p "$work/xray.zip" LICENSE > "$work/stage/assets/licenses/Xray.txt"
cp "$android_dir/THIRD_PARTY_NOTICES.md" "$work/stage/assets/licenses/Notices.md"
cp "$android_dir/assets/warp-routes.json" "$work/stage/assets/warp-routes.json"
cp "$android_dir/assets/ByeByeRKN-LICENSE" "$work/stage/assets/licenses/ByeByeRKN.txt"
cp "$android_dir/assets/amneziawg-go-LICENSE" "$work/stage/assets/licenses/amneziawg-go.txt"

mkdir -p "$work/res/drawable-nodpi"
cp -r "$android_dir/res/." "$work/res"
cp "$root/packaging/gungnir.png" "$work/res/drawable-nodpi/gungnir.png"
"$tool_dir/aapt2" compile --dir "$work/res" -o "$work/res.zip"
"$tool_dir/aapt2" link -I "$platform" --manifest "$android_dir/AndroidManifest.xml" \
    -o "$work/unsigned.apk" "$work/res.zip"
mapfile -d '' sources < <(find "$android_dir/src" -name '*.java' -print0)
"$javac" -encoding UTF-8 --release 8 -classpath "$platform" -d "$work/classes" "${sources[@]}"
mapfile -d '' classes < <(find "$work/classes" -name '*.class' -print0)
"$tool_dir/d8" --min-api 26 --lib "$platform" --output "$work/stage" "${classes[@]}"
(cd "$work/stage" && zip -q -r "$work/unsigned.apk" classes.dex lib assets)
"$tool_dir/zipalign" -P 16 -f 4 "$work/unsigned.apk" "$work/aligned.apk"

key="${ANDROID_DEBUG_KEYSTORE:-$out/warp-vps-android-debug.jks}"
if [[ ! -f "$key" ]]; then
    "$keytool" -genkeypair -keystore "$key" -storepass android -keypass android -alias androiddebugkey \
        -dname 'CN=Gungnir Debug,O=Gungnir,C=US' -keyalg RSA -keysize 2048 -validity 3650
fi
apk="$out/Gungnir-Android-0.1.0-alpha13-arm64-v8a.apk"
"$tool_dir/apksigner" sign --ks "$key" --ks-key-alias androiddebugkey --ks-pass pass:android \
    --key-pass pass:android --out "$apk" "$work/aligned.apk"
"$tool_dir/apksigner" verify --verbose "$apk"
chmod 0644 "$apk"
printf '%s\n' "$apk"
