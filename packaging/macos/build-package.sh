#!/bin/bash
set -euo pipefail

project_root="$(cd "$(dirname "$0")/../.." && pwd)"
signing_identity="${DPA_SIGNING_IDENTITY:-Device Proof Agent Self-Signed}"
package_config="${DPA_PACKAGE_CONFIG:-}"
unset DPA_NATIVE_PROFILE DPA_SYSTEM_SERVICE
if [[ -z "$package_config" ]] || /usr/bin/plutil -extract window json -o - "$package_config" >/dev/null 2>&1; then
    export DPA_SYSTEM_SERVICE=window
elif /usr/bin/plutil -extract extensionIds json -o - "$package_config" >/dev/null 2>&1; then
    export DPA_SYSTEM_SERVICE=extension
fi
release="${DPA_RELEASE:-0}"
timestamp=--timestamp=none
if [[ "$release" == 1 ]]; then
    [[ "$signing_identity" == "Developer ID Application:"* && "${DPA_INSTALLER_IDENTITY:-}" == "Developer ID Installer:"* && -n "${DPA_NOTARY_PROFILE:-}" ]] || {
        echo "Developer ID signing identities and a notary profile are required." >&2
        exit 1
    }
    timestamp=--timestamp
fi
package_arch="${DPA_PACKAGE_ARCH:-universal2}"
package_version="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$project_root/Cargo.toml" | head -n 1)"
output_dir="${DPA_OUTPUT_DIR:-$project_root/dist}"

case "$package_arch" in
    universal2) build_targets=(aarch64-apple-darwin x86_64-apple-darwin) ;;
    arm64) build_targets=(aarch64-apple-darwin) ;;
    x86_64) build_targets=(x86_64-apple-darwin) ;;
    *) echo "DPA_PACKAGE_ARCH must be universal2, arm64 or x86_64." >&2; exit 1 ;;
esac

mkdir -p "$output_dir"
output_dir="$(cd "$output_dir" && pwd)"
staging_dir="$(mktemp -d "${TMPDIR:-/tmp}/dpa-agent-package.XXXXXX")"
cleanup() {
    if [[ -n "$staging_dir" && "$staging_dir" == "${TMPDIR:-/tmp}"/dpa-agent-package.* && -d "$staging_dir" && ! -L "$staging_dir" ]]; then
        /usr/bin/find "$staging_dir" -depth -delete
    fi
}
trap cleanup EXIT
payload_dir="$staging_dir/payload"
install_dir="$payload_dir/Library/Application Support/Device Proof Agent"
mkdir -p "$install_dir/bin" "$payload_dir/Library/LaunchDaemons" "$staging_dir/scripts"
chmod 755 "$payload_dir" "$payload_dir/Library" "$payload_dir/Library/Application Support" \
    "$install_dir" "$install_dir/bin" "$payload_dir/Library/LaunchDaemons"
helper="$payload_dir/Applications/Device Proof Agent Setup.app"
if [[ -z "${DPA_SYSTEM_SERVICE:-}" ]]; then
    mkdir -p "$helper/Contents/MacOS"
    chmod 755 "$payload_dir/Applications" "$helper" "$helper/Contents" "$helper/Contents/MacOS"
    cp "$project_root/packaging/macos/Info.plist" "$helper/Contents/Info.plist"
    chmod 644 "$helper/Contents/Info.plist"
    /usr/bin/plutil -replace CFBundleVersion -string "$package_version" "$helper/Contents/Info.plist"
fi
helper_archs=()
keychain_archs=()
rust_lib="$(rustc --print sysroot)/lib"

for build_target in "${build_targets[@]}"; do
    swift_arch="${build_target%%-*}"
    [[ "$swift_arch" != aarch64 ]] || swift_arch=arm64
    keychain_archs+=(-arch "$swift_arch")
    if [[ -z "${DPA_SYSTEM_SERVICE:-}" ]]; then
        /usr/bin/xcrun swiftc -O -target "$swift_arch-apple-macosx11.0" "$project_root/packaging/macos/Setup.swift" -o "$staging_dir/Setup-$swift_arch"
        helper_archs+=("$staging_dir/Setup-$swift_arch")
    fi
    (
        # A system shell can clear inherited DYLD settings. Let rust-objcopy
        # locate the active toolchain's libLLVM when stripping release symbols.
        if [[ -f "$rust_lib/libLLVM.dylib" ]]; then
            export DYLD_FALLBACK_LIBRARY_PATH="$rust_lib:${DYLD_FALLBACK_LIBRARY_PATH:-/usr/local/lib:/usr/lib}"
        fi
        export MACOSX_DEPLOYMENT_TARGET=11.0
        if compgen -G "$(rustc --print target-libdir --target "$build_target")/libstd-*.rlib" >/dev/null; then
            cargo build --locked --release --target "$build_target" --manifest-path "$project_root/Cargo.toml"
        else
            RUSTC_BOOTSTRAP=1 cargo build -Z build-std=std,panic_abort --locked --release --target "$build_target" --manifest-path "$project_root/Cargo.toml"
        fi
    )
done
if [[ "$package_arch" == universal2 ]]; then
    /usr/bin/lipo -create "${CARGO_TARGET_DIR:-$project_root/target}/aarch64-apple-darwin/release/device-proof-agent" "${CARGO_TARGET_DIR:-$project_root/target}/x86_64-apple-darwin/release/device-proof-agent" -output "$install_dir/bin/device-proof-agent"
    case "$(/usr/bin/lipo -archs "$install_dir/bin/device-proof-agent")" in
        "arm64 x86_64"|"x86_64 arm64") ;;
        *) echo "Missing architecture in the universal binary." >&2; exit 1 ;;
    esac
else
    cp "${CARGO_TARGET_DIR:-$project_root/target}/${build_targets[0]}/release/device-proof-agent" "$install_dir/bin/device-proof-agent"
fi
if [[ -n "$package_config" ]]; then
    "$install_dir/bin/device-proof-agent" --config "$package_config" --check-config
fi
if [[ -z "${DPA_SYSTEM_SERVICE:-}" ]]; then
    /usr/bin/lipo -create "${helper_archs[@]}" -output "$helper/Contents/MacOS/Setup"
    chmod 755 "$helper/Contents/MacOS/Setup"
    /usr/bin/codesign --force --options runtime "$timestamp" --sign "$signing_identity" "$helper"
    /usr/bin/codesign --verify --strict "$helper"
fi
/usr/bin/codesign --force --options runtime "$timestamp" --sign "$signing_identity" "$install_dir/bin/device-proof-agent"
/usr/bin/codesign --verify --strict "$install_dir/bin/device-proof-agent"
# Only PackageKit needs the authority to change the device item's application list.
keychain_helper="$staging_dir/scripts/device-key-access"
/usr/bin/xcrun clang -std=c11 -O2 -Wall -Wextra -Werror -Wno-deprecated-declarations \
    -mmacosx-version-min=11.0 "${keychain_archs[@]}" -framework Security -framework CoreFoundation \
    "$project_root/packaging/macos/device-key-access.c" -o "$keychain_helper"
/usr/bin/codesign --force --options runtime "$timestamp" --sign "$signing_identity" "$keychain_helper"
/usr/bin/codesign --verify --strict --all-architectures "$keychain_helper"
chmod 755 "$keychain_helper"
cp "$project_root/packaging/macos/device-access.sh" "$staging_dir/scripts/device-access.sh"
if [[ "${DPA_SYSTEM_SERVICE:-}" == window ]]; then
    # Installer-only marker. Old installations may still have config.defaults.json.
    touch "$staging_dir/scripts/window-service"
else
    cp "$package_config" "$install_dir/config.defaults.json"
    cp "$project_root/packaging/config.example.json" "$install_dir/config.empty.json"
fi
cp "$project_root/LICENSE" "$install_dir/LICENSE"
cp "$project_root/packaging/macos/uninstall.command" "$install_dir/Uninstall Device Proof Agent.command"
cp "$project_root/packaging/macos/org.deviceproof.agent.plist" "$payload_dir/Library/LaunchDaemons/"
cp "$project_root/packaging/macos/preinstall" "$staging_dir/scripts/preinstall"
if [[ -n "${DPA_SYSTEM_SERVICE:-}" ]]; then
    bundle="$(dirname "$package_config")"
    if [[ "$DPA_SYSTEM_SERVICE" == window ]]; then
        echo "Packaging the verification window with automatic signed intranet configuration."
    elif [[ -f "$bundle/extension.zip" ]]; then
        browser_dir="$install_dir/Browser"
        mkdir -p "$browser_dir"
        chmod 755 "$browser_dir"
        /usr/bin/install -m 644 "$bundle/extension.zip" "$browser_dir/extension.zip"
        if [[ -e "$bundle/extension.crx" || -e "$bundle/macos-updates.xml" ]]; then
            [[ -s "$bundle/extension.crx" && -s "$bundle/macos-updates.xml" && ! -e "$bundle/chrome.id" && ! -e "$bundle/edge.id" ]] || {
                echo "Missing signed offline extension or conflicting distribution channels." >&2
                exit 1
            }
            /usr/bin/install -m 644 "$bundle/extension.crx" "$browser_dir/extension.crx"
            /usr/bin/install -m 644 "$bundle/macos-updates.xml" "$browser_dir/updates.xml"
        else
            cp "$project_root/packaging/native/external.sh" "$browser_dir/external.sh"
            chmod 755 "$browser_dir/external.sh"
            for browser in chrome edge; do
                if [[ -f "$bundle/$browser.id" ]]; then
                    cp "$bundle/$browser.id" "$bundle/$browser-external.json" "$browser_dir/"
                fi
            done
        fi
    elif [[ "$release" == 1 ]]; then
        echo "Generate the companion extension and native.json together with browser/build.py." >&2
        exit 1
    fi
    plist="$payload_dir/Library/LaunchDaemons/org.deviceproof.agent.plist"
    /usr/bin/plutil -replace ProgramArguments -json '["/Library/Application Support/Device Proof Agent/bin/device-proof-agent","--system-agent"]' "$plist"
    cp "$project_root/packaging/macos/managed-postinstall" "$staging_dir/scripts/postinstall"
else
    cp "$project_root/packaging/macos/postinstall" "$staging_dir/scripts/postinstall"
fi
chmod 755 "$install_dir/bin/device-proof-agent" "$install_dir/Uninstall Device Proof Agent.command" "$staging_dir/scripts/preinstall" "$staging_dir/scripts/postinstall"
/usr/bin/plutil -lint "$payload_dir/Library/LaunchDaemons/org.deviceproof.agent.plist"
/usr/bin/pkgbuild --root "$payload_dir" --scripts "$staging_dir/scripts" --ownership recommended --install-location / --identifier org.deviceproof.agent --version "$package_version" "$staging_dir/unsigned.pkg"
package_path="$output_dir/DeviceProofAgent-macos-latest.pkg"
if [[ "$release" != 1 && "${DPA_LOCAL_TEST:-0}" == 1 ]]; then
    echo "Local test only. The outer installer is unsigned." >&2
    cp "$staging_dir/unsigned.pkg" "$package_path"
elif [[ -n "${DPA_INSTALLER_IDENTITY:-}" ]]; then
    /usr/bin/productsign --sign "$DPA_INSTALLER_IDENTITY" "$timestamp" "$staging_dir/unsigned.pkg" "$package_path"
else
    /usr/bin/security find-certificate -c "$signing_identity" -p | openssl x509 -outform DER -out "$output_dir/DeviceProofAgent-macOS-Publisher.cer"
    python3 "$project_root/packaging/sign-package.py" macos "$staging_dir/unsigned.pkg" "$package_path"
fi
if [[ "$release" == 1 ]]; then
    /usr/bin/xcrun notarytool submit "$package_path" --keychain-profile "$DPA_NOTARY_PROFILE" --wait
    /usr/bin/xcrun stapler staple "$package_path"
    /usr/bin/xcrun stapler validate "$package_path"
    /usr/sbin/pkgutil --check-signature "$package_path"
    /usr/sbin/spctl --assess --type install "$package_path"
fi
cd "$output_dir"
/usr/bin/shasum -a 256 "${package_path##*/}" > "$package_path.sha256"
if [[ "$package_arch" == universal2 && ( "$release" == 1 || "${DPA_LOCAL_TEST:-0}" != 1 ) ]]; then
    python3 -B "$project_root/packaging/publisher.py" manifest "$package_path"
fi
echo "$package_path"
