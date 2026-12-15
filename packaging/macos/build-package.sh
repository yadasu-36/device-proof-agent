#!/bin/bash
set -euo pipefail

project_root="$(cd "$(dirname "$0")/../.." && pwd)"
signing_identity="${DPA_SIGNING_IDENTITY:-Device Proof Agent Self-Signed}"
package_config="${DPA_PACKAGE_CONFIG:-$project_root/packaging/config.example.json}"
package_arch="${DPA_PACKAGE_ARCH:-universal2}"
package_version="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$project_root/Cargo.toml" | head -n 1)"
output_dir="$project_root/dist"

case "$package_arch" in
    universal2) build_targets=(aarch64-apple-darwin x86_64-apple-darwin) ;;
    arm64) build_targets=(aarch64-apple-darwin) ;;
    x86_64) build_targets=(x86_64-apple-darwin) ;;
    *) echo "DPA_PACKAGE_ARCH must be universal2, arm64 or x86_64." >&2; exit 1 ;;
esac

mkdir -p "$output_dir"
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

for build_target in "${build_targets[@]}"; do
    if compgen -G "$(rustc --print target-libdir --target "$build_target")/libstd-*.rlib" >/dev/null; then
        MACOSX_DEPLOYMENT_TARGET=11.0 cargo build --locked --release --target "$build_target" --manifest-path "$project_root/Cargo.toml"
    else
        MACOSX_DEPLOYMENT_TARGET=11.0 RUSTC_BOOTSTRAP=1 cargo build -Z build-std=std,panic_abort --locked --release --target "$build_target" --manifest-path "$project_root/Cargo.toml"
    fi
done
if [[ "$package_arch" == universal2 ]]; then
    /usr/bin/lipo -create "$project_root/target/aarch64-apple-darwin/release/device-proof-agent" "$project_root/target/x86_64-apple-darwin/release/device-proof-agent" -output "$install_dir/bin/device-proof-agent"
    case "$(/usr/bin/lipo -archs "$install_dir/bin/device-proof-agent")" in
        "arm64 x86_64"|"x86_64 arm64") ;;
        *) echo "Missing architecture in the universal binary." >&2; exit 1 ;;
    esac
else
    cp "$project_root/target/${build_targets[0]}/release/device-proof-agent" "$install_dir/bin/device-proof-agent"
fi
/usr/bin/codesign --force --options runtime --timestamp=none --sign "$signing_identity" "$install_dir/bin/device-proof-agent"
/usr/bin/codesign --verify --strict "$install_dir/bin/device-proof-agent"
if [[ -n "${DPA_PACKAGE_CONFIG:-}" ]]; then
    "$install_dir/bin/device-proof-agent" --config "$package_config" --check-config
fi
cp "$package_config" "$install_dir/config.defaults.json"
cp "$project_root/packaging/config.example.json" "$install_dir/config.empty.json"
cp "$project_root/LICENSE" "$install_dir/LICENSE"
cp "$project_root/packaging/macos/uninstall.command" "$install_dir/Uninstall Device Proof Agent.command"
cp "$project_root/packaging/macos/org.deviceproof.agent.plist" "$payload_dir/Library/LaunchDaemons/"
cp "$project_root/packaging/macos/preinstall" "$staging_dir/scripts/preinstall"
cp "$project_root/packaging/macos/postinstall" "$staging_dir/scripts/postinstall"
chmod 755 "$install_dir/bin/device-proof-agent" "$install_dir/Uninstall Device Proof Agent.command" "$staging_dir/scripts/preinstall" "$staging_dir/scripts/postinstall"
/usr/bin/plutil -lint "$payload_dir/Library/LaunchDaemons/org.deviceproof.agent.plist"
/usr/bin/pkgbuild --root "$payload_dir" --scripts "$staging_dir/scripts" --ownership recommended --install-location / --identifier org.deviceproof.agent --version "$package_version" "$staging_dir/unsigned.pkg"
package_path="$output_dir/DeviceProofAgent-$package_version-macos-$package_arch.pkg"
if [[ -n "${DPA_INSTALLER_IDENTITY:-}" ]]; then
    /usr/bin/productsign --sign "$DPA_INSTALLER_IDENTITY" --timestamp=none "$staging_dir/unsigned.pkg" "$package_path"
else
    /usr/bin/security find-certificate -c "$signing_identity" -p | openssl x509 -outform DER -out "$output_dir/DeviceProofAgent-macOS-Publisher.cer"
    python3 "$project_root/packaging/sign-package.py" macos "$staging_dir/unsigned.pkg" "$package_path"
fi
cd "$output_dir"
/usr/bin/shasum -a 256 "${package_path##*/}" > "$package_path.sha256"
echo "$package_path"
