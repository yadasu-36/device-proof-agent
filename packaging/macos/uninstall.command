#!/bin/bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    exec /usr/bin/sudo /bin/bash "$0"
fi
install_dir="/Library/Application Support/Device Proof Agent"
if [[ -L "$install_dir" || -L "$install_dir/bin" || -L "$install_dir/previous" || -L "$install_dir/Browser" ]]; then
    echo "Resolve installation directory symbolic links before uninstalling." >&2
    exit 1
fi
if [[ -x "$install_dir/bin/device-proof-agent" && ! -L "$install_dir/bin/device-proof-agent" ]]; then
    "$install_dir/bin/device-proof-agent" --installer-event uninstall || true
fi
helper="/Applications/Device Proof Agent Setup.app"
for record in installed-trust.cer previous-trust.cer; do
    if [[ -f "$install_dir/$record" ]]; then
        uid=$(/usr/bin/stat -f %u /dev/console)
        [[ "$uid" -ge 501 ]] || { echo "Log in before removing certificate authorization." >&2; exit 1; }
        action=--remove
        [[ "$record" == installed-trust.cer ]] || action=--retire
        /bin/launchctl asuser "$uid" "$helper/Contents/MacOS/Setup" "$action"
    fi
done
if /bin/launchctl print system/org.deviceproof.agent >/dev/null 2>&1; then
    /bin/launchctl bootout system/org.deviceproof.agent
fi
/bin/launchctl disable system/org.deviceproof.agent
registration="$install_dir/bin/org.deviceproof.agent.json"
if [[ -f "$registration" ]]; then
    for directory in "/Library/Google/Chrome/NativeMessagingHosts" "/Library/Microsoft/Edge/NativeMessagingHosts"; do
        target="$directory/org.deviceproof.agent.json"
        if [[ -O "$target" && ! -L "$target" ]] && cmp -s "$registration" "$target"; then
            rm -f "$target"
        fi
    done
    [[ ! -x "$install_dir/Browser/external.sh" ]] || "$install_dir/Browser/external.sh" uninstall
    rm -f "$registration" "$install_dir/previous/registration.json" "$install_dir/previous/host-0.json" "$install_dir/previous/host-1.json"
    if [[ -e "$install_dir/loopback.cer" && -x "$install_dir/previous/device-proof-agent" ]]; then
        "$install_dir/bin/device-proof-agent" --remove-legacy-tls
    fi
elif [[ ! -e "$install_dir/config.json" ]] || /usr/bin/plutil -extract window json -o - "$install_dir/config.json" >/dev/null 2>&1; then
    if [[ -f "$install_dir/loopback.cer" ]]; then
        "$install_dir/bin/device-proof-agent" --remove-legacy-tls
    fi
    rm -f "$install_dir/previous/registration.json" "$install_dir/previous/host-0.json" "$install_dir/previous/host-1.json"
elif [[ -x "$install_dir/bin/device-proof-agent" ]]; then
    "$install_dir/bin/device-proof-agent" --remove-tls
    "$install_dir/bin/device-proof-agent" --commit-tls
fi
for app in "$helper" "$install_dir/previous/Setup.app"; do
    rm -f "$app/Contents/MacOS/Setup" "$app/Contents/Info.plist" "$app/Contents/_CodeSignature/CodeResources"
    rmdir "$app/Contents/MacOS" "$app/Contents/_CodeSignature" "$app/Contents" "$app" 2>/dev/null || true
done
rm -f "$install_dir/pending-authorization" "$install_dir/previous/loopback.cer" "$install_dir/previous/installed-trust.cer" "$install_dir/previous/config.defaults.json"
rm -f "$install_dir/loopback.cer" "$install_dir/LICENSE" "$install_dir/config.empty.json"
rm -f /Library/LaunchDaemons/org.deviceproof.agent.plist
rm -f "$install_dir/bin/device-proof-agent" "$install_dir/previous/device-proof-agent"
rm -f "$install_dir/previous/config.json" "$install_dir/previous/daemon.plist" "$install_dir/previous/active"
for item in extension.crx extension.zip updates.xml; do
    rm -f "$install_dir/Browser/$item" "$install_dir/previous/$item"
done
rmdir "$install_dir/Browser" 2>/dev/null || true
rm -f "$install_dir/config.json" "$install_dir/config.defaults.json" "$install_dir/Uninstall Device Proof Agent.command"
rmdir "$install_dir/bin" "$install_dir/previous" "$install_dir" 2>/dev/null || true
/usr/sbin/pkgutil --forget org.deviceproof.agent >/dev/null 2>&1 || true
echo "Device Proof Agent was uninstalled. OS-protected identity keys and existing log files are retained."
