#!/bin/bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    exec /usr/bin/sudo /bin/bash "$0"
fi
install_dir="/Library/Application Support/Device Proof Agent"
if [[ -L "$install_dir" || -L "$install_dir/bin" || -L "$install_dir/previous" ]]; then
    echo "Resolve installation directory symbolic links before uninstalling." >&2
    exit 1
fi
if /bin/launchctl print system/org.deviceproof.agent >/dev/null 2>&1; then
    /bin/launchctl bootout system/org.deviceproof.agent
fi
/bin/launchctl disable system/org.deviceproof.agent
if [[ -x "$install_dir/bin/device-proof-agent" ]]; then
    "$install_dir/bin/device-proof-agent" --remove-tls
fi
rm -f "$install_dir/loopback.cer" "$install_dir/LICENSE" "$install_dir/config.empty.json"
rm -f /Library/LaunchDaemons/org.deviceproof.agent.plist
rm -f "$install_dir/bin/device-proof-agent" "$install_dir/previous/device-proof-agent"
rm -f "$install_dir/previous/config.json" "$install_dir/previous/daemon.plist" "$install_dir/previous/active"
rm -f "$install_dir/config.json" "$install_dir/config.defaults.json" "$install_dir/Uninstall Device Proof Agent.command"
rmdir "$install_dir/bin" "$install_dir/previous" "$install_dir" 2>/dev/null || true
/usr/sbin/pkgutil --forget org.deviceproof.agent >/dev/null 2>&1 || true
echo "Device Proof Agent was uninstalled. OS-protected identity keys and existing log files are retained."
