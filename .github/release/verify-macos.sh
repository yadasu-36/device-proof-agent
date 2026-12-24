#!/usr/bin/env bash
set -euo pipefail
[[ "${RUNNER_ENVIRONMENT:-}" == github-hosted && "${RUNNER_OS:-}" == macOS ]] || {
    echo "This test requires a disposable GitHub-hosted Mac."
    exit 1
}
trap 'echo "::error::Mac package verification failed on line $LINENO"' ERR
pkg="verified/DeviceProofAgent-macos-latest.pkg"
# macos.py has verified the Developer ID identities, notarization and both slices.
pkgutil --expand-full "$pkg" "$RUNNER_TEMP/expanded"
base="$RUNNER_TEMP/expanded"
cmp packaging/macos/managed-postinstall "$base/Scripts/postinstall"
cmp packaging/macos/preinstall "$base/Scripts/preinstall"
cmp packaging/macos/device-access.sh "$base/Scripts/device-access.sh"
test -x "$base/Scripts/device-key-access"
test -f "$base/Scripts/window-service"
agent="$base/Payload/Library/Application Support/Device Proof Agent/bin/device-proof-agent"
sudo /bin/bash -eu -s -- "$agent" "$VERSION" <<'SH'
trap 'echo "::error::Mac service verification failed on line $LINENO"' ERR
bin="$1"
installdir="/Library/Application Support/Device Proof Agent"
logs=/Library/Logs/DeviceProofAgent
test ! -e "$installdir"
test ! -e "$logs"
/usr/bin/install -d -o root -g wheel -m 755 "$installdir"
/usr/bin/install -d -o root -g wheel -m 750 "$logs"
expired="$logs/agent-$(date -v-30d +%F).log"
kept="$logs/agent-$(date -v-29d +%F).log"
touch "$expired" "$kept"
# These simulated old logs are created by the test shell, not the agent.
chmod 640 "$expired" "$kept"
"$bin" --installer-event begin
test ! -e "$expired"
test -f "$kept"
"$bin" --prepare-window-config
mv "$installdir/config.new.json" "$installdir/config.json"
"$bin" --check-native
"$bin" --system-agent &
agent_pid=$!
trap 'kill -TERM "$agent_pid" 2>/dev/null || true' EXIT
for attempt in {1..15}; do
  if "$bin" --check-running 2>/dev/null; then break; fi
  sleep 1
done
"$bin" --check-running
kill -TERM "$agent_pid"
wait "$agent_pid"
trap - EXIT
"$bin" --installer-event complete
if "$bin" --config PRIVATE_TEST_MARKER.json --check-config; then exit 1; fi
python3 - "$logs" "$2" <<'PY'
from pathlib import Path
import json, sys
entries=[]
for f in Path(sys.argv[1]).glob('agent-*.log'):
    if f.stat().st_mode & 0o027:
        raise SystemExit("Excessive log permissions")
    raw=f.read_text()
    if "PRIVATE_TEST_MARKER" in raw:
        raise SystemExit("Unexpected private log field")
    entries += [json.loads(s) for s in raw.splitlines()]
if not all(e['version'] == sys.argv[2] and e['platform'] == 'macos' for e in entries):
    raise SystemExit('Unexpected service version or platform')
required = {'window_running', 'stopped', 'passed', 'completed', 'not_found', 'staged'}
if required - {e['code'] for e in entries}:
    raise SystemExit('Missing service events')
print('macOS service, expiry, self-check, permissions and privacy passed')
PY
SH

# Check PackageKit's actual fresh-install and reinstall entry points as well.
# A hosted Mac has no enrolled device key. Existing-key acceptance runs on a physical Mac.
installed="/Library/Application Support/Device Proof Agent/bin/device-proof-agent"
for pass in first second; do
    sudo /usr/sbin/installer -pkg "$pkg" -target /
    cmp "$agent" "$installed"
    status=$(sudo "$installed" --check-running)
    [[ "$status" == "version=$VERSION service_pid="*" installation_key=not_checked" ]]
    if sudo "$installed" --check-existing-device-key; then
        echo "A clean hosted runner unexpectedly has an enrolled identity." >&2
        exit 1
    fi
    sudo /bin/launchctl print system/org.deviceproof.agent >/dev/null
    sudo /bin/test ! -e "/Library/Application Support/Device Proof Agent/previous/device-key-state"
    sudo /bin/test ! -e "/Library/Application Support/Device Proof Agent/previous/device-key-result"
    echo "PackageKit $pass installation and service check passed"
done
