#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
test_dir=$(mktemp -d "${TMPDIR:-/tmp}/dpa-access-regression.XXXXXX")
trap '/bin/rm -f "$test_dir/check" "$test_dir/state" "$test_dir/result"; /bin/rmdir "$test_dir"' EXIT
/usr/bin/xcrun clang -std=c11 -Wall -Wextra -Werror -Wno-deprecated-declarations \
    -framework Security -framework CoreFoundation \
    "$root/tests/macos-device-access.c" -o "$test_dir/check"
"$test_dir/check"

# Exercise the actual installer gate without touching launchd or the host keychain.
. "$root/packaging/macos/device-access.sh"
access_marker="$test_dir/state"
access_result="$test_dir/result"
device_service_pid() {
    if [[ "$restart" == 1 && "$(cat "$access_result")" == "verified 124" ]]; then
        echo 124
    else
        echo 123
    fi
}
restart=0

agent="/Library/Application Support/Device Proof Agent/bin/device-proof-agent"
access_tool=fixture_migrate
calls=""
next_result=""
fixture_migrate() {
    [[ "$2" == "$agent" ]] || return 1
    calls="${calls}$1 "
    [[ "$1" != "$deny_command" ]]
}
sleep() {
    if [[ -n "$next_result" ]]; then
        echo "$next_result" > "$access_result"
    fi
}
deny_command=""
echo absent > "$access_marker"
verify_service_device_key "$agent"
finish_device_access
echo present > "$access_marker"
if verify_service_device_key "$agent" 2>/dev/null; then exit 1; fi
for result in "verified 122" "access_denied 122" "auth_failed 122" "signature_failed 123" "read_failed 123" \
              "open_failed 123" "verification_failed 123" \
              "still_denied 123" "verified" "verified 123 extra"; do
    echo "$result" > "$access_result"
    if verify_service_device_key "$agent" 2>/dev/null; then exit 1; fi
done
echo "verified 123" > "$access_result"
verify_service_device_key "$agent"
[[ -z "$calls" ]]
for deny_command in migrate verify-bound; do
    calls=""
    echo "access_denied 123" > "$access_result"
    if verify_service_device_key "$agent"; then exit 1; fi
    [[ "$calls" == "migrate " || "$calls" == "migrate verify-bound " ]]
    [[ -f "$access_result" ]]
done
deny_command=""
for next_result in "still_denied 123" "access_denied 123" "signature_failed 123" "verified 122" "verified 123"; do
    calls=""
    echo "access_denied 123" > "$access_result"
    if verify_service_device_key "$agent" 2>/dev/null; then
        [[ "$next_result" == "verified 123" ]]
    else
        [[ "$next_result" != "verified 123" ]]
    fi
    [[ "$calls" == "migrate verify-bound " ]]
done
calls=""
deny_command=repair-empty
echo "auth_failed 123" > "$access_result"
if verify_service_device_key "$agent"; then exit 1; fi
[[ "$calls" == "repair-empty " ]]
deny_command=""
restart=1
for next_result in "auth_failed 123" "signature_failed 123" "verification_failed 123" "verified 124" "verified 123"; do
    calls=""
    echo "auth_failed 123" > "$access_result"
    if verify_service_device_key "$agent" 2>/dev/null; then
        [[ "$next_result" == "verified 123" ]]
    else
        [[ "$next_result" != "verified 123" ]]
    fi
    [[ "$calls" == "repair-empty verify-bound " ]]
done
echo "verified 124" > "$access_result"
if finish_device_access; then exit 1; fi
echo "verified 123" > "$access_result"
finish_device_access
[[ ! -e "$access_marker" && ! -e "$access_result" ]]
echo "Service gate passed. No ACL calls for healthy/missing keys or signing errors. One migration on denial."
