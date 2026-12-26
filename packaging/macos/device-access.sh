#!/bin/bash
# Only PackageKit may coordinate migration. Never remove an existing grant
# in preinstall or roll back a grant to an obsolete signing identity.
access_tool="$(dirname "$0")/device-key-access"
access_dir="/Library/Application Support/Device Proof Agent/previous"
access_marker="$access_dir/device-key-state"
access_result="$access_dir/device-key-result"
access_service=system/org.deviceproof.agent
verified_device_pid=""

device_service_pid() {
    /bin/launchctl print "$access_service" | /usr/bin/awk '$1 == "pid" && $2 == "=" {print $3}'
}

stop_device_service() {
    local old_pid attempt
    /bin/launchctl disable "$access_service" || return 1
    if /bin/launchctl print "$access_service" >/dev/null 2>&1; then
        old_pid=$(device_service_pid) || return 1
        /bin/launchctl bootout "$access_service" || return 1
        # Package replacement must wait for the old process to exit.
        for attempt in {1..20}; do
            if [[ -z "$old_pid" ]] || ! kill -0 "$old_pid" 2>/dev/null; then break; fi
            sleep 1
        done
        if [[ -n "$old_pid" ]] && kill -0 "$old_pid" 2>/dev/null; then return 1; fi
    fi
    if /bin/launchctl print "$access_service" >/dev/null 2>&1; then return 1; fi
    return 0
}

prepare_device_access() {
    local state prior_state
    /usr/bin/codesign --verify --strict --all-architectures "$access_tool" || return 1
    if ! state=$("$access_tool" status); then
        echo "Could not inspect the System Keychain device item." >&2
        return 1
    fi
    case "$state" in
        present) ;;
        absent) ;;
        *) return 1 ;;
    esac
    if [[ -e "$access_marker" ]]; then
        # A retry cannot turn a previously existing identity into a first install.
        [[ -f "$access_marker" && ! -L "$access_marker" && -O "$access_marker" ]] || return 1
        prior_state=$(cat "$access_marker") || return 1
        case "$prior_state" in
            present) [[ "$state" == present ]] || return 1 ;;
            absent) ;;
            *) return 1 ;;
        esac
    fi
    /usr/bin/install -d -o root -g wheel -m 700 "$access_dir" || return 1
    local marker_tmp
    marker_tmp=$(/usr/bin/mktemp "$access_dir/device-key-state.XXXXXX") || return 1
    echo "$state" > "$marker_tmp" || return 1
    /bin/mv -f "$marker_tmp" "$access_marker" || return 1

    stop_device_service || return 1
    /bin/rm -f "$access_result" || return 1
    local stopped_state
    if ! stopped_state=$("$access_tool" status); then
        echo "Could not inspect the System Keychain after stopping the service." >&2
        return 1
    fi
    [[ "$stopped_state" == "$state" ]] || return 1
}

check_device_access() {
    local agent="$1" state current_state
    /usr/bin/codesign --verify --strict --all-architectures "$agent" || return 1
    [[ -f "$access_marker" && ! -L "$access_marker" && -O "$access_marker" ]] || return 1
    state=$(cat "$access_marker") || return 1
    current_state=$("$access_tool" status) || return 1
    [[ "$current_state" == "$state" && ( "$state" == absent || "$state" == present ) ]]
}

service_key_result() {
    local attempt result pid
    for attempt in {1..30}; do
        if [[ -e "$access_result" ]]; then
            [[ -f "$access_result" && ! -L "$access_result" && -O "$access_result" ]] || return 1
            result=$(cat "$access_result") || return 1
            case "$result" in
                read_failed\ *) echo "Could not read the existing device key." >&2; return 1 ;;
                open_failed\ *) echo "Could not open the existing Secure Enclave key." >&2; return 1 ;;
                signature_failed\ *) echo "Secure Enclave could not sign with the existing device key." >&2; return 1 ;;
                verification_failed\ *) echo "Device key challenge verification failed." >&2; return 1 ;;
                still_denied\ *) echo "The service still cannot read the key after migration." >&2; return 1 ;;
            esac
            pid=$(device_service_pid) || return 1
            [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
            case "$result" in
                "verified $pid"|"access_denied $pid"|"auth_failed $pid") echo "$result"; return 0 ;;
                *) return 1 ;;
            esac
        fi
        sleep 1
    done
    echo "Timed out waiting for the service to verify its device key." >&2
    return 1
}

verify_service_device_key() {
    local agent="$1" state result pid operation
    verified_device_pid=""
    [[ -f "$access_marker" && ! -L "$access_marker" && -O "$access_marker" ]] || return 1
    state=$(cat "$access_marker") || return 1
    case "$state" in
        absent) return 0 ;; # Only a verified login request can create a key.
        present) ;;
        *) return 1 ;;
    esac
    result=$(service_key_result) || return 1
    pid=${result##* }
    case "$result" in
        "verified $pid") verified_device_pid="$pid"; return 0 ;;
        "access_denied $pid") operation=migrate ;;
        "auth_failed $pid") operation=repair-empty ;;
        *) return 1 ;;
    esac

    # A generic authorization error is insufficient for migration. In this
    # case the helper can only repair a confirmed empty trusted-app list.
    install_stage=device_access
    "$access_tool" "$operation" "$agent" || return 1
    "$access_tool" verify-bound "$agent" || return 1
    install_stage=device_signature
    # Acknowledge the change. The same service will re-read, sign and verify.
    [[ "$(device_service_pid)" == "$pid" ]] || return 1
    /bin/rm -f "$access_result" || return 1
    result=$(service_key_result) || return 1
    [[ "$result" == "verified $pid" ]] || return 1
    verified_device_pid="$pid"
}

finish_device_access() {
    if [[ -n "$verified_device_pid" ]]; then
        [[ "$(device_service_pid)" == "$verified_device_pid" ]] || return 1
        [[ "$(cat "$access_result")" == "verified $verified_device_pid" ]] || return 1
        echo "Existing device key signature verified by service pid=$verified_device_pid."
    else
        [[ "$(cat "$access_marker")" == absent ]] || return 1
    fi
    /bin/rm -f "$access_result" "$access_marker"
}
