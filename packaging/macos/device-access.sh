#!/bin/bash
# Sourced only by the package scripts. A failed reinstall must leave the
# daemon stopped. Reinstalling the package repeats the full authorization.
access_tool="$(dirname "$0")/device-key-access"
access_dir="/Library/Application Support/Device Proof Agent/previous"
access_marker="$access_dir/device-key-state"
access_service=system/org.deviceproof.agent

prepare_device_access() {
    local state old_pid attempt prior_state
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

    /bin/launchctl disable "$access_service" || return 1
    if /bin/launchctl print "$access_service" >/dev/null 2>&1; then
        old_pid=$(/bin/launchctl print "$access_service" | /usr/bin/awk '$1 == "pid" && $2 == "=" {print $3}') || return 1
        /bin/launchctl bootout "$access_service" || return 1
        # bootout can return while the old process is still shutting down.
        for attempt in {1..20}; do
            if [[ -z "$old_pid" ]] || ! kill -0 "$old_pid" 2>/dev/null; then break; fi
            sleep 1
        done
        if [[ -n "$old_pid" ]] && kill -0 "$old_pid" 2>/dev/null; then return 1; fi
    fi
    if /bin/launchctl print "$access_service" >/dev/null 2>&1; then return 1; fi
    local stopped_state
    if ! stopped_state=$("$access_tool" status); then
        echo "Could not inspect the System Keychain after stopping the service." >&2
        return 1
    fi
    [[ "$stopped_state" == "$state" ]] || return 1
    if [[ "$state" == present ]]; then
        # This helper must remain root because the System Keychain item owner
        # is root. launchctl asuser only changes the bootstrap namespace and
        # does not change the effective UID.
        # A failed install leaves the ACL intentionally unbound. Verify that
        # state first so a retry does not perform a second Keychain write.
        if ! "$access_tool" verify-empty; then
            if ! "$access_tool" unbind; then
                echo "Could not remove the previous device-key ACL." >&2
                return 1
            fi
            if ! "$access_tool" verify-empty; then
                echo "The previous device-key ACL is still present after removal." >&2
                return 1
            fi
        fi
    fi
}

authorize_device_access() {
    local agent="$1" state current_state
    /usr/bin/codesign --verify --strict --all-architectures "$agent" || return 1
    [[ -f "$access_marker" && ! -L "$access_marker" && -O "$access_marker" ]] || return 1
    state=$(cat "$access_marker") || return 1
    if ! current_state=$("$access_tool" status); then
        echo "Could not inspect the System Keychain before rebinding." >&2
        return 1
    fi
    [[ "$current_state" == "$state" ]] || return 1
    case "$state" in
        absent) return 0 ;; # Only a verified login challenge may create a new identity.
        present) ;;
        *) return 1 ;;
    esac
    if ! "$access_tool" verify-empty; then
        echo "The device-key ACL was not empty before rebinding." >&2
        return 1
    fi
    # Rebind the sensitive ACLs directly to the newly installed signed binary.
    # This keeps the installation fully non-interactive and avoids a prompt from
    # PackageKit's script process, which has no usable Keychain UI session.
    if ! "$access_tool" bind "$agent"; then
        echo "Could not bind the new signed agent to the device key." >&2
        return 1
    fi
    "$agent" --check-device-key-unattended >/dev/null || {
        echo "The newly installed agent could not use the rebound device key." >&2
        return 1
    }
}

stop_failed_install() {
    /bin/launchctl disable "$access_service" || return 1
    if /bin/launchctl print "$access_service" >/dev/null 2>&1; then
        /bin/launchctl bootout "$access_service" || return 1
    fi
}
