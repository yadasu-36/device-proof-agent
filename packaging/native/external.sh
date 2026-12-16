#!/bin/bash
# Source from the signed package scripts. No browser policy is set here.
# The optional store files are created only for published extension IDs.
set -euo pipefail

register_store() {
    local product="$1" browser="$2" distribution="$3" dir id owner target
    dir="/Library/Application Support/$product/External Extensions"
    owner="$distribution/$browser.owned"
    [[ -f "$distribution/$browser.id" ]] || return 0
    id=$(cat "$distribution/$browser.id")
    [[ "$id" =~ ^[a-p]{32}$ ]] || return 1
    if [[ -e "$owner" && "$(cat "$owner")" != "$id" ]]; then
        echo "Existing $browser store registration preserved. Review the ID change with IT." >&2
        return 0
    fi
    target="$dir/$id.json"
    [[ ! -e "$target" && ! -L "$target" ]] || return 0
    # Match Chrome and Edge's directory ownership requirements.
    local part current='/Library/Application Support'
    for part in "${product%/*}" "${product#*/}" 'External Extensions'; do
        current="$current/$part"
        [[ ! -L "$current" ]] || return 1
        if [[ ! -d "$current" ]]; then /usr/bin/install -d -o root -g wheel -m 755 "$current"; fi
        [[ -O "$current" && $((8#$(/usr/bin/stat -f '%Lp' "$current") & 022)) -eq 0 ]] || return 1
    done
    /usr/bin/install -o root -g wheel -m 444 "$distribution/$browser-external.json" "$target"
    printf '%s' "$id" > "$owner"
}

unregister_store() {
    local product="$1" browser="$2" distribution="$3" id target
    [[ -f "$distribution/$browser.owned" ]] || return 0
    id=$(cat "$distribution/$browser.owned")
    [[ "$id" =~ ^[a-p]{32}$ ]] || return 1
    target="/Library/Application Support/$product/External Extensions/$id.json"
    if [[ -O "$target" && ! -L "$target" ]] && /usr/bin/cmp -s "$target" "$distribution/$browser-external.json"; then
        /bin/rm -f "$target"
    fi
    /bin/rm -f "$distribution/$browser.owned"
}

case "${1:-}" in
    install|uninstall) ;;
    *) exit 2 ;;
esac
folder='/Library/Application Support/Device Proof Agent/Browser'
[[ $EUID == 0 && -O "$folder" && ! -L "$folder" ]] || exit 1
for browser in chrome edge; do
    if [[ "$browser" == chrome ]]; then product='Google/Chrome'; else product='Microsoft/Edge'; fi
    if [[ "$1" == install ]]; then
        register_store "$product" "$browser" "$folder"
    else
        unregister_store "$product" "$browser" "$folder"
        /bin/rm -f "$folder/$browser.id" "$folder/$browser-external.json"
    fi
done
if [[ "$1" == uninstall ]]; then
    /bin/rm -f "$folder/extension.zip" "$folder/external.sh"
    /bin/rmdir "$folder" 2>/dev/null || true
fi
