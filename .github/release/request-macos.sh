#!/usr/bin/env bash
set -euo pipefail
: "${GH_TOKEN:?Missing the dispatch token for the private macOS signing workflow}"
[[ "$GITHUB_REPOSITORY" == yadasu-36/device-proof-agent && "$GITHUB_REF" == refs/heads/release ]]
[[ "$GITHUB_SHA" =~ ^[0-9a-f]{40}$ ]]
repo=yadasu-36/device-proof-agent-signing
api="repos/$repo/actions"
run=$(gh api -H "X-GitHub-Api-Version: 2026-03-10" --method POST \
    "$api/workflows/sign.yml/dispatches" -f ref=main -f "inputs[revision]=$GITHUB_SHA" \
    --jq .workflow_run_id)
[[ "$run" =~ ^[0-9]+$ ]] || { echo 'No signing run ID returned by GitHub.' >&2; exit 1; }
echo "Waiting for private signing run $run"
until [[ "$(gh api "$api/runs/$run" --jq .status)" == completed ]]; do
    if (( SECONDS > 3000 )); then
        echo "::error::Signing timed out. Check the dedicated Mac and signing run $run."
        exit 1
    fi
    sleep 15
done
gh api "$api/runs/$run" | jq -e '.conclusion == "success" and .event == "workflow_dispatch"
    and .path == ".github/workflows/sign.yml" and .head_branch == "main"' >/dev/null || {
    echo "::error::The private signing run $run did not succeed."
    exit 1
}
artifact=$(gh api "$api/runs/$run/artifacts" | jq -er --arg name "notarized-$GITHUB_SHA" \
    '[.artifacts[] | select(.name == $name and .expired == false)] | select(length == 1) | .[0]')
id=$(jq -er '.id' <<< "$artifact")
digest=$(jq -er '.digest' <<< "$artifact")
[[ "$id" =~ ^[0-9]+$ && "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
archive="$RUNNER_TEMP/notarized.zip"
gh api "$api/artifacts/$id/zip" > "$archive"
test "sha256:$(shasum -a 256 "$archive" | cut -d' ' -f1)" = "$digest"
pkg=DeviceProofAgent-macos-latest.pkg
test "$(unzip -Z1 "$archive")" = "$pkg"
mkdir -p dist
unzip -p "$archive" "$pkg" > "dist/$pkg"
