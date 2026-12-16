#!/usr/bin/env bash
set -euo pipefail

version=$(cargo metadata --locked --no-deps --format-version 1 | jq -er '.packages[0].version')
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "::error::Use a numeric x.y.z version"; exit 1; }
tag="v$version"
existing=false
revision="$GITHUB_SHA"
if git show-ref --verify --quiet "refs/tags/$tag"; then
    revision=$(git rev-parse "refs/tags/$tag^{commit}")
    git merge-base --is-ancestor "$revision" "$GITHUB_SHA"
    # Publication tooling and documentation may change when re-syncing a release.
    if ! git diff --quiet "$revision" "$GITHUB_SHA" -- Cargo.toml Cargo.lock build.rs .cargo packaging src browser LICENSE; then
        echo "::error::Build inputs changed since $tag. Increment the Cargo version before publishing."
        exit 1
    fi
    existing=true
fi
if [[ "${VERIFY_BUILD:-false}" != true ]]; then
    latest=$(gh release view --json tagName --jq .tagName)
    if [[ "$existing" == true ]]; then
        [[ "$latest" == "$tag" ]] || { echo "::error::Refusing to replace latest with an older release"; exit 1; }
        gh release view "$tag" --json isDraft,isPrerelease --jq '[.isDraft,.isPrerelease]' | jq -e '. == [false,false]'
    else
        python3 - "$version" "$latest" <<'PY'
import sys
version, latest = sys.argv[1:]
if not latest.startswith("v") or tuple(map(int, version.split("."))) <= tuple(map(int, latest[1:].split("."))):
    raise SystemExit("Release version must be newer than the current latest release")
PY
    fi
fi
{
    echo "version=$version"
    echo "tag=$tag"
    echo "revision=$revision"
    echo "existing=$existing"
} >> "$GITHUB_OUTPUT"
