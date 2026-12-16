#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
package="ghcr.io/$GITHUB_REPOSITORY"
release_is_current() {
    [[ "$(gh api "repos/$GITHUB_REPOSITORY/git/ref/heads/release" --jq .object.sha)" == "$GITHUB_SHA" ]] || {
        echo "::error::A newer release push is already present"
        exit 1
    }
}

release_is_current
python3 .github/release/assets.py "$VERSION" verified
if [[ "$EXISTING" == false ]]; then
    mac="DeviceProofAgent-$VERSION-macos-universal2.pkg"
    win="DeviceProofAgent-$VERSION-windows.exe"
    base="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY"
    download="$base/releases/download/$TAG"
    cat > "$RUNNER_TEMP/notes.md" <<NOTES
## 下载安装包

| 系统 | 安装包 | SHA-256 |
| --- | --- | --- |
| Windows x64 / x86 | [统一安装包 EXE]($download/$win) | [校验文件]($download/$win.sha256) |
| macOS Apple Silicon / Intel | [通用安装包 PKG]($download/$mac) | [校验文件]($download/$mac.sha256) |

本版本使用自签名证书。Windows 可能提示未知发布者。macOS 尚未使用 Apple Developer ID 签名和公证，未信任该证书的 Mac 可能拒绝安装。

NCC 分发时请同时更新两个安装包及对应的签名清单。发布公钥保持不变。日志按本机日期滚动，保留 30 天。

[安装与升级]($base/blob/$TAG/README.md) · [本次验证]($base/actions/runs/$GITHUB_RUN_ID)
NOTES
    gh release create "$TAG" --target "$REVISION" --latest --title "Device Proof Agent $TAG for macOS and Windows" \
        --notes-file "$RUNNER_TEMP/notes.md" verified/DeviceProofAgent-*
fi
test "$(gh api "repos/$GITHUB_REPOSITORY/commits/$TAG" --jq .sha)" = "$REVISION"
test "$(gh release view --json tagName --jq .tagName)" = "$TAG"
published=$(gh release view "$TAG" --json publishedAt --jq .publishedAt)
gh release download "$TAG" --dir published
diff -qr verified published

# Never overwrite a versioned package. A retry after a partial publication
# can restore missing aliases only after the original bytes have been verified.
oras="$RUNNER_TEMP/oras"
auth=(--username "$GITHUB_ACTOR" --password-stdin)
"$oras" repo tags "${auth[@]}" "$package" <<< "$GH_TOKEN" > "$RUNNER_TEMP/tags"
reference=""
for tag in "$TAG" "$VERSION"; do
    if grep -Fxq "$tag" "$RUNNER_TEMP/tags"; then
        found=$("$oras" resolve "${auth[@]}" "$package:$tag" <<< "$GH_TOKEN")
        [[ -z "$reference" || "$found" == "$reference" ]] || { echo "::error::Conflicting package tags"; exit 1; }
        reference="$found"
    fi
done
release_is_current
if [[ -z "$reference" ]]; then
    (
        cd published
        "$oras" push "${auth[@]}" \
            --artifact-type application/vnd.device-proof-agent.installers.v1 \
            --annotation "org.opencontainers.image.source=$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" \
            --annotation "org.opencontainers.image.revision=$REVISION" \
            --annotation "org.opencontainers.image.version=$VERSION" \
            --annotation "org.opencontainers.image.created=$published" \
            --annotation org.opencontainers.image.licenses=MIT \
            --annotation "org.opencontainers.image.description=Windows x64/x86 统一包、macOS 通用包、固定公钥签名清单、证书和校验文件。使用 oras pull $package:$TAG 下载。" \
            "$package:$TAG" DeviceProofAgent-* <<< "$GH_TOKEN"
    )
    reference=$("$oras" resolve "${auth[@]}" "$package:$TAG" <<< "$GH_TOKEN")
fi
"$oras" pull "${auth[@]}" "$package@$reference" -o pulled <<< "$GH_TOKEN"
diff -qr published pulled
release_is_current
test "$(gh release view --json tagName --jq .tagName)" = "$TAG"
"$oras" tag "${auth[@]}" "$package@$reference" "$TAG" "$VERSION" latest <<< "$GH_TOKEN"
for tag in "$TAG" "$VERSION" latest; do
    test "$("$oras" resolve "${auth[@]}" "$package:$tag" <<< "$GH_TOKEN")" = "$reference"
done
echo "Verified $TAG and all three GHCR tags at $reference" >> "$GITHUB_STEP_SUMMARY"
