#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/hapsigner-install-test.XXXXXX")"
trap 'rm -rf "${WORKDIR}"' EXIT

bash "${REPO_ROOT}/install.sh" \
  --source "${REPO_ROOT}" \
  --prefix "${WORKDIR}/source-prefix"
test -x "${WORKDIR}/source-prefix/bin/hap-sign"
version="$("${WORKDIR}/source-prefix/bin/hap-sign" --version)"
[[ "${version}" == "hap-sign "* ]]
tag="v${version#hap-sign }"

asset_root="${WORKDIR}/assets"
stage="${WORKDIR}/stage"
mkdir -p "${asset_root}" "${stage}"
cp "${WORKDIR}/source-prefix/bin/hap-sign" "${stage}/hap-sign"
asset="hap-sign-x86_64-unknown-linux-gnu.tar.gz"
tar -C "${stage}" -czf "${asset_root}/${asset}" hap-sign
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "${asset_root}/${asset}" >"${asset_root}/${asset}.sha256"
else
  shasum -a 256 "${asset_root}/${asset}" >"${asset_root}/${asset}.sha256"
fi

bash "${REPO_ROOT}/install.sh" \
  --prefix "${WORKDIR}/release-prefix" \
  --target x86_64-unknown-linux-gnu \
  --download-base-url "file://${asset_root}"
test -x "${WORKDIR}/release-prefix/bin/hap-sign"
test "$("${WORKDIR}/release-prefix/bin/hap-sign" --version)" = "${version}"

# Check that the installer's default tag follows the version built from Cargo.toml.
mkdir -p "${WORKDIR}/releases/download"
mv "${asset_root}" "${WORKDIR}/releases/download/${tag}"
unset HAPSIGNER_VERSION HAPSIGNER_DOWNLOAD_BASE_URL
bash "${REPO_ROOT}/install.sh" --help | grep -Fq "Default: ${tag}"
bash "${REPO_ROOT}/install.sh" \
  --prefix "${WORKDIR}/default-prefix" \
  --target x86_64-unknown-linux-gnu \
  --repo "file://${WORKDIR}"
test "$("${WORKDIR}/default-prefix/bin/hap-sign" --version)" = "${version}"

echo "installer tests passed"
