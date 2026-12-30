#!/bin/sh
set -eu
umask 077

REPO="${LANX_REPO:-shan-mx/lanx}"
INSTALL_DIR="${LANX_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${1:-}"

case "$(uname -s)-$(uname -m)" in
  Darwin-arm64)          ASSET="lanx-darwin-arm64" ;;
  Darwin-x86_64)         ASSET="lanx-darwin-amd64" ;;
  Linux-aarch64|Linux-arm64) ASSET="lanx-linux-arm64" ;;
  Linux-x86_64)          ASSET="lanx-linux-amd64" ;;
  *)
    printf 'Unsupported OS or architecture: %s-%s\n' "$(uname -s)" "$(uname -m)" >&2
    exit 1
    ;;
esac

command -v curl >/dev/null 2>&1 || { printf 'curl is required to install lanx.\n' >&2; exit 1; }

if [ -z "$VERSION" ]; then
  EFFECTIVE_URL=$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest")
  VERSION="${EFFECTIVE_URL##*/}"
  if [ -z "$VERSION" ] || [ "$VERSION" = "latest" ] || [ "$VERSION" = "releases" ]; then
    printf 'Could not resolve latest release tag for %s.\n' "$REPO" >&2
    exit 1
  fi
fi

BASE_URL="https://github.com/$REPO/releases/download/$VERSION"
mkdir -p "$INSTALL_DIR"
TMP_DIR=$(mktemp -d "$INSTALL_DIR/.lanx-install.XXXXXXXX")
trap 'rm -rf "$TMP_DIR"' EXIT

printf 'Downloading %s (%s)...\n' "$ASSET" "$VERSION"
curl -fsSL "$BASE_URL/$ASSET" -o "$TMP_DIR/$ASSET"
curl -fsSL "$BASE_URL/SHA256SUMS" -o "$TMP_DIR/SHA256SUMS"

(
  cd "$TMP_DIR"
  awk -v name="$ASSET" '$2 == name && NF == 2 {print $1 "  " name; n++} END {exit n != 1}' SHA256SUMS > selected
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c selected
  else
    shasum -a 256 -c selected
  fi
)

chmod 755 "$TMP_DIR/$ASSET"
mv -f "$TMP_DIR/$ASSET" "$INSTALL_DIR/lanx"

"$INSTALL_DIR/lanx" version
printf 'Installed to %s/lanx. Ensure %s is in your PATH.\n' "$INSTALL_DIR" "$INSTALL_DIR"
printf 'Running daemons were not restarted automatically.\n'
