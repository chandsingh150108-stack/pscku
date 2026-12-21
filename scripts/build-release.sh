#!/usr/bin/env bash
# Build reproducible pscku release binaries into dist/ and write SHA256SUMS.
# This script never pushes, publishes, deploys, or reads credentials.
set -euo pipefail

if [ "$#" -ne 0 ]; then
	printf 'usage: %s (takes no arguments)\n' "${BASH_SOURCE[0]}" >&2
	exit 2
fi

export LC_ALL=C
export TZ=UTC
export CGO_ENABLED=0
export GOFLAGS=""
umask 022

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
cd -- "$ROOT_DIR"

DIST_DIR="dist"
APP_NAME="pscku"
HELPER_NAME="pscku-helper"
BUILDINFO_PKG="pscku/internal/buildinfo"
GO_BIN="${GO:-go}"

if ! command -v "$GO_BIN" >/dev/null 2>&1; then
	printf 'error: Go toolchain not found: %s\n' "$GO_BIN" >&2
	exit 1
fi

if [ ! -d cmd/pscku ] || [ ! -d cmd/pscku-helper ]; then
	printf 'error: missing ./cmd/pscku or ./cmd/pscku-helper\n' >&2
	exit 1
fi

is_git_repo() {
	command -v git >/dev/null 2>&1 &&
		git rev-parse --is-inside-work-tree >/dev/null 2>&1
}

resolve_version() {
	if [ -n "${PSCKU_VERSION:-}" ]; then
		printf '%s\n' "${PSCKU_VERSION#v}"
		return 0
	fi
	if is_git_repo; then
		local described=""
		described="$(git describe --tags --match 'v[0-9]*' --dirty 2>/dev/null || true)"
		if [ -n "$described" ]; then
			printf '%s\n' "${described#v}"
			return 0
		fi
	fi
	printf '%s\n' "0.4.0-dev"
}

resolve_commit() {
	if [ -n "${PSCKU_COMMIT:-}" ]; then
		printf '%s\n' "$PSCKU_COMMIT"
		return 0
	fi
	if is_git_repo; then
		local commit=""
		commit="$(git rev-parse HEAD 2>/dev/null || true)"
		if [ -n "$commit" ]; then
			printf '%s\n' "$commit"
			return 0
		fi
	fi
	printf '%s\n' "unknown"
}

resolve_date() {
	if [ -n "${PSCKU_BUILD_DATE:-}" ]; then
		printf '%s\n' "$PSCKU_BUILD_DATE"
		return 0
	fi
	if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
		date -u -d "@${SOURCE_DATE_EPOCH}" +%Y-%m-%dT%H:%M:%SZ
		return 0
	fi
	if is_git_repo; then
		local epoch=""
		epoch="$(git log -1 --format=%ct 2>/dev/null || true)"
		if [ -n "$epoch" ]; then
			date -u -d "@${epoch}" +%Y-%m-%dT%H:%M:%SZ
			return 0
		fi
	fi
	date -u +%Y-%m-%dT%H:%M:%SZ
}

VERSION="$(resolve_version)"
COMMIT="$(resolve_commit)"
BUILD_DATE="$(resolve_date)"

if [ -z "$VERSION" ]; then
	printf 'error: resolved version is empty\n' >&2
	exit 1
fi
case "$VERSION$COMMIT$BUILD_DATE" in
*[[:space:]\"\\]*)
	printf 'error: build metadata must not contain whitespace, quotes, or backslashes\n' >&2
	exit 1
	;;
esac

LDFLAGS="-s -w -X ${BUILDINFO_PKG}.Version=${VERSION} -X ${BUILDINFO_PKG}.Commit=${COMMIT} -X ${BUILDINFO_PKG}.Date=${BUILD_DATE}"

mkdir -p -- "$DIST_DIR"

build_binary() {
	local name="$1"
	local pkg="$2"
	local tmp_path="${DIST_DIR}/.${name}.tmp"
	rm -f -- "$tmp_path"
	"$GO_BIN" build \
		-trimpath \
		-buildvcs=false \
		-ldflags "$LDFLAGS" \
		-o "$tmp_path" \
		"$pkg"
	chmod 0755 "$tmp_path"
	mv -f -- "$tmp_path" "${DIST_DIR}/${name}"
}

build_binary "$APP_NAME" "./cmd/pscku"
build_binary "$HELPER_NAME" "./cmd/pscku-helper"

(
	cd -- "$DIST_DIR"
	sha256sum -- "$APP_NAME" "$HELPER_NAME" > .SHA256SUMS.tmp
	mv -f -- .SHA256SUMS.tmp SHA256SUMS
	sha256sum -c --quiet SHA256SUMS
)

printf 'built %s %s (commit %s, date %s) -> %s/SHA256SUMS\n' \
	"$APP_NAME" "$VERSION" "$COMMIT" "$BUILD_DATE" "$DIST_DIR"
