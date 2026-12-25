#!/usr/bin/env bash
# Package the Go toolchain and linked module notices for every release target.
set -euo pipefail
cd "$(dirname "$0")/.."
staging="$(mktemp -d)"
trap 'rm -rf "$staging"' EXIT

cp "$(go env GOROOT)/LICENSE" "$staging/go-LICENSE.txt"
if [ -f "$(go env GOROOT)/PATENTS" ]; then
  cp "$(go env GOROOT)/PATENTS" "$staging/go-PATENTS.txt"
fi

# Use the actual build package graph, rather than bundling unrelated
# dependencies used only by an upstream module's tests and tools.
modules="$(
  for os in linux darwin; do
    for arch in amd64 arm64; do
      CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go list -deps \
        -f '{{with .Module}}{{if not .Main}}{{.Path}}{{"\t"}}{{.Version}}{{"\t"}}{{.Dir}}{{end}}{{end}}' . || exit 1
    done
  done | awk 'NF' | sort -u
)"
while IFS=$'\t' read -r module version directory; do
  [ -n "$module" ] || continue
  prefix="${module//\//_}-$version"
  found_license=false
  for notice in "$directory"/LICENSE* "$directory"/LICENCE* "$directory"/COPYING* "$directory"/NOTICE* "$directory"/PATENTS*; do
    [ -f "$notice" ] || continue
    case "$(basename "$notice")" in
      LICENSE*|LICENCE*|COPYING*) found_license=true ;;
    esac
    cp "$notice" "$staging/$prefix-$(basename "$notice")"
  done
  if ! "$found_license"; then
    printf 'No license file found for %s %s\n' "$module" "$version" >&2
    exit 1
  fi
done <<< "$modules"

# This directory is generated and gitignored.
rm -rf third_party_licenses
mkdir third_party_licenses
cp "$staging"/* third_party_licenses/
