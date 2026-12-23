#!/bin/sh
# Builds the program for every platform into dist/.
# Usage: sh scripts/build.sh VERSION
set -eu
version="${1:?usage: build.sh VERSION}"
name=cipherglass
rm -rf dist
mkdir dist
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  os="${target%/*}"
  arch="${target#*/}"
  out="dist/$name-$os-$arch"
  [ "$os" = windows ] && out="$out.exe"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath \
    -ldflags "-s -w -X github.com/bitanon/cipherglass/internal/report.Version=$version" \
    -o "$out" ./cmd/cipherglass
done
# The programs contain Go's runtime and standard library, so its license ships too.
{
  cat LICENSE
  printf '\n----\n\nThe programs include parts of Go, under this license:\n\n'
  cat "$(go env GOROOT)/LICENSE"
} > dist/LICENSES.txt
cd dist
sha256sum "$name"-* > SHA256SUMS
