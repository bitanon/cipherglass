#!/bin/sh
# Builds the program for every platform into dist/.
# Usage: sh scripts/build.sh VERSION
set -eu
version="${1:?usage: build.sh VERSION}"
name=pqc-scanner
rm -rf dist
mkdir dist
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  os="${target%/*}"
  arch="${target#*/}"
  out="dist/$name-$os-$arch"
  [ "$os" = windows ] && out="$out.exe"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath \
    -ldflags "-s -w -X github.com/dipu-bd/pqc-scanner/internal/report.Version=$version" \
    -o "$out" ./cmd/pqc-scanner
done
cd dist
sha256sum "$name"-* > SHA256SUMS
