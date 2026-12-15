#!/bin/sh
# Builds release binaries for every supported platform. Same result as build.bat.
set -eu
cd "$(dirname "$0")"
mkdir -p bin
version=$(git describe --tags --always 2>/dev/null || echo dev)
for target in windows/amd64 windows/arm64 linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 freebsd/amd64; do
	os=${target%/*} arch=${target#*/} ext=""
	[ "$os" = windows ] && ext=.exe
	echo "Building $os/$arch..."
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-X main.version=$version" -o "bin/gramium-$os-$arch$ext" ./frontend
done
cd bin
if command -v sha256sum >/dev/null 2>&1; then
	sha256sum gramium-* >checksums.txt
else
	shasum -a 256 gramium-* >checksums.txt
fi
cat checksums.txt
