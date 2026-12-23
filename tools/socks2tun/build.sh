#!/bin/sh
# Build libsocks2tun.so (Android arm64 PIE executable for jniLibs).
set -eu
cd "$(dirname "$0")"
if [ -x "$HOME/workspace/vpnclientproplus/toolchain/go/bin/go" ]; then
  PATH="$HOME/workspace/vpnclientproplus/toolchain/go/bin:$PATH"
  export GOPATH="${GOPATH:-$HOME/workspace/vpnclientproplus/toolchain/gopath}"
  export GOCACHE="${GOCACHE:-$HOME/workspace/vpnclientproplus/toolchain/gocache}"
fi
go vet ./...
go test -count=1 -timeout 120s ./...
OUT="../../app/src/main/jniLibs/arm64-v8a/libsocks2tun.so"
CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o "$OUT" .
ls -l "$OUT"
sha256sum "$OUT"
