#!/usr/bin/env bash
# quoin's static binaries for every platform a release ships for, into
# dist/<os>-<arch>/, with the version stamped in: the four the package
# installs (quoin, quoin-signer, quoin-sudo, quoin-courier) and the two test
# tools the VM tests and nix-config's lockout check run (fakegalley,
# agenttamper). These are the release's assets and the flake's packages
# (flake.nix): Nix installs these very files rather than building its own.
#
# usage: scripts/build.sh [os/arch ...]
#        (default: linux/amd64 linux/arm64 darwin/arm64)
#
# The version is scripts/version.sh's, or QUOIN_VERSION's if set: outside
# CI its patch is the time, so a local build that is to be laid out as a
# release (scripts/release-assets.sh VERSION ...) names the version once and
# passes it to both.
#
# macOS gets quoin-sudo alone: a Mac's gate, which takes remote sudo. The
# signer and the courier are Linux's (TPM, /proc, systemd). The Zig plugin
# is built from source on each host (nix/sudo-zig-darwin.nix).
set -euo pipefail
unset CDPATH

cd "$(git rev-parse --show-toplevel)"

version=${QUOIN_VERSION:-$(scripts/version.sh)}
targets=("$@")
[ ${#targets[@]} -gt 0 ] || targets=(linux/amd64 linux/arm64 darwin/arm64)

# The package path of each binary, named as the binary is: all of them on
# Linux, the gate alone on macOS.
linux_programs=(cmd/quoin cmd/quoin-signer cmd/quoin-sudo cmd/quoin-courier tests/fakegalley tests/agenttamper)
darwin_programs=(cmd/quoin-sudo)

for target in "${targets[@]}"; do
    os=${target%/*}
    arch=${target#*/}
    case $os in
    linux) programs=("${linux_programs[@]}") ;;
    darwin) programs=("${darwin_programs[@]}") ;;
    *)
        echo "build: no binaries for $os" >&2
        exit 2
        ;;
    esac
    out="dist/$os-$arch"
    mkdir -p "$out"
    for p in "${programs[@]}"; do
        # A STATIC BINARY. Each gatekeeper runs as a systemd unit with
        # ProtectSystem=strict, and the sudo gate answers a plugin that sudo
        # loads as root. cgo would drag in glibc's NSS, which resolves names
        # through whatever the host's nsswitch.conf says: exactly the kind of
        # implicit configuration a gatekeeper should not have. -trimpath so
        # the binary names no path on the machine that built it.
        #
        # The signer is built with GOEXPERIMENT=runtimesecret: a sealed key's
        # sign runs in runtime/secret.Do, which erases the stack, registers
        # and heap that the sign used (internal/secmem).
        experiment=
        [ "$p" = cmd/quoin-signer ] && experiment=runtimesecret
        CGO_ENABLED=0 GOEXPERIMENT=$experiment GOOS=$os GOARCH=$arch go build -trimpath \
            -ldflags "-s -w -X main.version=$version" \
            -o "$out/${p##*/}" "./$p"
    done
    echo "$out: $version"
done
