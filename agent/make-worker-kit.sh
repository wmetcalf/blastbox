#!/bin/bash
# Operator packaging step. Deliver the kit as trusted software and the
# short-lived invitation separately. Never distribute a private node key.
set -euo pipefail
umask 077
[[ $# == 5 ]] || { echo "usage: $0 RELEASE_DIR X.Y.Z OS-ARCH WORKER_PROFILE NEW_DIRECTORY" >&2; exit 2; }
src=$(cd "$(dirname "$0")" && pwd)
release=$1
case $3 in darwin-arm64|darwin-amd64|linux-arm64|linux-amd64) ;; *) exit 2 ;; esac
[[ $2 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 2
bin=blastbox-agent-$3
sha=$(awk -v b="$bin" '$2 == b {print $1}' "$release/SHA256SUMS")
[[ $sha =~ ^[a-f0-9]{64}$ ]] || { echo "No unique checksum for $bin" >&2; exit 1; }
mkdir "$5"
cp "$src"/{install.sh,Setup-Worker.ps1,setup-worker.command,install-recovery.sh} "$5/"
cp "$src/../deploy/macos/recover-agent.sh" "$5/"
cp "$release"/{SHA256SUMS,SHA256SUMS.sigstore.json,"$bin"} "$5/"
cp "$4" "$5/worker.toml"
echo "$2" >"$5/version.txt"
echo "$sha" >"$5/agent.sha256"
