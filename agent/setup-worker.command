#!/bin/bash
# Run from an authenticated, platform-specific engine distribution.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
dir="$HOME/.config/blastbox-agent"
bin="$HOME/.local/blastbox-agent/current/blastbox-agent"
fail() { echo "$*" >&2; exit 1; }
[[ $EUID != 0 ]] || fail "Run as the worker user without sudo."
case ${1:-connect} in
    status) exec "$bin" status ;;
    repair|rejoin) ;;
    connect) ;;
    *) fail "Use connect, status, repair or rejoin." ;;
esac
# The trusted kit can name a permanent, separately managed TLS root.
# Keep the node issuer pinned by the invitation.
connect_worker() {
    if [[ -f ingress-ca-path.txt ]]; then
        local ca
        ca=$(cat ingress-ca-path.txt)
        ca=${ca%$'\r'}
        ca=${ca#$'\xef\xbb\xbf'}
        [[ $ca == /* && -f $ca ]] || fail "Install the ingress CA at the path specified by the engine administrator."
        "$bin" connect --ca-file "$ca" "$@"
    else
        "$bin" connect "$@"
    fi
}
if [[ ${1:-connect} != connect ]]; then
    connect_worker "--$1"
else
    [[ -f worker.toml && -f join.token ]] || fail "Place the private join.token next to the engine package's worker.toml."
    [[ ! -e "$dir/agent.toml" && ! -e "$dir/node.crt" &&
       ! -e "$HOME/Library/LaunchAgents/io.blastbox.pull-agent.plist" &&
       ! -e "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/blastbox-agent.service" ]] ||
        fail "A worker is already configured. Run status, repair or rejoin."
    if [[ $(uname -s) == Linux ]]; then
        systemctl --user show-environment >/dev/null || fail "Start a login session with systemd user services enabled."
    fi
    if [[ ! -x $bin ]]; then
        [[ -f version.txt && -f agent.sha256 ]] || fail "Missing installer version or checksum. Get the full signed worker kit."
        bash install.sh --from "$PWD" --version "$(cat version.txt)" --sha256 "$(cat agent.sha256)"
    fi
    connect_worker
fi
if [[ $(uname -s) == Linux ]]; then
    loginctl enable-linger "$(id -un)" || echo "Ready at login. Ask your administrator to enable lingering for start at boot." >&2
fi
if [[ -f recovery-node.txt ]]; then bash install-recovery.sh; fi
