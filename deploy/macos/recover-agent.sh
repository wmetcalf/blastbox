#!/bin/bash
# Run as a per-user LaunchAgent, separate from the normal renewer.
# Arguments are set by the administrator in the plist, never by ingress.
set -euo pipefail
umask 077
cd "$1"
node=$2
host=$3
command=$4
label=$5
issuer=$6
[[ $node =~ ^[a-z0-9][a-z0-9._-]{0,62}$ ]] || exit 2
for f in node.crt node.key node.key.next node.crt.next "$issuer"; do
    [[ ! -L $f ]] || exit 2
done
openssl x509 -in node.crt -noout -enddate >/dev/null
if openssl x509 -in node.crt -checkend 0 -noout >/dev/null; then
    exit 0
fi
# A valid staged pair belongs to the agent's crash-safe RecoverPair.
start_agent() {
    case $(uname -s) in
        Darwin) launchctl kickstart "gui/$(id -u)/$label" ;;
        Linux) systemctl --user start "$label" ;;
        *) exit 2 ;;
    esac
}
if [[ -f node.crt.next ]] && openssl x509 -in node.crt.next -noout -checkend 0 >/dev/null; then
    start_agent
    exit 0
fi
tmp=$(mktemp -d .recovery.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
if [[ ! -f node.key.next ]]; then
    # macOS LibreSSL defaults to explicit parameters with genpkey, which
    # Go's PKCS#8 reader rejects. Encode the named curve.
    openssl ecparam -name prime256v1 -genkey -noout |
        openssl pkcs8 -topk8 -nocrypt -out "$tmp/key"
    ln "$tmp/key" node.key.next
fi
openssl req -new -key node.key.next -subj "/CN=$node" -out "$tmp/request"
# This deployment reaches the private CA only through its local interface.
iface=${7:-en0}
if [[ $iface == default ]]; then
    set --
else
    set -- -B "$iface"
fi
ssh "$@" -o ClearAllForwardings=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o ForwardAgent=no \
    -o ConnectTimeout=10 -o ServerAliveInterval=10 -o ServerAliveCountMax=2 \
    "$host" "$command" <"$tmp/request" >"$tmp/cert" || {
    rc=$?
    # Only discard an uninstalled key after an authenticated CA response
    # that its certificate has already expired. Preserve it on network errors.
    if [[ $rc == 42 && $(cat "$tmp/cert") == expired-staged-key ]]; then
        mv node.key.next "$tmp/stale"
    fi
    exit "$rc"
}
openssl verify -CAfile "$issuer" "$tmp/cert" >/dev/null
openssl x509 -in "$tmp/cert" -noout -pubkey >"$tmp/returned"
openssl pkey -in node.key.next -pubout >"$tmp/expected"
cmp "$tmp/returned" "$tmp/expected"
# Leave the installed pair untouched. The Go agent checks the grants, CA and
# key again and promotes the staged files under its own certificate lock.
mv "$tmp/cert" node.crt.next
start_agent
