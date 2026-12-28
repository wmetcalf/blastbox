#!/bin/bash
# Opt-in adjunct to setup-worker.command, only for a pre-authorized managed host.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
node=$(cat recovery-node.txt)
node=${node%$'\r'}
node=${node#$'\xef\xbb\xbf'}
[[ $node =~ ^[a-z0-9][a-z0-9._-]{0,62}$ ]] || { echo "Invalid recovery node" >&2; exit 1; }
settings=$("$HOME/.local/blastbox-agent/current/blastbox-agent" status --recovery-interface "$node")
read -r iface issuer <<<"$settings"
cfg="$HOME/.config/blastbox-agent"
[[ -f "$cfg/node.crt" && -f "$cfg/$issuer" ]] || exit 1
# Use the issuer of the installed certificate, never an issuer from the response.
openssl verify -CAfile "$cfg/$issuer" "$cfg/node.crt" >/dev/null
dest="$cfg/recover-agent.sh"
create() {
    if [[ -e "$1" || -L "$1" ]]; then
        cmp -s - "$1" || { echo "Existing $1 differs. Left unchanged." >&2; exit 1; }
    else
        (set -C; cat >"$1")
    fi
}
create "$dest" <recover-agent.sh
if [[ $(uname -s) == Darwin ]]; then
    label=io.blastbox.managed-enrollment
    plist="$HOME/Library/LaunchAgents/$label.plist"
    tmp=$(mktemp "$cfg/.plist.XXXXXX")
    trap 'rm -f "$tmp"' EXIT
    plutil -create xml1 "$tmp"
    plutil -insert Label -string "$label" "$tmp"
    plutil -insert RunAtLoad -bool YES "$tmp"
    plutil -insert StartInterval -integer 300 "$tmp"
    plutil -insert ProgramArguments -array "$tmp"
    i=0
    for arg in /bin/bash "$dest" "$cfg" "$node" blastbox-recovery recover io.blastbox.pull-agent "$issuer" "$iface"; do
        plutil -insert "ProgramArguments.$i" -string "$arg" "$tmp"
        i=$((i+1))
    done
    create "$plist" <"$tmp"
    if launchctl print "gui/$(id -u)/$label" >/dev/null 2>&1; then
        launchctl bootout "gui/$(id -u)" "$plist"
    fi
    launchctl bootstrap "gui/$(id -u)" "$plist"
else
    units="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
    mkdir -p "$units"
    create "$units/blastbox-recovery.service" <<UNIT
[Service]
Type=oneshot
ExecStart=/bin/bash "%h/.config/blastbox-agent/recover-agent.sh" "%h/.config/blastbox-agent" $node blastbox-recovery recover blastbox-agent.service $issuer default
UNIT
    create "$units/blastbox-recovery.timer" <<'UNIT'
[Timer]
OnStartupSec=30s
OnUnitActiveSec=5min
[Install]
WantedBy=timers.target
UNIT
    systemctl --user daemon-reload
    systemctl --user enable --now blastbox-recovery.timer
fi
