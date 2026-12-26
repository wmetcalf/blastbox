# Recovering a managed Mac after a long sleep

Normal renewal still uses the authenticated agent session. This optional LaunchAgent
is for an operator-managed Mac that already has independent, unattended SSH access
to its private CA host. Never grant a worker administrative SSH just to enable
this feature. Never mount the CA key in ingress or copy it onto the Mac.

1. Review the fixed paths, node name and pinned host image in enroll-on-ca.sh
   and the matching plist. Install that executable and managed_enrollment.py in
   the operator's private recovery directory on the CA host. The container user
   must be able to read the Python file. The host image must have compatible
   blastbox.host.pki and node_renew modules. Test upgrades against a disposable CA.
2. For a dedicated single-engine node with tier none and no WireGuard grant,
   create recover-<node>.enabled in the private CA directory, containing just
   the engine name and readable only by the CA operator. Both enrollment records
   must exist and match that policy. Delete this file to disable recovery.
   Revoke the node normally to end access. Removing the LaunchAgent alone does
   not revoke the existing certificate or administrative SSH access.
3. Install the authenticated public node issuer as node-issuer.pem next to
   node.key and node.crt. Install recover-agent.sh under ~/.local/blastbox-agent.
   Substitute the absolute home directory and SSH destination in the plist.
   Verify the SSH host key independently and check batch SSH works after login.
   The SSH connection binds to en0 by default (optional seventh argument).
   For a private IPv4 literal on macOS, set top-level ingress_interface = "en0"
   in agent.toml to bind the agent and doctor to the same LAN interface.
   Omit this setting for default OS routing.
4. Lint the plist with plutil, put it in ~/Library/LaunchAgents and bootstrap
   it in the user's launchctl GUI domain alongside the normal KeepAlive agent.
   Check the launchctl last exit code and ~/Library/Logs/blastbox-enrollment.log.
   The helper runs at login and every five minutes while awake and logged in.
   A valid local certificate causes an immediate exit without contacting SSH.

On expiry the Mac stages a named P-256 key and sends only a signed CSR.
The CA locks both records and permits a seven-day replacement only after
expiry. Retrying a lost response returns the same certificate for the same key.
An already-expired staged key triggers a new key on the following interval.
The agent promotes the verified pair using its existing crash recovery path.
Missing or revoked records, another active key, changed grants, an unavailable
LAN or SSH, and issuer changes require investigation if retries persist.
