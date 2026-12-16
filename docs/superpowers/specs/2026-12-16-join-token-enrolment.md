# Join-token enrolment: one command for a node cert, one for an ingress cert

Status: implemented (this branch). Arch review 2026-12-08, section 2, proposals 4 and 5.

## Problem

Enrolling a pull node took a manual CSR round trip: `blastbox-agent enrol` writes a key and
CSR, a human copies the CSR to the CA host, runs `blastbox pki sign-node-csr`, and copies the
certificate (and `ca.crt`) back. An engine host's ingress TLS certificate was the same story
(`blastbox pki issue-server` on the CA host, copy the pair). Every hop is a chance to paste the
wrong file, and the issue-server path moves a private key between hosts.

## What does not change

- The node's (or engine host's) private key is generated on that host and never leaves it.
- The ingress holds no CA key. It validates and queues; the CA host signs from a timer
  (`blastbox pki renew-pending`, the timer that already signs renewals).
- Grants come from the CA side only. A CSR's extensions are ignored, as in `sign_node_csr`.
- Revocation of a node is still `revoke-node` (delete the cert), and renewal is still
  `POST /v1/nodes/renew` with proof of possession. An enrolled node renews exactly like a node
  enrolled by `sign-node-csr`.

## The token

```text
bbjt1.<base64url(payload)>.<base64url(signature)>
```

`payload` is a JSON object:

```text
v       1
kind    "node" | "server"
jti     32 lowercase hex chars (128 random bits): the token's id and single-use nonce
sub     node id (kind node) or certificate CN (kind server); the node-id shape
iat     unix seconds, mint time
exp     unix seconds; exp - iat is 60 s .. 24 h (default 1 h)
days    lifetime of the certificate it buys, 1..30
ca      sha256 hex of the signing CA certificate (DER): the discovery pin
grants  kind node only: {engines, tiers, runtimes, credentials}, exactly as minted
sans    kind server only: 1..16 DNS names / IP addresses, exactly as minted
url     optional: the ingress base URL (https) the holder should enrol through
```

`signature` is DER ECDSA-P256-SHA256 by the **CA key** over
`blastbox/join-token/v1 \0 <payload bytes>`. The CA already signs only X.509 TBS structures,
which are DER (first byte 0x30); the ASCII domain prefix cannot collide with one. Using the CA
key means every ingress can verify a token with the `ca.crt` (or `anchors/<org>.crt`) it already
holds, and the org of a token is the anchor that verified it, never a field in it. No new key has
to be distributed.

The token is a bearer credential for one enrolment. It is printed once on the CA host's stdout and
never stored. The CA host's ledger stores the jti and the payload, not the token.

### Grants are explicit

Minting a node token with no `--engine` / `--tier` / `--runtime` produces a token for a node that
is authorised for nothing (and says so). Nothing on the enrolment path adds a grant: not the
CSR, not the node's heartbeat, not the ingress. Widening a node later is the existing operator
path (`revoke-node`, then a new token, or `sign-node-csr`).

## Flow

```text
CA host     blastbox pki join-token create --node-id mac1 --engine wtqr --runtime seatbelt \
                --url https://coord:8443            -> prints bbjt1....; ledger join-tokens/<jti>.json
node        blastbox-agent enrol --token-file -    (token on stdin)
              1. read payload (unverified) -> sub, ca, url
              2. ca.crt: --ca-file, else GET <url>/v1/nodes/ca?sha256=<ca> without TLS
                 verification, accepted only if its sha256 equals the pin; then every later
                 request verifies TLS against it
              3. verify the token signature against that CA
              4. node.key (0600, generated here), CSR CN=sub
              5. POST /v1/nodes/enrol {token, csr_pem} until 200 (cert) or --wait expires
              6. check the cert (chains, node EKU, CN, key) and install node.crt atomically
ingress     POST /v1/nodes/enrol: verify the token under its anchors, check the CSR,
              queue enrol[/<org>]/<jti>.json (create-only), 202
CA host     renew-pending (timer): for each queued entry, verify AGAIN against its own CA,
              check the ledger, mark the jti used, sign, publish, write <jti>.done
node        the next POST returns 200 with the certificate
```

An engine host gets its ingress TLS certificate the same way:

```text
CA host     blastbox pki join-token create --server --name toolz2 --san 172.18.101.15 --san toolz2
engine host blastbox pki enrol-server --token-file - --out-dir /etc/blastbox/tls
              -> server.key (generated here), server.crt, ca.crt; then
                 blastbox serve --tls-cert /etc/blastbox/tls/server.crt --tls-key .../server.key
```

The server certificate carries exactly the token's SANs and `serverAuth` only (never
`clientAuth`, which would let it pose as the dispatcher to a worker). The CSR's own SANs are
ignored. Only the coordinator CA host ever holds the CA key.

## Single use, replay, expiry, revocation

- **Single use is enforced by the CA host**, in its own PKI dir (`join-tokens/<jti>.json`, 0600,
  under the same lock as renewals). The ledger moves `issued -> used` before the certificate is
  written, so a crash after that point resumes the same enrolment (same key) on the next run and
  never issues a second one. Once a certificate's serial is recorded the token is FINISHED and
  never signs again, even for the same key: re-queuing it (anyone who saw the token and CSR can)
  after `revoke-node` or expiry is refused, so revocation sticks. A resumed run whose
  certificate already reached some dirs publishes THAT certificate to the rest and records its
  serial (never a second serial, never left unfinished). A refusal never overwrites an
  `issued` outcome marker. A queued entry whose jti is unknown to the ledger is refused: a
  token signed by the CA but not minted through the ledger (a lost ledger, a token from another
  CA host sharing the key) enrols nothing.
- **The ingress refuses replays it can see**: the queue entry is created exclusively per jti, so a
  second presentation with a different key is a 409 while the first is pending; once the node is
  enrolled, a presentation with a different key is a 409 ("already enrolled"). The same key gets
  its certificate back (the POST is the poll) only if that certificate carries the token's
  grants; otherwise 409 (a new token must not hand back an old certificate with other grants).
- **A stolen token race** (an attacker presents first) ends in a 409 for the real node and an
  enrolled impostor that the operator can see in the ledger (`join-token list` shows the key
  fingerprint) and remove with `revoke-node`. Short TTLs bound the window.
- **Expiry**: the ingress refuses a new presentation after `exp`; the CA host refuses to sign
  after `exp` (strict; no grace, because the ingress's clock and timestamps are not trusted).
  Keep the TTL above the renew timer's period (5 min); the default is 1 h. A holder can still
  fetch an already-issued certificate after `exp`.
- **Node already enrolled**: the CA host refuses a node token for a node id that has a current
  certificate under its CA in any node dir. Re-enrolment is `revoke-node` first.
- **Revocation of an unused token**: `blastbox pki join-token revoke --jti <jti>` marks it revoked
  under the lock; a queued entry is then refused and its holder gets a 403. `revoke-node` first
  revokes every node token for that node id that could still sign (unused, or used but not
  finished), so a token minted, queued or mid-crash for a node the operator then revokes cannot
  enrol it on the next drain, even if the certificate deletion is partial.
- **Discovery serves exactly one certificate**: the pin covers one CA certificate, so a served
  PEM with anything appended is refused (Python and Go) rather than trusted and written to
  ca.crt. A TLS verification failure against the pinned CA is never retried; an unreachable
  ingress is an error, not "pending".
- **Audit**: the ledger records who minted (OS user), when, the payload, and on use the key's
  SHA-256 fingerprint, the certificate serial and not_after, and the queue dir it came through;
  revocation records who and when. The ingress logs each presentation (jti, kind, sub, org,
  outcome; never the token). `renew-pending` prints one outcome line per enrolment.

## Renewal

- Node certificates (7 days by default) renew online exactly as before: `POST /v1/nodes/renew`
  with proof of possession; the CA host carries the current grants forward. The token is never
  needed again.
- Server certificates have no online renewal in this change: re-run `enrol-server` with a fresh
  token before the certificate lapses (it replaces key and certificate atomically; restart
  `serve`). `serve` already logs loudly inside the last 7 days. Proof-of-possession renewal for
  server certificates is a follow-up.

## Limits and residual risk

- A token is a bearer secret until used or expired. Pass it on stdin or in a file, never argv.
- The unverified discovery fetch is safe only because of the pin: a TLS interposer can serve
  the CA certificate but cannot complete the verified handshake that follows.
- For a non-default org whose CA did not sign the ingress's TLS certificate, the node needs
  `--ca-file` (on `enrol` or `init`) for the ingress's TLS CA; the pin still selects the node CA,
  written to `node-ca.crt` (and `init` sets `node_ca_file` to it).
- `enrol-server` installs `server.crt` before `server.key`: a crash between the two leaves
  `server.key.next`, and re-running finishes with the same key and certificate.
- A fleet whose dispatchers use `client_ssl_context(verify_hostname=False)` trusts every
  `serverAuth` certificate this CA signs as any worker. Server tokens extend the set of such
  certificates; mint them only for hosts you would issue `issue-server` for.
