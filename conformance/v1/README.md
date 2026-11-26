# Blastbox node protocol -- conformance vectors v1

Python (`src/blastbox/...`) is the reference; these files are generated from it by
`scripts/gen_conformance.py`. The Go pull-worker agent consumes the same files, so the JSON
shapes are a contract. **A change to a shape or value means a new directory `v2/`, never an
edit of `v1/`.**

| file | what it pins | reference function |
|---|---|---|
| `challenge.json` | challenge string + verdicts (`ok`, `expired`, `wrong_scope`, `foreign`, `malformed`); the expiry is Python `repr(float)` and is opaque | `node_auth.challenge_for`, `_check_challenge` |
| `signing_payload.json` | exact bytes a node signs | `node_auth.signing_payload` |
| `session_token.json` | `issue` (inputs -> token) and `verify` (token, time -> `ok`/`expired`/`forged`/`malformed`) | `issue_session`, `verify_session` |
| `receipt.json` | `issue` (inputs -> receipt) and `check` (-> `ok`/`refused`) | `claim_receipt`, `check_claim_receipt` |
| `canonical_json.json` | `{input, canonical_hex}` or `{input_repr, error: "float"}` | `attest_wire.canonical` |
| `renew_proof.json` | renewal proof of possession: `payload_cases` pin `renew_payload` bytes (`domain || 0x00 || node_id || 0x00 || sha256hex(utf8(csr_pem)) || 0x00 || decimal(issued_at)`); `python_signed` are P-256/SHA-256 DER base64 proofs (one tampered `"valid": false`); the Go agent appends `go_signed` | `node_renew.renew_payload`, `sign_renew_proof` |
| `ecdsa_cross.json` | P-256/SHA-256 DER signatures, base64. `python_signed` is written by Python; the Go agent appends `go_signed`. Every entry must verify unless it has `"valid": false` (absent means true; python_signed only), which is a tampered signature that must be rejected | `node_auth.sign_claim` |
| `node_certs/` | TEST CA, v1 (WireGuard key) and v2 (no key) node certs, and negatives; `cases.json` gives each verdict at the frozen `now` | `pki.node_identity`, `node_auth.admit_identity` |
| `sandbox/seatbelt/*.json` | `request` -> exact SBPL `profile` + `-D` `params` | `seatbelt.build_profile` |
| `sandbox/nsjail/*.json` | `request` -> exact `argv`, with `host_pins` for the host probes that were fixed | `NsjailSandbox._build_argv` |
| `claim_responses/*.json` | status + normalised body of the REAL `POST /v1/nodes/claim`, and the agent's `decision` (`run`, `idle`, `rehandshake`, `refused`, `release_unstarted`) | `register_node_claim_routes` (`claim`, `_run_block`) |
| `input_stream/*.json` | `GET .../input` as `{status, headers, body_hex, expected, max_input, verdict}`; verdicts `accept`, `abort_short`, `abort_long`, `abort_hash`, `abort_redirect` | the route, plus `judge_input` in the generator |
| `result_tars/<case>.tar` + `.json` | adversarial result tars (committed once, bytes pinned by SHA256SUMS) and the server's verdict `accepted`/`rejected` (202 / 422) | `node_results.vet_tar` + `_safe_extract_tar` (the `PUT .../result` route) |
| `result_tars/writer/*.json` | `{tree, tar_sha256}`: the exact tar the Go writer must produce for a file tree | `agent/internal/runner/tarw.go` semantics, built by `go_writer_tar` |
| `envelope_seal/*.json` | tree -> sealed artifacts (`sha256`/`bytes` recomputed from disk) or `refused` | `trust.validate_worker_output` |
| `transcripts/*.json` | ordered `[{req: {method, path, headers_present}, resp: {status}}]` for `happy`, `refused`, `lost_claim_409`, `session_expiry_mid_upload` | the real routes |
| `SHA256SUMS` | hash of every other file | |

Notes for consumers:

* `challenge.json`: the Python reference cannot tell a foreign MAC from a wrong scope (both are
  "not issued by this server for this scope"); the vector labels them by construction and an
  implementation may report either as a refusal. `minted_scope` is what the challenge was minted for.
* Times are explicit (`verify_at`, `now`) -- nothing here reads a clock.
* Certificate verdicts are evaluated at `node_certs/cases.json` `now`. Ten-year validity
  except the deliberately `expired` case.
* `canonical_json.json` inputs must be decoded with exact integers (Go: `json.Decoder.UseNumber`), or integers beyond 2^53 lose precision.
* `node_plus_client_auth_eku` (node EKU plus clientAuth) is refused: a node cert must never double as a transport cert.
* `node_plus_server_auth_eku`, `node_plus_any_eku` and `node_eku_not_critical` are refused too: the node EKU must be critical and alone among transport EKUs.
* `v2_with_wg` is accepted (v2 MAY carry a key, and it is validated); `v2_bad_wg` and `v1_without_wg` are refused.
* `session_token.json` entries all verify under the single `secret_hex`; a `forged` entry was minted under another secret.
* `rsa_key` verifies as an identity but its `admit` verdict is `refused` (EC keys only).

* Data-plane vectors (all produced by driving the real app, throwaway PKI, DEFAULT `Limits`, no `BLASTBOX_*` env):
  * `claim_responses`: random values are replaced by placeholders `<CLAIM_ID>` (`job.claim_id`), `<STARTED_AT>` (`job.started_at`) and `<RECEIPT>`; match on shape, never on those. `run.network` is the exit driver name (`none` unless the engine has a governed egress personality). The reference has no driver called `sinkhole`, so `release_network_sinkhole` is `"synthetic": true` (real body, `network` rewritten); the real non-`none` cases are `release_network_socks` and `release_network_inetsim`. The agent releases the job UNSTARTED whenever `run.network != "none"`. `idle` is 204 with `body: null`.
  * `job.net_setup_attempts` (integer) and `job.net_refused` (boolean) are additive v1 fields: the
    persisted pre-GO network budget a dispatcher node reads and writes back, like
    `materialise_attempts`. The server clamps them so they never decrease. An agent that runs no
    networked warm jobs may ignore them.
  * `input_stream`: `expected` is `run.input` (`bytes` may be null, then the stream's `content-length` is the length). Header names are lowercase. `abort_redirect` has a 307 and must never be followed.
  * `result_tars/*.tar` are committed once (a rebuild would change nothing today, but the bytes are the contract); `--check` replays every one through `vet_tar` + extraction and compares to its `.json`. Caps (member count, byte totals, 413 stream ceiling) depend on `Limits` and are not vectors.
  * `result_tars/writer`: USTAR, regular files only, paths sorted bytewise, mode 0644, uid/gid 0, empty uname/gname, mtime 0, no directory entries, 512-byte blocks plus the two-block end marker, and NO padding to a 10240-byte record (the Go writer does not pad; Python's tarfile does unless told otherwise). Go writes devmajor/devminor as `0000000\0`. The Go writer emits no PAX headers, so it REFUSES (fails the job) any tree with a non-ASCII path: a non-ASCII path is not representable in USTAR without PAX, and there is no writer vector for one. Server-side, `vet_tar` may still accept such names from other writers. In `tree`, `metadata.json` is UTF-8 text and every other value is hex.
  * `transcripts`: `lost_claim_409` is the status write (`POST /jobs/{id}` with `expect_status`) losing its compare-and-swap; a node that has lost its claim sees 403 on input/result. `session_expiry_mid_upload`: PUT 401, then challenge + session, then the same PUT 202.

Regenerate / check:

```text
python scripts/gen_conformance.py            # rewrite generated files + SHA256SUMS
python scripts/gen_conformance.py --check    # exit 1 on drift (CI)
python scripts/gen_conformance.py --regen-certs   # new test CA + certs (a Go agent's recorded cert verdicts go stale; go_signed is kept)
python scripts/gen_conformance.py --regen-signed  # new python_signed (drops go_signed)
```

`node_certs/**` and `python_signed` are committed once (random keys/serials, randomised ECDSA);
`--check` re-verifies them with the reference rather than regenerating them.
