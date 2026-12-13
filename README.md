<img src="assets/icon.svg" width="64" height="64" alt="">

# wardline

Cryptographic capability delegation, synchronous boundary enforcement, and immutable provenance
anchoring for autonomous AI agents.

wardline answers three questions about every tool call an agent makes:

1. **Was it allowed?** — DID/UCAN delegation chains with monotonic attenuation, signed CRL
   revocation, and epoch watermarks (`wardline-core`).
2. **Was it enforced?** — a synchronous HTTP/MCP proxy that verifies proof-of-possession, walks
   the chain, and pins egress traffic through an SSRF guard (`wardline-proxy`).
3. **Can you prove it happened?** — hash-linked execution receipts spooled into IPLD CARv1
   archives and packaged as signed Arweave ANS-104 data items (`wardline-spool`).

See [THREAT_MODEL.md](THREAT_MODEL.md) for what this defends against, the trust assumptions,
and where the enforcement boundaries end.

## Architecture

```
                        delegation chain (attenuating)
        root operator ──────────────► orchestrator ──────────────► worker agent
        (pinned DID)                    (did:key)                    (did:key)
                                                                             │
                                             POST /invoke                    │
                                             ucan + prf + pop ◄──────────────┘
                                                   │
                                           ┌───────▼────────┐
                                           │ wardline-proxy │   synchronous boundary
                                           │                │
                                           │ 1. PoP verify  │
                                           │ 2. chain+CRL   │
                                           │ 3. SSRF guard ─┼──► egress (pinned IP, no redirects)
                                           │ 4. sign receipt│
                                           └───────┬────────┘
                                                   │ NDJSON over TCP/UDS
                                           ┌───────▼────────┐
                                           │ wardline-spool │   asynchronous provenance
                                           │                │
                                           │  merkle chain  │
                                           │  CARv1 writer  ├──► ./spool/<session>.car
                                           │  ANS-104 sign  ├──► bundler (or dry-run file)
                                           └────────────────┘
```

Each receipt references the CID of the previous receipt in its session (`prev_cid`), forming an
immutable execution DAG. The session CAR is packaged into a signed ANS-104 data item tagged with
`Protocol: Wardline-Provenance-v1`, the root CID, operator DID, and step count.

## Capability URIs

| Scheme | Shape | Containment rule |
| --- | --- | --- |
| `fs` | `fs://workspace/<repo>/<subpath>` | child path must be a strict subpath; `..` rejected everywhere |
| `git` | `git://github.com/<owner>/<repo>` | exact repo match |
| `net` | `net://<proto>/<host>[:port]/<path-prefix>` | exact proto+host+port; child path within parent prefix |
| `mcp` | `mcp://<server-id>/<tool-or-prefix>` | exact server id; child tool within parent tool prefix |

Abilities: `*` covers everything, `<ns>/*` covers `<ns>/<action>`, exact matches cover exact matches.

Caveats (`nb`) narrow monotonically: allowlists (`allow_ext`, `allow_bins`, `tool_names`) shrink or
stay equal, denylists (`deny_glob`) grow or stay equal, numeric ceilings (`max_bytes`, `max_cpu_sec`,
`max_resp_kb`, `rate_per_min`) decrease or stay equal, `branch_prefix` extends, safety booleans
(`no_force`, `require_signed`, `block_private_ip`) never flip back to false, and unknown caveats
must be carried unchanged.

## Revocation and epochs

- A `SignedRevocation` is valid only when its issuer is the target token's issuer or a verified
  ancestor in the token's proof chain, and the signature verifies.
- `POST /epoch` bumps a root operator's `min_epoch` watermark; any token carrying
  `"nnc": "epoch:<N>:<uuid>"` with `N < min_epoch` is immediately invalid.
- Fail-closed watchdog: delegations with a remaining TTL over 120s are rejected when the CRL sync
  watermark is stale.

## Running

```sh
# terminal 1: provenance spooler
WARDLINE_SPOOL_DIR=./spool \
WARDLINE_SPOOL_LISTEN=127.0.0.1:7745 \
WARDLINE_SPOOL_KEY=<64-hex-char-ed25519-seed> \
cargo run -p wardline-spool

# terminal 2: enforcement proxy
WARDLINE_PORT=8080 \
WARDLINE_ROOT_DIDS=did:key:z6Mk... \
WARDLINE_OPERATOR_KEY=<64-hex-char-ed25519-seed> \
WARDLINE_SPOOL_ADDR=127.0.0.1:7745 \
cargo run -p wardline-proxy
```

### Environment variables

**wardline-proxy**

| Variable | Default | Purpose |
| --- | --- | --- |
| `WARDLINE_PORT` | `8080` | listen port |
| `WARDLINE_ROOT_DIDS` | — (required) | comma-separated pinned root operator `did:key`s |
| `WARDLINE_PROXY_KEY_HEX` | generated | hex ed25519 seed used to sign receipts (`WARDLINE_OPERATOR_KEY` accepted for compat) |
| `WARDLINE_SPOOL_ADDR` | `127.0.0.1:7745` | spooler TCP address |
| `WARDLINE_MCP_SERVERS` | — | comma-separated `server-id=upstream-url` pairs for `/mcp` forwarding |
| `WARDLINE_MCP_ALLOW_PRIVATE` | unset | `1` allows private/loopback MCP upstreams (dev/test only) |

**wardline-spool**

| Variable | Default | Purpose |
| --- | --- | --- |
| `WARDLINE_SPOOL_DIR` | `./spool` | where CAR files and dry-run ANS-104 items land |
| `WARDLINE_SPOOL_LISTEN` | `127.0.0.1:7745` | TCP listen address |
| `WARDLINE_SPOOL_UDS` | — | unix domain socket path (takes precedence over TCP) |
| `WARDLINE_SPOOL_KEY` | generated | hex ed25519 seed for ANS-104 signing |
| `WARDLINE_BUNDLER_URL` | — (dry-run) | bundler endpoint; unset writes `.ans104` files locally |
| `WARDLINE_TRUSTED_PROXY_DIDS` | — (accept all valid) | comma-separated proxy DIDs whose receipt signatures are accepted |

### Endpoints

- `POST /invoke` — `{ ucan_token, prf_tokens, pop_signature, pop_timestamp, worker_did, capability: {with, can}, params, session_id? }`
  - `net/get` and `net/post` are executed through the SSRF guard: `params.path`, `params.port`,
    `params.headers` (allowlisted: `content-type`, `accept`, `authorization`, `user-agent`,
    `x-*`), and `params.body` / `params.body_b64` are forwarded; responses return `status`,
    `body` (utf8) or `body_b64`, `body_sha256`, `body_len`, `truncated`, `pinned_addr`.
- `POST /mcp` — MCP JSON-RPC gateway: `{ auth: {ucan_token, prf_tokens, pop_signature, pop_timestamp, worker_did, session_id?}, server, rpc }`
  where `rpc` is a `tools/list` or `tools/call` request. PoP signs the canonical rpc bytes against
  `mcp://<server>/<tool>`; the chain, CRL/epoch watermarks and `tool_names` caveats are verified
  before the request is forwarded to the operator-pinned upstream. Every `tools/call` emits a
  signed hash-linked receipt.
- `POST /revoke` — `{ revocation, target_token, prf_tokens }`
- `POST /epoch` — `{ did, epoch, ts, sig }` (signed by the operator DID)
- `GET /health` — CRL sync freshness, epoch watermarks, spooler connectivity

## CLI: `wardline`

```sh
# generate a keypair (prints did + hex seed, or writes json with --out)
wardline keygen --out operator.key.json

# mint a signed ucan (cid printed to stderr)
wardline mint \
  --iss-key operator.key.json \
  --aud did:key:z6MkWorker... \
  --with fs://workspace/myrepo/src/ \
  --can fs/read \
  --nb '{"allow_ext":["rs"],"max_bytes":65536}' \
  --ttl 3600 \
  --epoch 14

# revoke a token by cid (root operators can revoke without a proof bundle)
wardline revoke --proxy http://127.0.0.1:8080 \
  --iss-key operator.key.json \
  --cid bafyrei... --reason "key compromise"

# bump an epoch watermark
wardline bump-epoch --proxy http://127.0.0.1:8080 \
  --iss-key operator.key.json \
  --target-did did:key:z6MkOperator... --min-epoch 15

# verify a provenance car: hash links, receipt signatures, and the ans-104 bundle
wardline verify-car spool/<session>.car --ans104 spool/<session>.ans104 --proxy-did did:key:z6MkProxy...
```

`--iss-key` accepts a raw 64-char hex seed, a file containing raw hex, or a `keygen --out` json file.

### MCP quickstart

With a proxy running (`WARDLINE_MCP_SERVERS=server-a=https://mcp.example.com/rpc`) and a token
minted for the worker:

```sh
# mint a server-wide grant narrowed to one tool
wardline mint   --iss-key operator.key.json   --aud did:key:z6MkWorker...   --with mcp://server-a/   --can 'mcp/*'   --nb '{"tool_names":["issues"]}'   --ttl 3600 > ucan.json

# one-shot call: pop signing, chain assembly and posting are handled for you
wardline mcp-call   --proxy http://127.0.0.1:8080   --worker-key worker.key.json   --ucan ucan.json   --server server-a   --method tools/call   --tool issues   --args '{"state":"open"}'

# or bridge a local stdio MCP client through the gateway:
# newline-delimited json-rpc on stdin, signed and forwarded, responses on stdout
wardline mcp-stdio   --proxy http://127.0.0.1:8080   --worker-key worker.key.json   --ucan ucan.json   --server server-a
```

`--ucan` and `--prf` accept inline JSON or a file path. `mcp-stdio` answers proxy rejections
with JSON-RPC `-32000` errors bound to the request id, so clients see ordinary tool errors
instead of a dead bridge.

## Hardening notes

- UCAN signing and CID computation use recursive canonical JSON (keys sorted at every depth),
  so nested caveats and facts cannot produce divergent signatures or CIDs.
- `net://` URIs are parsed by one strict shared parser in both attenuation verification and the
  SSRF guard: userinfo (`host@evil.com`), query strings, fragments, empty hosts, and `..`
  segments are rejected, and subsumption requires exact `(scheme, host, port)` equality.
- `POST /epoch` requires a `SignedEpochUpdate` (`iss`, `target_did`, `min_epoch`, `ts`, `sig`):
  the signature must verify against `iss`, `iss` must be the target DID or a pinned root, the
  timestamp must be within 60s skew, and monotonic downgrades are rejected.
- Runtime caveats are enforced at invocation time: `allow_ext`/`deny_glob`/`max_bytes` for `fs`,
  `branch_prefix`/`no_force`/`require_signed` for `git`, and `max_resp_kb` as a hard streaming
  byte ceiling for egress responses.
- Receipts are signed by the proxy operator key (DID in `signer_did`) and chain-linked; the
  spooler verifies signatures (optionally restricted to `WARDLINE_TRUSTED_PROXY_DIDS`) and
  `prev_cid` continuity, appending blocks to the session CAR in O(1). At finalization the CAR is
  rewritten once with the chain tip as the header root and packaged into the ANS-104 bundle.

## Development

```sh
cargo test --workspace
cargo clippy --workspace -- -D warnings
```

Binary encodings (CIDv1/multihash/base32, CARv1 varint framing + dag-cbor header, ANS-104
serialization, avro tags, SHA-384 deep hash) are implemented self-contained in the workspace for
determinism and auditability rather than pulled from external codec crates.
