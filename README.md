<img src="assets/icon.svg" width="64" height="64" alt="">

# wardline

**A drop-in security gateway for MCP servers: SSRF protection, UCAN capability scoping and
tamper-evident audit logs, wrapped around the servers you already use in under a minute.**

`wardline init` finds your Claude Code, Claude Desktop, Cursor or `mcp.json` config. It wraps each
stdio MCP server so every tool call goes through a local gateway. The gateway checks the call
against a signed, least-privilege delegation, blocks attempts to reach internal and cloud-metadata
addresses, and writes a signed, hash-linked receipt of each allow **and** deny that you can export
for a security review.

## 60-second quickstart

```sh
# 1. install one binary, `wardline`: a release archive (Linux/macOS, x86_64/arm64) from
#    https://github.com/beardthelion/wardline/releases, or build it (add `--tag v0.2.2` to pin)
cargo install --git https://github.com/beardthelion/wardline wardline-cli --locked

# 2. wrap your MCP servers (auto-detects configs; backs each one up to *.bak first)
wardline init --dry-run          # optional: show the exact diff, write nothing
wardline init --non-interactive

# 3. run the gateway, then check it
wardline up &
wardline doctor

# 4. restart your MCP client. Tool calls now go through wardline.
wardline audit export --format csv

# undo: put the original server entries back (keys and wardline.toml are kept)
wardline uninit --dry-run
wardline uninit --non-interactive
```

For agents and CI, add `--json` to any command for machine-readable stdout. See [`llms.txt`](llms.txt)
for the full schema reference.

### Try it without touching your real config

The built-in `demo-server` is a harmless MCP server with `echo`, `fetch` (no network access), a
pretend-destructive `delete_repo` tool, and `sleep` (for trying timeouts):

```sh
mkdir wardline-demo && cd wardline-demo
echo '{"mcpServers":{"demo":{"command":"wardline","args":["demo-server"]}}}' > mcp.json

wardline init --non-interactive --config mcp.json --home ./wl --allow-tools demo=echo,fetch
wardline up --home ./wl &

wardline mcp-call --home ./wl --server demo --method tools/call --tool echo --args '{"text":"hi"}'          # allowed
wardline mcp-call --home ./wl --server demo --method tools/call --tool delete_repo --args '{"repo":"prod"}' # 403: not granted
wardline mcp-call --home ./wl --server demo --method tools/call --tool fetch \
  --args '{"url":"http://169.254.169.254/latest/meta-data/"}'                                                # 403: SSRF blocked

wardline audit export --home ./wl --format csv   # one allow, two denies, all signature-verified
```

`mcp.json` now points `demo` at `wardline mcp-stdio --home ./wl --server demo`. Run that command and
send newline-delimited JSON-RPC to drive it exactly as an MCP client would.

## What wardline blocks

| Threat | What happens |
| --- | --- |
| Agent calls a tool it was never granted (prompt injection, confused deputy) | `tools/call` rejected unless the tool is in the server's allowlist; `tools/list` only shows callable tools |
| Tool arguments aim at `169.254.169.254`, `localhost`, RFC1918, CGNAT, link-local, or obfuscated forms (`http://2852039166/`) | call rejected before it reaches the MCP server |
| `net://` egress to internal hosts, DNS rebinding, redirect tricks, `user@host` smuggling | strict URI parser, DNS resolved once and the socket pinned, redirects off, response size capped |
| Agent widens its own permissions when delegating to a sub-agent | UCAN attenuation is monotonic: the chain is invalid before anything runs |
| Stolen token replayed elsewhere | per-call proof-of-possession by the agent key; `aud` binding; 30s freshness |
| Revoked or stale credentials | signed revocations and epoch bumps persist across restarts; long-lived tokens fail closed when a remote CRL feed goes stale |
| Logs edited after the fact | every allow/deny is signed by the gateway, hash-chained, and content-addressed; `audit export` re-verifies every row |
| MCP server tries to use resources, prompts or sampling on the client | only `initialize`, `ping`, `tools/list` and `tools/call` pass through |

Trust assumptions and limits are in [THREAT_MODEL.md](THREAT_MODEL.md). One to know up front: wardline
controls what reaches the MCP server. It does not sandbox what the server process itself can do.

### Practical limits in v0.2

- **Only stdio servers are wrapped.** Remote `url`/`http`/`sse` entries are left as they are and
  reported as `skipped`.
- **Tools that legitimately take local URLs need an exception.** Browser automation driving
  `http://localhost:3000`, for example, is blocked by the tool-argument SSRF check until you add
  `allow_arg_hosts = ["localhost:3000"]` (or `inspect_tool_args = false`) to that server's
  `[servers.<id>]` section. Exceptions match the URL's literal host, never what it resolves to.
- **60 seconds per call and one process per server, by default.** Raise `timeout_secs` (up to
  3600) for long-running tools. `max_concurrency` (up to 16) runs that many server processes in
  parallel. Each is a separate process, so servers that keep per-process state may see calls
  spread across instances.
- **Run `wardline init` from an installed binary.** Rewritten entries point at the `wardline`
  binary that ran `init`. `init` warns when that is a `target/debug` build. Re-running `init` from
  an installed binary (or with `--wardline-bin PATH`) re-points existing entries.

## How it works

```
 MCP client (Claude Code / Desktop / Cursor)
      │  stdio JSON-RPC (rewritten config entry)
      ▼
 wardline mcp-stdio ── signs each call with the agent key (PoP) + attaches the agent UCAN
      │  HTTP POST /mcp (loopback)
      ▼
 ┌──────────── wardline up ─────────────────────────────────────────────┐
 │ wardline-proxy                                                       │
 │   1. PoP + aud binding        4. tool_names allowlist                │
 │   2. UCAN chain to root DID   5. tool-argument SSRF guard            │
 │   3. CRL / epoch / watchdog   6. forward → spawned MCP server ───────┼──► real server (stdio)
 │   signed receipt (allow | deny) ──► wardline-spool ──► <home>/spool/<session>.car
 └──────────────────────────────────────────────────────────────────────┘
```

`init` creates three Ed25519 identities in `~/.wardline/keys`. The **root** key signs delegations,
revocations and epoch bumps. The **agent** subkey signs each call. The **proxy** key signs receipts.
`init` then mints a root→agent UCAN whose capabilities come from `wardline.toml`. The real server
commands (and their env) move from the client config into `wardline.toml`, so the client can only
reach them through the gateway.

## CLI reference

Global flag: `--json`. Every command then prints one JSON document on stdout. Errors look like
`{"ok":false,"error":...}`; exit code 1 means the command failed, 2 means bad arguments.

| Command | What it does |
| --- | --- |
| `wardline init [--config P]... [--home D] [--server N]... [--allow-tools S=T,T]... [--non-interactive] [--dry-run] [--listen A] [--spool-listen A] [--ttl S] [--wardline-bin P]` | Detect configs, create keys + policy, mint the agent UCAN, wrap stdio servers. Idempotent. Without `--non-interactive` on a TTY it shows the plan and asks first. |
| `wardline uninit [--config P]... [--home D] [--server N]... [--non-interactive] [--dry-run]` | Restore wrapped entries to their original command, args, env and cwd (from `wardline.toml`), keeping other edits made to the client config since `init`. Backs up first. Finds configs by auto-detection plus each server's recorded `source`. |
| `wardline up [--home D]` | Run proxy + spooler. Re-mints the agent UCAN when policy, expiry or epoch require it; persists revocations to `crl.json`. |
| `wardline doctor [--home D]` | Check config, key file modes, UCAN chain/expiry/epoch, policy sync, proxy health, SSRF guard, CRL watchdog, spool, and each server's command and settings. Exits 1 on any failure. |
| `wardline audit export [--format json\|jsonl\|csv] [--since T] [--session S] [--decision allow\|deny] [--output F] [--spool-dir D]` | Verified provenance report. `--since` takes unix seconds, `YYYY-MM-DD` or RFC 3339. Exits 1 if any record fails verification. |
| `wardline mcp-stdio --home D --server ID` | Stdio bridge used by rewritten client entries. Handles the MCP lifecycle locally and refuses non-tool methods with `-32601`. |
| `wardline mcp-call --home D --server ID --method tools/list\|tools/call [--tool T] [--args JSON]` | One-shot signed call. |
| `wardline demo-server` | Built-in side-effect-free MCP server for demos and tests. |
| `wardline keygen \| mint \| revoke \| bump-epoch \| verify-car` | Low-level tooling (see below). |

`mcp-stdio` and `mcp-call` also accept explicit `--proxy --worker-key --ucan [--prf ...]` instead of `--home`.

### Detected config locations

| Client | Path | Scopes wrapped |
| --- | --- | --- |
| Claude Code | `~/.claude.json` | top-level `mcpServers` and `projects["<cwd>"].mcpServers` |
| Claude Code (project) | `./.mcp.json` | `mcpServers` (commands run from the project dir) |
| Claude Desktop | macOS `~/Library/Application Support/Claude/claude_desktop_config.json`, Linux `~/.config/Claude/…`, Windows `%APPDATA%\Claude\…` | `mcpServers` |
| Cursor | `~/.cursor/mcp.json`, `./.cursor/mcp.json` | `mcpServers` |
| Generic | `./mcp.json`, or anything passed with `--config` | `mcpServers` |

Only stdio entries (`command` + `args`) are wrapped. Remote `url`/`http`/`sse` entries are left
untouched and reported as `skipped`. `${VAR}` and `${VAR:-default}` in commands, args and env are
expanded when the gateway spawns the server.

### `wardline.toml`

`init` writes a commented file. The main knobs:

```toml
[proxy]
listen = "127.0.0.1:8787"          # loopback only
max_resp_kb = 256

[egress]
inspect_tool_args = true           # SSRF scan of MCP tool arguments; net:// egress is ALWAYS guarded

[control_plane]                    # local-only by default: hosted control planes plug in here
crl_sync_url = ""                  # signed CRL feed: {"revocations":[...],"epochs":[...]}
policy_url = ""                    # reserved for remote policy distribution
api_key_env = "WARDLINE_CONTROL_PLANE_TOKEN"
sync_interval_secs = 30

[[policy.capabilities]]            # default: read-only workspace, secrets denied
with = "fs://workspace/<repo>/"
can = "fs/read"
nb = { deny_glob = ["**/.env*", "**/secrets/**", "**/*.pem", "**/*.key", "**/id_rsa*", "**/.ssh/**", "**/.aws/**"], max_bytes = 1048576 }

[servers.github]                   # imported from your client config by init
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]
env = { GITHUB_TOKEN = "..." }     # moved here from the client config (file is 0600)
tools = ["search_issues", "get_issue"]   # ["*"] = every tool

[servers.browser]                  # optional per-server settings
command = "npx"
args = ["-y", "some-browser-mcp"]
tools = ["*"]
timeout_secs = 300                 # default 60, max 3600
max_concurrency = 2                # parallel server processes; default 1, max 16
allow_arg_hosts = ["localhost:3000", "127.0.0.1"]  # exact host[:port] the tool args may target
# inspect_tool_args = false        # or turn the argument guard off for this server only
```

`doctor` and `up` reject malformed settings. `GET /health` reports the guard, exceptions, timeout
and pool size in force for each server under `mcp_server_details`.

When `crl_sync_url` is set, `up` polls the feed and applies only root-signed revocations and
verified epoch updates. The sync watermark advances only after a successful fetch, so an
unreachable control plane trips the fail-closed watchdog. Leave it empty to stay fully local.

### Audit export

`json` output follows schema `wardline.audit.v1`: `summary` holds `records`, `allow`, `deny`,
`sessions`, `verified` and `tampered`. Each record carries `time`, `agent_did`, `capability`
(`with`/`can`), `resource`, `decision`, `reason`, `auth_ucan_cid`, input/output SHA-256,
`receipt_cid`, `prev_cid`, `signer_did`, `car_file`, `car_sha256` and a per-row `verified` flag
with `verify_errors`. Every row is re-verified on export: CID recomputation, `prev_cid` links,
sequence continuity, Ed25519 signature, and signer equal to this gateway's proxy key.

## Architecture (library crates)

wardline is a Cargo workspace:

- `wardline-core`: DID/UCAN delegation with monotonic attenuation, signed CRL revocation and epoch
  watermarks, proof-of-possession, and the shared signed `ToolReceipt`.
- `wardline-proxy`: the synchronous enforcement point (`/invoke`, `/mcp`, `/revoke`, `/epoch`,
  `/health`), stdio and HTTP MCP upstreams, SSRF guard, CRL persistence and control-plane sync.
- `wardline-spool`: hash-linked receipts spooled into IPLD CARv1 archives and packaged as signed
  Arweave ANS-104 data items.
- `wardline-cli`: the `wardline` binary.

```
        root operator ──────────────► orchestrator ──────────────► worker agent
        (pinned DID)     delegation chain (attenuating)              (did:key)
                                                                         │
                                       POST /invoke | /mcp               │
                                       ucan + prf + pop ◄────────────────┘
                                               │
                                       ┌───────▼────────┐
                                       │ wardline-proxy │──► egress (pinned IP, no redirects)
                                       │                │──► MCP upstream (stdio / http)
                                       └───────┬────────┘
                                               │ signed receipts (NDJSON)
                                       ┌───────▼────────┐
                                       │ wardline-spool │──► <session>.car ──► ANS-104 bundler
                                       └────────────────┘
```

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
  `"nnc": "epoch:<N>:<uuid>"` with `N < min_epoch` is immediately invalid. A token without a
  parseable epoch counts as epoch 0. A delegated child may not drop or lower its parent's epoch.
- Revoking a token's CID also blocks every descendant delegated from it: the leaf and each of
  its proof ancestors are checked.
- Revocation and epoch checks run again right before a `/mcp` request is forwarded, after any
  wait for a stdio server slot, so a revocation committed while a call is queued still stops it.
- Fail-closed watchdog: delegations with a remaining TTL over 120s are rejected when the CRL sync
  watermark is stale.
- Revocations and epoch watermarks persist across restarts: `wardline up` keeps them in
  `<home>/crl.json`, and the standalone proxy does the same when `WARDLINE_CRL_FILE` is set.

## Low-level usage

Everything above is built from these pieces, which can be run and scripted on their own.

### Running the proxy and spool separately

```sh
# terminal 1: provenance spooler
WARDLINE_SPOOL_DIR=./spool \
WARDLINE_SPOOL_LISTEN=127.0.0.1:7745 \
WARDLINE_SPOOL_KEY=<64-hex-char-ed25519-seed> \
cargo run -p wardline-spool

# terminal 2: enforcement proxy
WARDLINE_PORT=8080 \
WARDLINE_ROOT_DIDS=did:key:z6Mk... \
WARDLINE_PROXY_KEY_HEX=<64-hex-char-ed25519-seed> \
WARDLINE_SPOOL_ADDR=127.0.0.1:7745 \
WARDLINE_CRL_FILE=./crl.json \
cargo run -p wardline-proxy
```

#### Environment variables

**wardline-proxy**

| Variable | Default | Purpose |
| --- | --- | --- |
| `WARDLINE_PORT` | `8080` | listen port |
| `WARDLINE_ROOT_DIDS` | — (required) | comma-separated pinned root operator `did:key`s |
| `WARDLINE_PROXY_KEY_HEX` | generated | hex ed25519 seed used to sign receipts (`WARDLINE_OPERATOR_KEY` accepted for compat) |
| `WARDLINE_SPOOL_ADDR` | `127.0.0.1:7745` | spooler TCP address |
| `WARDLINE_MCP_SERVERS` | — | comma-separated `server-id=upstream-url` pairs for `/mcp` forwarding |
| `WARDLINE_MCP_ALLOW_PRIVATE` | unset | `1` allows private/loopback MCP upstreams (dev/test only) |
| `WARDLINE_CRL_FILE` | — (memory only) | persist revocations + epoch watermarks to this JSON file and reload them at startup |
| `WARDLINE_CRL_SYNC_URL` | — (local) | poll a signed CRL feed `{"revocations":[...],"epochs":[...]}`; the watchdog fails closed while it is unreachable |
| `WARDLINE_CONTROL_PLANE_TOKEN` | — | bearer token sent to the CRL feed |

**wardline-spool**

| Variable | Default | Purpose |
| --- | --- | --- |
| `WARDLINE_SPOOL_DIR` | `./spool` | where CAR files and dry-run ANS-104 items land |
| `WARDLINE_SPOOL_LISTEN` | `127.0.0.1:7745` | TCP listen address |
| `WARDLINE_SPOOL_UDS` | — | unix domain socket path (takes precedence over TCP) |
| `WARDLINE_SPOOL_KEY` | generated | hex ed25519 seed for ANS-104 signing |
| `WARDLINE_BUNDLER_URL` | — (dry-run) | bundler endpoint; unset writes `.ans104` files locally |
| `WARDLINE_TRUSTED_PROXY_DIDS` | — (accept all valid) | comma-separated proxy DIDs whose receipt signatures are accepted |

#### Proxy HTTP endpoints

- `POST /invoke` — `{ ucan_token, prf_tokens, pop_signature, pop_timestamp, worker_did, capability: {with, can}, params, session_id? }`
  - `net/get` and `net/post` are executed through the SSRF guard: `params.path`,
    `params.headers` (allowlisted: `content-type`, `accept`, `authorization`, `user-agent`,
    `x-*`), and `params.body` / `params.body_b64` are forwarded. The target port comes from the
    capability URI (`net://https/host:8443/`), never from params. Responses return `status`,
    `body` (utf8) or `body_b64`, `body_sha256`, `body_len`, `truncated`, `pinned_addr`.
- `POST /mcp` — MCP JSON-RPC gateway: `{ auth: {ucan_token, prf_tokens, pop_signature, pop_timestamp, worker_did, session_id?}, server, rpc }`
  where `rpc` is a `tools/list` or `tools/call` request. PoP signs the canonical rpc bytes against
  `mcp://<server>/<tool>`; the chain, CRL/epoch watermarks and `tool_names` caveats are verified
  before the request is forwarded to the operator-pinned upstream (HTTP, or a stdio server the
  proxy spawns). `tools/call` arguments are scanned for non-public URLs, and `tools/list` results
  are filtered to callable tools. Every `tools/call` and every denial emits a signed hash-linked
  receipt with a `decision` (`allow`/`deny`) and `reason`.
- `POST /revoke` — `{ revocation, target_token?, prf_tokens? }`. Without the token and its proof
  bundle, only revocations signed by a pinned root are accepted.
- `POST /epoch` — `{ iss, target_did, min_epoch, ts, sig }` (a `SignedEpochUpdate`; `iss` must be
  the target DID or a pinned root)
- `GET /health` — CRL sync freshness and source, epoch watermarks, spooler connectivity, version,
  `egress_block_private`, `mcp_arg_guard`, and configured MCP server ids

### Low-level capability tooling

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
cargo clippy --workspace --all-targets -- -D warnings
```

Binary encodings (CIDv1/multihash/base32, CARv1 varint framing + dag-cbor header, ANS-104
serialization, avro tags, SHA-384 deep hash) are implemented self-contained in the workspace for
determinism and auditability rather than pulled from external codec crates.
