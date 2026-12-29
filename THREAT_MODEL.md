# wardline threat model

What wardline defends against, what it assumes, and where the boundaries are. Each defense
names the test that proves it. Most live in `crates/wardline-proxy/tests/integration.rs`; the
full gateway flow (`init` → `up` → MCP session → `audit export`) is
`crates/wardline-cli/tests/gateway_e2e.rs`.

## Adversary model

The adversary is a compromised or misaligned **worker agent** (or anything that can influence
its inputs: prompt injection, poisoned tool output, malicious upstream MCP server responses).
The worker holds valid delegated credentials for some tasks and tries to exceed them. The
adversary can:

- replay, reshape, or redirect any token it legitimately holds
- choose arbitrary tool-call parameters, URLs, and MCP upstream inputs
- attempt SSRF against loopback, link-local metadata endpoints, and internal networks
- try to widen capabilities when delegating to sub-agents
- tamper with local execution logs after the fact
- run a malicious or compromised MCP server that tries to reach back into the client
  (sampling, roots, elicitation) or returns oversized responses

The adversary does **not** control the proxy, the spooler, or the root operator keys.

## Trust assumptions

- `WARDLINE_ROOT_DIDS` is correct. Pinned roots are axiomatic trust anchors; a wrong or
  attacker-controlled DID here invalidates everything below it.
- The proxy operator key (`WARDLINE_PROXY_KEY_HEX`) and spooler key stay secret. Receipt
  integrity depends on them.
- Host clock is roughly correct. Expiry, PoP freshness (30s), epoch timestamps (60s skew), and
  the CRL watchdog all depend on wall time.
- The MCP upstream map (`WARDLINE_MCP_SERVERS`) is operator-controlled. The proxy deliberately
  does not resolve upstreams from caller input.
- `fs` and `git` capabilities are enforced **worker-side**: the proxy verifies the grant and
  its caveats at `/invoke` time, but the actual filesystem/git operation executes in the
  worker's own tooling. If the worker is fully malicious rather than just confused, it can
  ignore the boundary for operations that never transit the proxy. Network egress (`net://`)
  and MCP calls (`/mcp`) are different: execution happens *inside* the proxy, so enforcement
  there is non-bypassable through those endpoints.
- The CRL sync feed is a liveness dependency, not a confidentiality one: a stale feed fails
  closed, never open.

### Local gateway mode (`wardline init` / `wardline up`)

- **One machine, one user account.** The root, agent and proxy keys all live in
  `~/.wardline/keys` (mode 0600), and `wardline up` keeps the root key in memory so it can
  re-mint the agent UCAN on expiry, policy change or epoch bump. Anything running as the same
  OS user can read those keys. Local mode protects against a misbehaving *agent acting through
  its MCP client*, not against a compromised user account. To split those trust domains, run
  the gateway as a separate user, or keep the root key offline and mint with `wardline mint`.
- **The gateway binds what goes through it.** After `init`, the client config no longer
  contains the real server command or its env (both move to `wardline.toml`, mode 0600), so the
  MCP client can only reach the server through the gateway. An agent with general shell access
  could still launch the server binary itself. wardline is the authorization and provenance
  layer for MCP traffic, not a process sandbox.
- **The gateway listens on loopback only** (`127.0.0.1` by default). Exposing it on a network
  interface is out of scope for local mode.
- **Spawned servers are trusted code.** The proxy launches the commands listed in
  `[servers.*]`. A malicious entry in `wardline.toml` runs as the gateway's user, so treat
  that file like a shell script.

## Threats and defenses

### Confused-deputy MCP tool calls

*A token valid for `server-a`/`tool-a` is replayed against `server-b` or `tool-b`, or an MCP
upstream's response tricks the agent into calling tools it was never granted.*

- `mcp://<server-id>/<tool>` capabilities require exact server-id equality; tool paths are
  prefix-contained. Cross-server and cross-tool replay fails capability verification with 403.
- `tool_names` caveats are enforced at execution time against the concrete `params.name`, not
  just at delegation time.
- PoP binds the exact `mcp://<server>/<tool>` resource string into the signature, so a PoP
  minted for one tool cannot be transplanted to another.

- Discovery is least-privilege too: `tools/list` responses are filtered to tools the leaf token
  can actually call, so the model is never offered a tool the gateway will refuse.
- The stdio bridge exposes only `initialize`, `ping`, `tools/list` and `tools/call`. Resources,
  prompts and every other method get `-32601`. Server-initiated requests from a stdio upstream
  (sampling, roots, elicitation) are refused by the proxy and never relayed to the client.

Tests: `mcp_confused_deputy_rejected`, `mcp_tool_names_caveat_enforced_at_runtime`,
`mcp_list_skips_tool_names_caveat`, `gateway_end_to_end` (filtered discovery, out-of-scope call).

### Capability escalation across delegation chains

*A delegatee mints itself a wider token than it received: broader paths, extra tools, weaker
caveats.*

- Attenuation is monotonic and verified at chain-verification time: ability subsumption, URI
  containment per scheme, and six narrowing caveat classes. Widening any dimension makes the
  chain invalid before execution.
- `tool_names` allowlists may only shrink; a leaf that widens `["a"]` to `["a","b"]` is
  rejected regardless of which tool is actually called.
- An absent `tool_names` caveat leaves tool calls unrestricted; a present one is an allowlist,
  so `tool_names: []` allows no tool. A child cannot widen a restricted parent by delegating
  an empty list.

Tests: `tool_names_escalation_across_chain_rejected`, `traversal_and_capability_escalation_rejected`,
core attenuation unit tests in `crates/wardline-core/src/attenuation.rs`.

### SSRF, DNS rebinding, and URI smuggling

*The agent is induced to fetch `169.254.169.254`, loopback services, or internal hosts; or
smuggles a different host past string-matching validators (`net://http/example.com@evil.com/`).*

- One strict shared parser for `net://` in attenuation and egress: userinfo, query, fragment,
  empty hosts, and `..` are rejected before any URL is constructed; subsumption needs exact
  `(scheme, host, port)`.
- Egress resolves DNS once, classifies the address against a comprehensive private/reserved
  list (v4 and v6, including v4-mapped v6 and CGNAT), pins the resulting `SocketAddr` into the
  HTTP client so a re-resolution cannot redirect the connection, and disables redirects.
- Response bodies are read through a streaming byte ceiling (`max_resp_kb`), so a hostile or
  broken upstream cannot exhaust proxy memory.

- **MCP tool-argument guard** (`[egress] inspect_tool_args`, on by default). Before a
  `tools/call` is forwarded, every URL in its arguments is checked: whole strings, URLs embedded
  in free text, and nested values, for `http`, `https`, `ws`, `wss`, `ftp` and `gopher`. IP
  literals are classified after WHATWG normalization, so `http://2852039166/` and
  `http://0xa9fea9fe/` are caught as `169.254.169.254`. Hostnames are resolved and rejected if
  any address is non-public. More than 64 URLs in one call fails closed.
  *This guard is weaker than `net://` egress.* The MCP server opens its own connection later
  and resolves again, so a hostname that rebinds between the gateway's check and the server's
  fetch can slip through. IP literals and plainly internal hostnames are reliably blocked. For
  untrusted fetches, prefer routing egress through `net://` capabilities, which pin the socket.
  Per-server exceptions (`allow_arg_hosts`) match the URL's literal host and optional port
  after normalization, never its resolved address. Allowing `localhost:3000` therefore does not
  allow a public hostname that resolves to 127.0.0.1, or another port on localhost. An exception
  is an operator decision that the server may be pointed at that service by any prompt.
- Stdio upstream responses are read with a hard per-message byte ceiling (`max_resp_kb`) and a
  per-server timeout (`timeout_secs`, default 60s, max 3600s); an upstream that overflows, stalls
  or desynchronizes is killed and respawned.

Tests: `ssrf_blocks_private_and_loopback_targets`, `net_userinfo_smuggling_rejected`,
`net_post_private_ip_and_smuggling_rejected`, `net_post_happy_path_forwards_and_decodes`,
`read_bounded_enforces_ceiling`, `tool_arg_guard`, `tool_arg_guard_exceptions` and
`arg_host_parsing` (ssrf unit tests), `gateway_end_to_end` (metadata-endpoint call blocked
through a real MCP session) and `server_limits_and_uninit` (exceptions, timeouts, pool).

### Token theft, replay, and staleness

*A leaked token is replayed after the operator moved to revoke it, or long-TTL tokens outlive
the CRL feed that would invalidate them.*

- Proof-of-possession: the worker signs `(method, resource, body-hash, timestamp)` with its own
  key on every call; a stolen token without the worker key is useless, and a PoP older than
  30s is rejected.
- `aud` binding: the PoP signer must be the leaf token's audience.
- Revocation requires the issuer or a verified chain ancestor; unauthorized revocations are
  rejected. Epoch watermarks invalidate every token carrying an older `"epoch:<N>:<uuid>"` nonce
  in one signed `POST /epoch`.
- Revocation covers the whole chain: the leaf and every proof ancestor are checked, so revoking
  a root or intermediate token blocks all tokens delegated from it.
- Epoch checks are fail-closed on missing epochs: a token without a parseable epoch counts as
  epoch 0, and a delegated child may not drop or lower its parent's epoch.
- `/mcp` re-runs the revocation, epoch and sync-watchdog checks for the whole chain right before
  forwarding, after any wait for a stdio server slot. A revocation or epoch bump committed while
  a call is queued still denies it, with a deny receipt.
- Fail-closed watchdog: tokens with remaining TTL over 120s are rejected when the CRL sync
  watermark is stale. A broken revocation feed degrades availability, never confidentiality.

- Revocations and epoch watermarks are persisted (`crl.json` in local mode, `WARDLINE_CRL_FILE`
  for the standalone proxy) and merged monotonically on restart, so a restart never forgets a
  revocation. A remote CRL feed is accepted only for root-signed revocations and
  signature-verified epoch updates; the sync watermark advances only after a successful fetch.

Tests: `revoke_endpoint_invalidates_leaf`, `unauthorized_revocation_rejected`,
`epoch_bump_invalidates_old_epoch_tokens`, `expired_token_and_bad_pop_rejected`,
`mcp_fail_closed_on_epoch_revocation_and_stale_crl`, `unauthorized_epoch_update_rejected`,
`feed_applies_only_root_signed_entries` and `persist_and_reload` (crl unit tests).

### Log tampering and repudiation

*After the fact, the agent (or anyone with disk access) rewrites, reorders, or deletes records
of what it did.*

- Every receipt is ed25519-signed by the proxy operator key before leaving the proxy, chains to
  its predecessor via `prev_cid`, and the chain is content-addressed: block CIDs recompute over
  canonical sig-stripped bytes, so any mutation breaks either the hash link or the CID.
- The spooler verifies both signature and chain continuity at ingest, so forged or reordered
  receipts are rejected before they hit the archive.
- Finalized sessions are packaged as ANS-104 data items deep-hash-signed with the spool key,
  with the chain tip as the CAR header root. Anchoring to a public bundler moves the trust
  assumption from local disk to a permanent public ledger.

- Every decided `/mcp` request gets exactly one receipt, including an allowed `tools/list`.
- **Denials are evidence too.** Every rejected `/invoke` or `/mcp` request produces a signed
  receipt with `decision: "deny"` and the rejection `reason`, chained into the same session as
  the allows. A reviewer sees what was attempted, not only what succeeded. When the denial
  happened before proof-of-possession verified, `actor_did` is the *claimed* DID and is
  unauthenticated. The receipt attests "a request claiming X was refused", nothing more.
- `wardline audit export` re-verifies every row (CID, `prev_cid`, sequence, signature, expected
  gateway signer), flags failures per row, and exits non-zero if anything was tampered with.

Tests: `receipts_are_proxy_signed_and_verifiable`, `end_to_end_invoke_receipt_car_ans104`,
`denials_are_recorded_as_signed_receipts`, CLI `verify-car` roundtrip in
`crates/wardline-cli/tests/roundtrip.rs`, `gateway_end_to_end` (forged deny→allow rewrite
detected by `audit export`).

## Known limitations

- `POST /revoke` without a proof bundle is accepted only from pinned root operators. Non-root
  issuers must present the full ancestry bundle.
- The standalone `wardline-proxy` binary keeps CRL state in memory unless `WARDLINE_CRL_FILE`
  is set. `wardline up` always persists it.
- Denials are recorded for unauthenticated requests too, so a local process that can reach
  the loopback gateway can grow the spool. Disk quotas and rate limiting are not implemented.
- Remote MCP transports (`url`, `http`, `sse` entries) are not wrapped by `init`. The `/mcp`
  HTTP upstream speaks plain JSON-RPC POST without MCP session management.
- Each stdio server process handles one call at a time. `max_concurrency` runs up to 16
  processes per server; calls beyond that queue.
- `control_plane.policy_url` is reserved. The OSS gateway does not fetch remote policy.
- `max_resp_kb` protects the proxy's memory, not the worker's: a worker that ignores the
  `truncated` flag can still misuse partial upstream data.
- `fs`/`git` enforcement is advisory against a fully malicious worker, as noted above. Real
  confinement for those needs OS-level isolation (seccomp, landlock, VMs); wardline is the
  authorization and provenance layer, not a sandbox.
