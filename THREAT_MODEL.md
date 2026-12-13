# wardline threat model

What wardline defends against, what it assumes, and where the boundaries are. Each defense
links to the integration test that proves it in `crates/wardline-proxy/tests/integration.rs`.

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

Tests: `mcp_confused_deputy_rejected`, `mcp_tool_names_caveat_enforced_at_runtime`,
`mcp_list_skips_tool_names_caveat`.

### Capability escalation across delegation chains

*A delegatee mints itself a wider token than it received: broader paths, extra tools, weaker
caveats.*

- Attenuation is monotonic and verified at chain-verification time: ability subsumption, URI
  containment per scheme, and six narrowing caveat classes. Widening any dimension makes the
  chain invalid before execution.
- `tool_names` allowlists may only shrink; a leaf that widens `["a"]` to `["a","b"]` is
  rejected regardless of which tool is actually called.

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

Tests: `ssrf_blocks_private_and_loopback_targets`, `net_userinfo_smuggling_rejected`,
`net_post_private_ip_and_smuggling_rejected`, `net_post_happy_path_forwards_and_decodes`,
`read_bounded_enforces_ceiling` (ssrf unit test).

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
- Fail-closed watchdog: tokens with remaining TTL over 120s are rejected when the CRL sync
  watermark is stale. A broken revocation feed degrades availability, never confidentiality.

Tests: `revoke_endpoint_invalidates_leaf`, `unauthorized_revocation_rejected`,
`epoch_bump_invalidates_old_epoch_tokens`, `expired_token_and_bad_pop_rejected`,
`mcp_fail_closed_on_epoch_revocation_and_stale_crl`, `unauthorized_epoch_update_rejected`.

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

Tests: `receipts_are_proxy_signed_and_verifiable`, `end_to_end_invoke_receipt_car_ans104`,
CLI `verify-car` roundtrip in `crates/wardline-cli/tests/roundtrip.rs`.

## Known limitations

- `POST /revoke` without a proof bundle is accepted only from pinned root operators. Non-root
  issuers must present the full ancestry bundle.
- The CRL/epoch store is in-memory; a proxy restart reopens a window until the first sync.
  Deployments should re-post revocations and epoch watermarks at startup.
- `max_resp_kb` protects the proxy's memory, not the worker's: a worker that ignores the
  `truncated` flag can still misuse partial upstream data.
- `fs`/`git` enforcement is advisory against a fully malicious worker, as noted above. Real
  confinement for those needs OS-level isolation (seccomp, landlock, VMs); wardline is the
  authorization and provenance layer, not a sandbox.
