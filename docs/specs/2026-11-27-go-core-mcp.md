# Go Sliver MCP 83-Tool Specification

## Goal

Build a Go MCP server for an authorized Sliver 1.7.9 teamserver. It must expose the reference project's 82 legacy tools plus `sliver_execute_bof` through both stdio and authenticated Streamable HTTP `/mcp`, with GitHub Actions CI and tagged releases.

## Tool boundary

Implement the 82 tools registered by the reference repository's root `server.py`, plus the native `sliver_execute_bof` addition. Do not implement the nine tools added only by `sliver_mcp/server.py`: ATT&CK coverage, multi-session orchestration, reporting, smart AD/network playbooks, or next-action recommendation. Keep one resource, `sliver://sessions`, returning live JSON session inventory.

### Connection, listeners, and help — 9

`sliver_status`, `sliver_reconnect`, `sliver_help`, `sliver_jobs`, `sliver_start_https_listener`, `sliver_start_http_listener`, `sliver_start_dns_listener`, `sliver_stop_job`, `sliver_operators`.

### Sessions and beacons — 7

`sliver_sessions`, `sliver_session_info`, `sliver_beacons`, `sliver_kill_session`, `sliver_kill_beacon`, `sliver_rename_session`, `sliver_rename_beacon`.

### Implant generation — 3

`sliver_generate`, `sliver_regenerate_implant`, `sliver_implant_builds`.

### Execution and token operations — 13

`sliver_execute`, `sliver_execute_assembly`, `sliver_execute_shellcode`, `sliver_sideload`, `sliver_execute_bof`, `sliver_get_system`, `sliver_make_token`, `sliver_run_as`, `sliver_impersonate`, `sliver_revert_to_self`, `sliver_migrate`, `sliver_terminate_process`, `sliver_process_dump`.

### Filesystem — 8

`sliver_ls`, `sliver_cd`, `sliver_pwd`, `sliver_upload`, `sliver_download`, `sliver_rm`, `sliver_mkdir`, `sliver_screenshot`.

### Process and network inventory — 3

`sliver_ps`, `sliver_netstat`, `sliver_ifconfig`.

### Registry, services, and environment — 8

`sliver_registry_read`, `sliver_registry_write`, `sliver_registry_create_key`, `sliver_start_service`, `sliver_stop_service`, `sliver_remove_service`, `sliver_get_env`, `sliver_set_env`.

### Evasion — 4

`sliver_encrypt_shellcode`, `sliver_build_loaders`, `sliver_evasion_pipeline`, `sliver_preflight_defender`.

### Post-exploitation and OPSEC — 4

`sliver_discovery`, `sliver_lateral_check`, `sliver_collect_evidence`, `sliver_opsec_check`.

### Pivoting — 5

`sliver_socks_start`, `sliver_socks_stop`, `sliver_portfwd_add`, `sliver_portfwd_list`, `sliver_portfwd_rm`.

### Engagement state — 11

`sliver_state_add_target`, `sliver_state_targets`, `sliver_state_auto_discover`, `sliver_state_add_cred`, `sliver_state_creds`, `sliver_state_add_finding`, `sliver_state_findings`, `sliver_state_log_access`, `sliver_state_summary`, `sliver_state_export`, `sliver_state_add_pivot`.

### Cleanup — 2

`sliver_cleanup_target`, `sliver_full_cleanup`.

### C2 websites — 2

`sliver_website_add`, `sliver_websites`.

### Basic playbooks — 4

`sliver_playbook_initial_recon`, `sliver_playbook_privesc_check`, `sliver_playbook_cred_harvest`, `sliver_playbook_persist_check`.

Total: 82 legacy tools plus `sliver_execute_bof`, for 83 tools. Tool names and argument meanings follow the reference project; output must be semantically equivalent rather than byte-for-byte identical. Failures return MCP tool results with `isError=true` and must not be hidden as successful empty responses.

## Architecture and dependencies

- Module `github.com/Ch1ngg/sliver-mcp`, Go 1.27.3.
- Pin `github.com/bishopfox/sliver v1.7.9` and `github.com/modelcontextprotocol/go-sdk v1.8.0`.
- Use `assets.ReadConfig`, `transport.MTLSConnect`, and `transport.CloseGRPCConnection`; disable WireGuard wrapping for the supplied direct-mTLS profile.
- A concurrency-safe client exposes `Do(ctx, func(ctx, rpcpb.SliverRPCClient) error) error`, `Reconnect`, and `Close`. `Do` lazily connects and holds a read lock for each complete RPC; reconnect holds the write lock. One client is shared by all MCP sessions.
- Use generated Sliver v1.7.9 protobuf requests, including `Generate`; do not copy the Python project's raw-wire protobuf workaround.
- Use `database/sql` with pure-Go `modernc.org/sqlite` for engagement state. The schema covers targets, credentials, access log, findings, and pivot paths. Create the DB with mode 0600 and document that secrets are stored unencrypted, matching actual reference behavior.
- Keep static OPSEC and cleanup data in editable JSON embedded in the binary. Use a server-local work directory for downloads, screenshots, dumps, evidence, implants, and evasion artifacts. Evidence defaults to `WorkDir/evidence/<session-id-prefix>`. Artifact writes must remain inside the resolved WorkDir and reject symlink escapes/final symlinks.
- Implement SOCKS5 and port forwarding with generated Sliver streams and locally owned listener IDs. SOCKS defaults to `127.0.0.1:1081`; responses return actual local IDs/bind addresses, not fabricated tunnel IDs. Reconnect and shutdown close the old pivot generation.
- Implement AES-256-CBC shellcode encryption directly in Go with random per-build keys and PKCS#7 padding. Store raw padded ciphertext in `payload.enc` and the matching key/IV in `crypto_keys.nim`. Supply actual Nim loader templates and a build runner; missing Nim or a failed compiler is an explicit tool error. Loader generation is not a claim of tested Defender evasion. `sliver_preflight_defender` invokes local Windows `MpCmdRun.exe`; only rc 0 is CLEAN, rc 2 is DETECTED, and other failures are errors. No registered tool may be a placeholder or return fabricated success.

## CLI, transports, and security

```sh
sliver-mcp --transport stdio --config /path/to/gui.cfg
sliver-mcp --transport http --config /path/to/gui.cfg --listen 127.0.0.1:8080
```

- Default transport is stdio. `--config` or `SLIVER_CONFIG` is required.
- Environment: `SLIVER_CONFIG`, `SLIVER_MCP_LISTEN`, `SLIVER_MCP_TOKEN`, `SLIVER_STATE_DB`, `SLIVER_WORK_DIR`, and `SLIVER_OPSEC_MODE` (`warn` by default, with `block` and `silent` matching the reference). OPSEC process-enumeration transport or embedded-response failures are tool errors (fail closed). Defaults are `~/.sliver-mcp/engagement_state.db` and `~/.sliver-mcp/work`, created with private permissions.
- stdio stdout is reserved for MCP frames; diagnostics go to stderr.
- HTTP serves only `/mcp` using Streamable HTTP, with 30-minute MCP sessions and graceful shutdown. `/sse` and other paths return 404. SDK localhost/DNS-rebinding protection remains enabled and cross-origin protection rejects untrusted Origins. Shutdown closes MCP sessions before the backend.
- HTTP always requires `SLIVER_MCP_TOKEN`/`--token`; if omitted, generate 32 random bytes and print the hex token once to stderr. Accept raw and `Bearer` Authorization forms on every GET/POST/DELETE, compare SHA-256 digests in constant time, and reject unauthorized requests with 401.
- Default listen address is `127.0.0.1:8080`; reverse-proxy TLS is required for non-loopback deployment.
- Local file arguments refer to the MCP server host, not the MCP client. Downloads are written with mode 0600.
- Check gRPC errors and embedded Sliver `Response.Err` values. Validate required IDs and paths before RPC calls. Decode `Download.Encoder == "gzip"` with Sliver's gzip decoder before empty-file checks, base64 encoding, or artifact writes; reject unknown encoders and corrupt payloads without creating files.

## Tests and authorized live verification

- Unit tests use fake RPC backends and temporary state DBs; no CI test requires C2 credentials.
- Exercise real MCP calls over in-memory and HTTP transports, not only direct handler calls.
- Test connection races, reconnect failure, explicit false netstat filters, embedded implant errors, empty and large downloads, SQL persistence and credential round trips, pivot lifecycle cleanup, and HTTP authentication.
- Verify stdio by launching the compiled binary through `mcp.CommandTransport`; verify HTTP at the real `/mcp` endpoint with valid and invalid credentials.
- On the supplied live server, limit verification to read-only inventory, `pwd`, a small `ls`, `ps`, `netstat`, `ifconfig`, `/usr/bin/whoami`, and help/state operations using a temporary local DB. Do not execute live implant generation, shellcode, token manipulation, pivoting, upload/download, registry/service changes, evasion, cleanup, or credential/persistence playbooks.

## Automation and documentation

- CI on pull requests and `main`: tests, vet, and build.
- Tags `v*`: tests plus stripped Linux amd64/arm64, macOS amd64/arm64, and Windows amd64 binaries, archives, SHA-256 checksums, and GitHub Release publication. No Docker image.
- Pin action versions and use minimal workflow permissions; never place Sliver credentials in Actions.
- Document installation, all 83 tools by category, both transports, client examples, token handling, state DB secrecy, external Nim requirement, local/remote paths, release assets, and authorized-use expectations.
- Use GPL-3.0 because the resulting binary directly links Sliver's GPL-3.0 Go packages.
