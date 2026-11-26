# Go Sliver MCP 82-Tool Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver all 82 legacy reference tools as real Go implementations with one live sessions resource, stdio, authenticated Streamable HTTP `/mcp`, tests, and tagged cross-platform releases.

**Architecture:** A concurrency-safe Sliver client exposes generated v1.7.9 RPCs through a single callback-based backend. Category files under `internal/mcpserver` adapt protobuf to MCP, while focused packages own SQLite state, evasion artifacts, and live pivot lifecycle. A shared `Service` constructs one MCP server for both transports and closes background pivots during shutdown.

**Tech Stack:** Go 1.27.3, Sliver v1.7.9, MCP Go SDK v1.8.0, `database/sql` with `modernc.org/sqlite`, standard-library HTTP/crypto, Nim for optional loader compilation, GitHub Actions.

**Spec:** `docs/specs/2026-11-27-go-core-mcp.md`

## Global Constraints

- Exactly the 82 tools enumerated in the spec; exclude the nine modular extensions and keep `sliver://sessions` as the only resource.
- Module `github.com/Ch1ngg/sliver-mcp`; Go 1.27.3; Sliver `v1.7.9`; MCP SDK `v1.8.0`.
- Every tool performs its documented Go/RPC/filesystem behavior. No placeholder, fabricated success, Python delegation, or raw-wire Generate workaround.
- stdio and authenticated Streamable HTTP `/mcp` share the same server. No legacy `/sse` or Docker.
- Live tests are limited to the spec's read-only operations and `/usr/bin/whoami`; dangerous category tests use fakes or local fixtures.
- Never commit operator configs, secrets, generated implants, shellcode, state DBs, or live command output.
- Use eval `commit` for task commits; do not push or publish without explicit approval.

## Review Focus

- **RPC success with embedded implant failure:** every session operation checks `Response.Err`; each category's tests include one embedded-error case.
- **Reconnect versus active/long-lived RPCs:** ordinary calls hold read locks, while pivot proxies have explicit lifecycle ownership; Tasks 1 and 7 test close/reconnect cleanup.
- **Boolean and optional protobuf fields:** omitted netstat filters default true but explicit false survives; Task 4 tests request mapping.
- **Binary/empty files and crypto:** empty downloads succeed, large inline data requires `save_to`, AES uses fresh keys and valid padding; Tasks 4 and 9 test boundaries.
- **Dangerous tools appearing registered but unimplemented:** final protocol verification calls `tools/list`, compares the exact 82-name set to the spec, and reviews every registration's concrete handler.

---

### Task 1: Foundation, Connection Client, State Schema, and Result Adapters

**Files:** `go.mod`, `go.sum`, `LICENSE`, `.gitignore`, `internal/sliver/client.go`, `internal/sliver/client_test.go`, `internal/state/store.go`, `internal/mcpserver/server.go`, `internal/mcpserver/results.go`, `internal/mcpserver/server_test.go`

**Interfaces:**
- `sliver.New(path string) *Client`, `Client.Do(ctx, func(context.Context, rpcpb.SliverRPCClient) error) error`, `Client.Reconnect(ctx) (*clientpb.Version, error)`, `Client.Close() error`.
- `state.Open(path string) (*Store, error)` and `Store.Close() error`.
- `mcpserver.Backend` matching the client methods; `Options{Backend, State, WorkDir, Version}`; `New(Options) *Service`; `Service.Server *mcp.Server`; `Service.Close() error`.

- [ ] Initialize `go.mod` with Sliver v1.7.9, MCP SDK v1.8.0, `github.com/google/shlex`, and `modernc.org/sqlite`; add GPL-3.0 and ignore secrets/build/runtime artifacts.
- [ ] Write failing tests for 16-goroutine single lazy dial, reconnect closing exactly one old connection, reconnect failure recovery, and embedded RPC error propagation through result helpers. Use a fake generated RPC client, never network.
- [ ] Run `go test ./internal/sliver ./internal/mcpserver -v` and confirm undefined-implementation failure.
- [ ] Implement double-checked lazy `MTLSConnect`, `RLock` around complete `Do` callbacks, exclusive reconnect/close, and `transport.CloseGRPCConnection`. Implement indented JSON text results and `IsError=true` failures without returning fabricated successful content.
- [ ] Implement SQLite open with mode 0600, WAL, foreign keys, and the complete targets/credentials/access_log/findings/pivot_paths schema. Implement `Service` construction and a closer list for pivot shutdown added by Task 7.
- [ ] Run `go mod tidy && go test ./internal/sliver ./internal/state ./internal/mcpserver -v`; expect lifecycle, schema, and adapter tests to pass.
- [ ] Commit `feat: add Sliver MCP foundation` with eval `commit.draft()`.

### Task 2: Connection, Listener, Operator, Session, and Beacon Tools

**Files:** `internal/mcpserver/connection.go`, `internal/mcpserver/sessions.go`, matching `_test.go` files, `internal/state/targets.go`, `internal/state/targets_test.go`, `internal/mcpserver/server.go`

**Interfaces:** Consume `Backend.Do/Reconnect`, `Options`, and result helpers. Produce typed target upsert/lookup methods plus the first 15 working tools and the live resource.

- [ ] Write failing in-memory MCP tests for status 1.7.9 formatting, listener request fields, stop-job IDs, exact session lookup/unknown-session errors, `sliver_sessions(auto_register=true)` upserting session targets in the temporary state DB, session-info state linkage, kill/rename requests for sessions versus beacons, and two resource reads reflecting changed fake inventory.
- [ ] Run `go test ./internal/mcpserver -run 'TestConnection|TestListener|TestSession|TestBeacon' -v`; confirm registration/handler failure.
- [ ] Implement and register `sliver_status`, `sliver_reconnect`, `sliver_jobs`, `sliver_start_https_listener`, `sliver_start_http_listener`, `sliver_start_dns_listener`, `sliver_stop_job`, `sliver_operators`, `sliver_sessions`, `sliver_session_info`, `sliver_beacons`, `sliver_kill_session`, `sliver_kill_beacon`, `sliver_rename_session`, and `sliver_rename_beacon` using generated request types. Add parameterized target upsert/lookup methods in `internal/state/targets.go` for automatic session registration and session-info DB linkage. `sliver_help` is deliberately registered in Task 10 after its catalog is complete.
- [ ] Mount `sliver://sessions` with MIME `application/json`; use `protojson` for inventory and explicit stable status fields. Check embedded response errors where present.
- [ ] Run the focused tests plus `go test ./internal/...`; expect all to pass. Commit `feat: add connection and implant inventory tools`.

### Task 3: Implant Generation, Execution, Token, and Migration Tools

**Files:** `internal/mcpserver/implants.go`, `internal/mcpserver/execution.go`, matching tests, `assets/edr_processes.json`, `internal/opsec/opsec.go`, `internal/opsec/opsec_test.go`, `internal/mcpserver/server.go`

**Interfaces:** Consume the backend and shared `sessionRequest(id)` helper. Produce the reusable OPSEC preflight plus 15 tools (3 implant + 12 execution/token).

- [ ] Write failing request-mapping tests for Generate (including saved build name and config), Regenerate, Execute with shell-like quoted args, assembly/shellcode binary fixtures, sideload, token impersonation/revert, migration PID/process, terminate PID, and process dump local output. Include nil gRPC error plus nonempty `Response.Err` and OPSEC warn/block preflight cases for high-risk tools.
- [ ] Run focused tests; confirm missing handlers fail.
- [ ] Implement `sliver_generate` with `clientpb.GenerateReq`, `sliver_regenerate_implant`, `sliver_implant_builds`, `sliver_execute`, `sliver_execute_assembly`, `sliver_execute_shellcode`, `sliver_sideload`, `sliver_get_system`, `sliver_make_token`, `sliver_run_as`, `sliver_impersonate`, `sliver_revert_to_self`, `sliver_migrate`, `sliver_terminate_process`, and `sliver_process_dump`. Use `shlex.Split` for execute's argument string; write binary artifacts under `WorkDir` with 0600 and return real paths. Implement the reference EDR process preflight in `internal/opsec` with `SLIVER_OPSEC_MODE` default `warn`, plus `block` and `silent`, and apply it to the same high-risk tools as the reference. Build migration configs with generated `clientpb.ImplantConfig`, never raw-wire field construction.
- [ ] Run focused tests and `go test ./internal/...`; expect all request and error cases to pass. Commit `feat: add implant and execution tools`.

### Task 4: Filesystem, Screenshot, Process, and Network Tools

**Files:** `internal/mcpserver/filesystem.go`, `internal/mcpserver/network.go`, matching tests, `internal/mcpserver/server.go`

**Interfaces:** Consume backend, `WorkDir`, and session request helpers. Produce 11 tools.

- [ ] Write failing tests for ls/cd/pwd path mapping, exact upload bytes, download empty data and base64 length 10,000/10,001 boundaries, `save_to` mode 0600, rm recursive behavior, mkdir, screenshot bytes, ps mapping, and netstat omitted-true versus explicit-false filters. Verify missing local upload files cause no RPC.
- [ ] Run `go test ./internal/mcpserver -run 'TestFilesystem|TestDownload|TestUpload|TestNetstat|TestScreenshot' -v`; confirm failure.
- [ ] Implement `sliver_ls`, `sliver_cd`, `sliver_pwd`, `sliver_upload`, `sliver_download`, `sliver_rm`, `sliver_mkdir`, `sliver_screenshot`, `sliver_ps`, `sliver_netstat`, and `sliver_ifconfig`. Set IPv4/IPv6 true; preserve optional bools with pointers. Check response errors before creating files; reuse Task 3's symlink-safe 0600 WorkDir artifact writer for downloads/screenshots.
- [ ] Run focused and all internal tests; expect boundary and error cases to pass. Commit `feat: add filesystem and network tools`.

### Task 5: Registry, Service, Environment, and C2 Website Tools

**Files:** `internal/mcpserver/registry.go`, `internal/mcpserver/services.go`, `internal/mcpserver/websites.go`, matching tests, `internal/mcpserver/server.go`

**Interfaces:** Produce 10 tools using generated Windows/session and website RPCs.

- [ ] Write failing table tests for registry hive/path/value/type/data mapping, create-key, service start/stop/remove by name, environment get/set including empty values, website content bytes/path/hostname, and website listing. Include one embedded response error per RPC family and OPSEC warn/block cases for registry write/create-key and service start.
- [ ] Run focused tests and confirm failure.
- [ ] Implement `sliver_registry_read`, `sliver_registry_write`, `sliver_registry_create_key`, `sliver_start_service`, `sliver_stop_service`, `sliver_remove_service`, `sliver_get_env`, `sliver_set_env`, `sliver_website_add`, and `sliver_websites`; preserve reference argument defaults and reject required empty names/paths.
- [ ] Run focused and all internal tests; expect pass. Commit `feat: add registry service and website tools`.

### Task 6: Engagement State Tools

**Files:** Modify `internal/state/targets.go` and `internal/state/store_test.go`; create `internal/state/credentials.go`, `internal/state/findings.go`, `internal/state/pivots.go`, `internal/mcpserver/state.go`, `internal/mcpserver/state_test.go`, and modify `internal/mcpserver/server.go`

**Interfaces:** Add typed CRUD/query methods to `state.Store`; produce 11 MCP tools backed by the same opened DB.

- [ ] Write failing round-trip tests for every entity, foreign-key/duplicate behavior chosen from the reference, access-log chronological ordering, summary counts, JSON export, auto-discover adding live session hosts without duplicates, and credential secret round trips. Use temporary DB paths only.
- [ ] Run `go test ./internal/state ./internal/mcpserver -run 'TestState' -v`; confirm missing CRUD failure.
- [ ] Implement and register `sliver_state_add_target`, `sliver_state_targets`, `sliver_state_auto_discover`, `sliver_state_add_cred`, `sliver_state_creds`, `sliver_state_add_finding`, `sliver_state_findings`, `sliver_state_log_access`, `sliver_state_summary`, `sliver_state_export`, and `sliver_state_add_pivot`. Use SQL parameters and transactions for each session's auto-discovery target+access write and for a consistent five-table export snapshot. Keep public add-target empty-field overwrite semantics separate from automatic upsert's IP/OS/domain preservation; reuse session metadata helpers with method `auto_discover`, preserve reference filters/default statuses/duplicate append behavior, and give exports deterministic ID ordering and non-nil empty arrays.
- [ ] Run focused and all internal tests; expect persistence and concurrent-query cases to pass. Commit `feat: add engagement state tools`.

### Task 7: SOCKS5 and Port-Forwarding Lifecycle

**Files:** `internal/pivot/manager.go`, `internal/pivot/socks.go`, `internal/pivot/portfwd.go`, tests, `internal/mcpserver/pivot.go`, tests, `internal/mcpserver/server.go`

**Interfaces:** Add a pivot manager to `Service`; register it as a service closer. Produce five tools with IDs that can be stopped/removed explicitly and during shutdown.

- [ ] Write failing local-fixture tests for duplicate bind rejection, SOCKS start/stop idempotence rules, port-forward add/list/remove, stream cancellation, reconnect generation cleanup, and manager close cleaning all goroutines/listeners. Never connect to an external target.
- [ ] Run focused pivot tests; confirm missing lifecycle failure.
- [ ] Implement `sliver_socks_start`, `sliver_socks_stop`, `sliver_portfwd_add`, `sliver_portfwd_list`, and `sliver_portfwd_rm` using Sliver's generated tunnel/SOCKS RPC streams. Keep reference inputs: socks start/stop use `session_id`; portfwd add uses `remote_host`,`remote_port`,`bind_host=127.0.0.1`,`bind_port=0`; list requires `session_id`; remove requires `session_id`,`port_fwd_id`. Reuse Sliver's protocol framing where applicable, bound each owned stream's lifetime, and serialize map changes. SOCKS defaults to `127.0.0.1:1081`; return real local `socks_id`/`bind` (never a fabricated listener tunnel ID) and stop all proxies for the requested session. Port-forward IDs/lists are local state filtered by session; capture the actual address when bind port is zero. Acquire long-lived streams inside `Do` but run Accept/Recv loops after it releases `RLock`. Wire reconnect to close the old pivot generation before replacing the connection; old goroutines must not clean a newer generation.
- [ ] Run `go test ./internal/pivot ./internal/mcpserver -v` and the race detector for `internal/pivot`; expect no leaked listener/goroutine after close. Commit `feat: add SOCKS and port forwarding tools`.

### Task 8: Discovery, Lateral Checks, Evidence, OPSEC, and Cleanup

**Files:** Modify `assets/edr_processes.json` only if reference parity requires it; create `assets/cleanup_manifest.json`, modify `internal/opsec/opsec.go` and tests, create `internal/mcpserver/discovery.go`, `internal/mcpserver/cleanup.go`, tests, and modify `internal/mcpserver/server.go`

**Interfaces:** Reuse the Task 3 embedded EDR signatures/preflight and add cleanup entries. Produce six tools.

- [ ] Write failing tests for the 12-step discovery command sequence and state logging, lateral-check IP validation/port checks/IPC$ cleanup, evidence session metadata/screenshot/discovery/download filenames under `WorkDir/evidence/<session-prefix>` plus finding records, all 17 EDR product keys, warn/block/silent behavior, and cleanup restricting operations to manifest paths. Use recorded fake execute/download calls. Include permission-denied versus not-found removal errors, malformed manifest handling, and full-cleanup continuing to jobs after session/list failures without hiding partial failures.
- [ ] Run focused tests; confirm failure.
- [ ] Implement `sliver_discovery`, `sliver_lateral_check`, `sliver_collect_evidence`, `sliver_opsec_check`, `sliver_cleanup_target`, and `sliver_full_cleanup`. Match reference `SLIVER_OPSEC_MODE` default `warn`; block only in `block`, never silently suppress execution errors. Extract a binary download helper that preserves gzip/empty-file behavior for evidence, keep state DB and IPC$ cleanup failures visible, restrict removals to the six embedded manifest paths, and distinguish not-found from permission/transport failures instead of filling a fake always-empty cleanup error list.
- [ ] Run focused and all internal tests; expect sequencing and fail-closed OPSEC cases to pass. Commit `feat: add discovery OPSEC and cleanup tools`.

### Task 9: Shellcode Encryption, Nim Loaders, Evasion Pipeline, and Defender Preflight

**Files:** `internal/evasion/crypto.go`, `internal/evasion/build.go`, `internal/evasion/templates/`, tests, `internal/mcpserver/evasion.go`, tests, `internal/mcpserver/server.go`, `README.md`

**Interfaces:** Produce four tools plus actual embedded Nim templates and a compiler runner. Work artifacts stay below `WorkDir/evasion`.

- [ ] Write failing tests for AES-256-CBC known vectors, PKCS#7 boundaries, different keys across builds, round-trip decryption, Nim key-module interoperability, loader build argument/environment handling, missing Nim errors, zero-exit-but-missing-output errors, nonzero compiler output, and pipeline stopping on the first failed stage. Defender preflight uses a fake **local** command runner for `MpCmdRun.exe -Scan -ScanType 3 -File`; rc 2 means DETECTED, rc 0 means CLEAN, and other nonzero/timeout/start failures are errors rather than CLEAN.
- [ ] Run `go test ./internal/evasion ./internal/mcpserver -run 'TestEvasion|TestShellcode|TestLoader' -v`; confirm failure.
- [ ] Implement `sliver_encrypt_shellcode` fully in Go using random 32-byte keys and 16-byte IVs, raw padded ciphertext in `payload.enc`, the same key/IV in `crypto_keys.nim`, and `keys_reference.txt`; add real Nim loader source generation/builds with Windows target settings and indirect syscall/thread-pool callback behavior required by the reference design. Default the remote URL to `https://<callback_ip>:443/payload.enc`. Implement `sliver_build_loaders`, `sliver_evasion_pipeline`, and local `sliver_preflight_defender` with explicit errors for missing tools, unsupported local OS, failed stages, or missing/empty outputs. Pipeline uses typed errors rather than searching output for "failed" and reports rename failure instead of claiming complete. Do not claim a successful build without both nonempty loader files.
- [ ] Run focused and all internal tests; expect crypto, compiler failure, and pipeline ordering cases to pass. Commit `feat: add evasion tool implementations`.

### Task 10: Basic Playbooks and Complete Help Catalog

**Files:** `internal/mcpserver/playbooks.go`, tests, `internal/mcpserver/catalog.go`, `internal/mcpserver/server.go`

**Interfaces:** Produce the remaining five registrations: four playbooks and `sliver_help`.

- [ ] Write failing ordered-command tests for initial recon, privesc, credential harvest, and persistence check; verify exact static Windows argv without POSIX shlex damaging backslashes/spaces, required-step transport/embedded failures returning MCP error before later steps, optional unsupported commands reported per step, OPSEC errors distinguished from detections, and initial-recon state DB failures surfaced. Verify help returns all exact 82 names and no modular extension.
- [ ] Run focused tests; confirm missing playbooks/catalog failure.
- [ ] Implement `sliver_playbook_initial_recon`, `sliver_playbook_privesc_check`, `sliver_playbook_cred_harvest`, `sliver_playbook_persist_check`, and `sliver_help`, reusing the real execution/evidence/OPSEC helpers rather than duplicating RPC logic. The static catalog contains descriptions for exactly the spec's 82 names.
- [ ] Run all internal tests and an SDK `tools/list` set comparison; expect exactly 82 and no duplicates. Commit `feat: add playbooks and complete tool catalog`.

### Task 11: CLI, stdio, and Authenticated Streamable HTTP

**Files:** `cmd/sliver-mcp/main.go`, `internal/mcpserver/http.go`, `internal/mcpserver/http_test.go`

**Interfaces:** Consume `sliver.New`, `state.Open`, `mcpserver.New`, and `Service.Close`; expose `HTTPHandler(*mcp.Server, token string) http.Handler`.

- [ ] Write failing `httptest` SDK-client tests for missing/wrong token 401 on GET/POST/DELETE, raw and Bearer success, real `/mcp` initialization and a tool call, authenticated DELETE removing the server session, `/sse` and other paths returning 404 even without auth, DNS-rebinding Host rejection, malicious Origin rejection, and shutdown closing standalone SSE before backend cleanup. Add CLI configuration tests for required config, environment precedence, invalid transport, and generated-token length without printing secrets in logs.
- [ ] Run focused tests; confirm missing CLI/HTTP failure.
- [ ] Implement flags/environment from the spec, including private `~/.sliver-mcp/engagement_state.db` and `~/.sliver-mcp/work` defaults, 32-byte `crypto/rand` token generation, SHA-256 plus constant-time credential comparison on every GET/POST/DELETE, SDK Streamable HTTP with 30-minute sessions and default localhost protection plus `http.NewCrossOriginProtection`, stderr-only diagnostics, and stdio via `server.Run(ctx, &mcp.StdioTransport{})`. Authenticate only `/mcp` so other paths remain 404. Register HTTP shutdown to close all MCP ServerSessions, call bounded `http.Server.Shutdown`/`Close` on SIGINT/SIGTERM, then defer `Service.Close` after HTTP handlers exit; it owns pivot, state, and Sliver closure.
- [ ] Run `go test ./... && go vet ./... && go build -o bin/sliver-mcp ./cmd/sliver-mcp`; expect pass. Commit `feat: add stdio and authenticated HTTP transports`.

### Task 12: Documentation, Actions, Release Matrix, and Live Verification

**Files:** `README.md`, `mcp.json.example`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`, temporary live-verification client outside the repository

**Interfaces:** Deliver documented and observed operation of all previous tasks.

- [ ] Document all 82 tools by category, both transports, auth examples, config/env precedence, SQLite plaintext-secret risk, Nim dependency, local/remote paths, OPSEC/cleanup behavior, and releases. Provide a secret-free stdio client example.
- [ ] Add CI (`go test ./...`, `go vet ./...`, build) and tag releases for Linux amd64/arm64, macOS amd64/arm64, Windows amd64 with stripped archives and SHA256SUMS using pinned actions and minimal permissions.
- [ ] Run the full tests/vet/build and every release cross-build into a temporary directory. Confirm no CGO requirement and no runtime artifacts are tracked.
- [ ] Build and launch stdio through `mcp.CommandTransport` using the supplied `gui.cfg`; verify tools/list equals 82, status is 1.7.9, the known session is returned, resource reads work, and only the spec-approved read-only calls plus `/usr/bin/whoami` are made. Use a temporary state DB/work directory.
- [ ] Start HTTP on `127.0.0.1:18080`; verify actual `/mcp` with valid Bearer, invalid-token 401, `/sse` 404, graceful shutdown, and closed listener. Do not invoke dangerous live tools.
- [ ] Remove temporary clients, DBs, binaries, reference clones, and probe directories. Run `go test ./... && go vet ./... && go build ./cmd/sliver-mcp` once, then commit `ci: add release automation and complete documentation`.
