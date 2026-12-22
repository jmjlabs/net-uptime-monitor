# net-uptime-monitor

Synthetic multi-protocol service availability prober, flap-debounced incident state machine, and Prometheus `/metrics` exporter in Go 1.27 supporting HTTP/HTTPS status & body-substring assertions, TCP port checks, TLS X.509 certificate expiry thresholds, rolling `p50`/`p95` SLA windows, webhook alerts, and a Go WebAssembly playground.

## System Intention & Functional Specification

`net-uptime-monitor` executes concurrent synthetic health sweeps across heterogeneous network endpoints while filtering transient single-packet glitches before paging operators:

- **Multi-Protocol Synthetic Probing:** Evaluates `http` / `https` endpoints (verifying status code, optional body substring assertions, and peer TLS leaf certificate lifetimes), raw `tcp` socket reachability, and `tls` X.509 certificate days-until-expiry policies (`MinCertDaysValid`).
- **Asymmetric Flap-Debounced Hysteresis:** Transitions `UP -> DEGRADED` on isolated check failures, opens a numbered `Incident` and enters `DOWN` only after `FailureThreshold` consecutive failures, and resolves the incident back to `UP` only after `SuccessThreshold` consecutive passing checks.
- **Rolling SLA & Latency Telemetry:** Maintains a fixed-capacity ring window per target computing availability percentages and rolling `p50` / `p95` response latencies.
- **Prometheus & JSON Status Surface:** Serves `/metrics` in Prometheus `0.0.4` text exposition format (`uptime_target_up`, `uptime_target_availability_ratio`, `uptime_target_p95_latency_ms`), `/api/status` JSON snapshots, `-once` CI check mode, and optional JSON alert webhooks.

## Architecture & Data Flow

```text
  Target Specs (HTTP / TCP / TLS X.509)
                   |
                   v
 +----------------------------------------------------------+
 |                    net-uptime-monitor                    |
 |                                                          |
 |  +----------------------+    +------------------------+  |
 |  | SweepOnce Scheduler  |--->| Concurrent Prober Pool |  |
 |  | Interval Ticker      |    | - HTTP Status/Body/TLS |  |
 |  +----------------------+    | - TCP Connect / X.509  |  |
 |                              +-----------+------------+  |
 |                                          |               |
 |                                          v               |
 |                              +------------------------+  |
 |                              | Hysteresis Engine      |  |
 |                              | - UP / DEGRADED / DOWN |  |
 |                              | - Rolling SLA & p50/95 |  |
 |                              | - Webhook & /metrics   |  |
 |                              +------------------------+  |
 +----------------------------------------------------------+
```

## Module Responsibilities

| Module / File | Responsibility |
| :--- | :--- |
| `cmd/net-uptime-monitor/main.go` | CLI flags (`-listen`, `-http-targets`, `-tcp-targets`, `-tls-targets`, `-interval`, `-fail-threshold`, `-webhook-url`, `-once`, `-demo`) and daemon lifecycle. |
| `internal/monitor/prober.go` | `Target` validation and live `DefaultProber` implementations for HTTP status/substring checks, TCP dials, and X.509 `NotAfter` expiry verification. |
| `internal/monitor/engine.go` | Concurrent `SweepOnce` runner, `UP`/`DEGRADED`/`DOWN` hysteresis state machine, rolling ring-window SLA/percentile calculator, incident log, and `/metrics` + `/api/status` HTTP handlers. |
| `internal/demo/demo.go` | Virtual 3-tier fleet simulator with fault injection and X.509 expiry controls powering `make demo` and the Go WASM UI. |
| `cmd/wasm-demo/main.go` | `GOOS=js GOARCH=wasm` bridge exporting interactive outage hysteresis and Prometheus inspection to `web/`. |
| `internal/monitor/engine_test.go` | Live `httptest` + TCP listener tests verifying 3-fail `DEGRADED -> DOWN` transitions, 2-pass recovery hysteresis, alert hooks, and `/metrics` exposition. |

## Design Decisions & Trade-offs

- **Asymmetric Failure/Recovery Thresholds (`DEGRADED` Intermediate State):** Paging on a single dropped SYN packet creates alert fatigue, while clearing an incident on a single lucky `200 OK` during a brownout produces duplicate incident spam. Holding `DEGRADED` until `FailureThreshold` consecutive failures and requiring `SuccessThreshold` consecutive passes before resolving `DOWN` stabilizes alerting without hiding degradations in `/api/status`.
- **Bounded Ring Window per Target:** Storing the last $W$ (`120` default) `CheckSample` structs per target bounds memory at $O(T \cdot W)$ regardless of daemon uptime while keeping `p50`/`p95` latency gauges responsive to recent conditions.
- **Lock-Released Webhook Dispatch:** Incident webhook callbacks fire outside `e.mu.Lock()` so slow third-party notification endpoints do not block concurrent `/metrics` scrapes or probe recordings.

## Time & Space Complexity

*Note: Complexity assumes $T$ registered targets with rolling window capacity $W$ samples per target.*

| Operation | Time Complexity | Space Complexity |
| :--- | :--- | :--- |
| Concurrent Probe Sweep (`SweepOnce`) | $O(1)$ wall-clock (bounded by max target timeout) | $O(T)$ probe goroutines |
| Sample Recording & Hysteresis Update | $O(1)$ amortized (up to $O(W)$ shift at cap) | $O(T \cdot W)$ bounded sample rings |
| Report & Percentile Generation (`/metrics`) | $O(T \cdot W \log W)$ | $O(T \cdot W)$ snapshot copy |

## Edge Cases Handled

- **Proactive TLS Certificate Expiry Detection:** Marks `tls` and `https` targets unhealthy when `NotAfter` falls below `MinCertDaysValid` even if the TLS handshake and HTTP `200` response still succeed today.
- **Oversized HTML Error Pages:** Caps HTTP probe body reads via `io.LimitReader(..., 256 KiB)` so multi-megabyte upstream responses do not exhaust monitor heap during substring assertions.
- **Graceful `SIGINT` Drain:** Cancels in-flight probe contexts cleanly on shutdown without leaving leaked HTTP client sockets.

## Usage & Verification Commands

```bash
# Run formatting check, static analysis, and race-detector test suite
make lint
make test

# Run self-contained local CLI hysteresis, X.509 expiry & Prometheus walkthrough
make demo

# Build standalone binary and static GitHub Pages WASM playground (./dist)
make build
make build-pages

# Monitor HTTP, TCP, and TLS targets and serve Prometheus metrics on :8095
./bin/net-uptime-monitor \
  -listen :8095 \
  -http-targets "https://example.com" \
  -tls-targets "example.com:443" \
  -interval 15s

# Scrape Prometheus metrics and JSON SLA report
curl -s http://127.0.0.1:8095/metrics
curl -s http://127.0.0.1:8095/api/status
```

## Key Engineering Learnings

- **Separating SLA Availability from Debounced Alert State:** Rolling `AvailabilityPct` counts every failed sample (including `DEGRADED` blips) so error budgets remain accurate, while the hysteresis threshold gates only `DOWN` incident creation and external webhook paging.
- **Wall-Clock Injection for Time-Series State Machines:** Driving probe timestamps and X.509 `NotAfter.Sub(now)` comparisons from an injectable `Clock` makes multi-minute outage and certificate-expiration transitions deterministic in millisecond unit tests.
