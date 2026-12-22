package demo

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/jmjlabs/net-uptime-monitor/internal/monitor"
)

// Request configures an interactive uptime sweep, outage injection, or TLS expiry threshold test.
type Request struct {
	Action      string `json:"action"`
	ToggleIndex int    `json:"toggle_index"`
	CertDays    int    `json:"cert_days"`
	SweepRounds int    `json:"sweep_rounds"`
}

// Response exposes live target SLA reports, incident timeline, and Prometheus metrics text.
type Response struct {
	Targets    []monitor.TargetReport `json:"targets"`
	Incidents  []monitor.Incident     `json:"incidents"`
	Prometheus string                 `json:"prometheus"`
	TraceLog   string                 `json:"trace_log"`
}

// Engine holds a stateful virtual uptime monitoring plane across HTTP, TCP, and TLS targets.
type Engine struct {
	mu       sync.Mutex
	now      time.Time
	faults   []bool
	certDays int
	mon      *monitor.Engine
	alerts   []string
}

// NewEngine constructs a 3-service synthetic uptime monitoring simulator.
func NewEngine() *Engine {
	e := &Engine{
		now:      time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC),
		faults:   []bool{false, false, false},
		certDays: 42,
	}
	e.initLocked()
	return e
}

func (e *Engine) initLocked() {
	e.alerts = nil
	targets := []monitor.Target{
		{
			ID:               "storefront-https",
			Kind:             monitor.ProbeHTTP,
			Address:          "https://jinto-josan.github.io/",
			ExpectStatus:     200,
			ExpectSubstring:  "Jinto Josan",
			FailureThreshold: 3,
			SuccessThreshold: 2,
		},
		{
			ID:               "edge-tls-cert",
			Kind:             monitor.ProbeTLS,
			Address:          "api.jmjlabs.io:443",
			MinCertDaysValid: 14,
			FailureThreshold: 2,
			SuccessThreshold: 2,
		},
		{
			ID:               "redis-primary-tcp",
			Kind:             monitor.ProbeTCP,
			Address:          "10.24.0.63:6379",
			FailureThreshold: 3,
			SuccessThreshold: 2,
		},
	}

	mon, _ := monitor.New(monitor.Config{
		Targets:   targets,
		WindowCap: 50,
		Clock: func() time.Time {
			return e.now
		},
		OnAlert: func(inc monitor.Incident, st monitor.State) {
			e.alerts = append(e.alerts, fmt.Sprintf("[ALERT %s] %s (%s) cause=%q",
				st, inc.ID, inc.TargetID, inc.Cause))
		},
		Prober: func(ctx context.Context, t monitor.Target, ts time.Time) monitor.CheckSample {
			idx := 0
			baseLat := 14.2
			switch t.ID {
			case "edge-tls-cert":
				idx = 1
				baseLat = 8.6
			case "redis-primary-tcp":
				idx = 2
				baseLat = 1.4
			}
			jitter := float64(ts.Second()%5) * 0.7
			lat := baseLat + jitter

			if idx == 1 && e.certDays < t.MinCertDaysValid {
				return monitor.CheckSample{
					TargetID:      t.ID,
					Timestamp:     ts,
					Healthy:       false,
					LatencyMs:     lat,
					CertDaysLeft:  e.certDays,
					FailureReason: fmt.Sprintf("TLS X.509 certificate expires in %d days (< %d day policy)", e.certDays, t.MinCertDaysValid),
				}
			}
			if e.faults[idx] {
				reason := "HTTP 503 Service Unavailable"
				code := 503
				if t.Kind == monitor.ProbeTCP {
					reason = "dial tcp 10.24.0.63:6379: connection refused"
					code = 0
				} else if t.Kind == monitor.ProbeTLS {
					reason = "tls: handshake timeout"
					code = 0
				}
				return monitor.CheckSample{
					TargetID:      t.ID,
					Timestamp:     ts,
					Healthy:       false,
					LatencyMs:     lat * 3.5,
					StatusCode:    code,
					CertDaysLeft:  e.certDays,
					FailureReason: reason,
				}
			}
			return monitor.CheckSample{
				TargetID:     t.ID,
				Timestamp:    ts,
				Healthy:      true,
				LatencyMs:    lat,
				StatusCode:   200,
				CertDaysLeft: e.certDays,
			}
		},
	})
	e.mon = mon
}

// DispatchJSON parses WebAssembly JSON commands.
func (e *Engine) DispatchJSON(raw string) string {
	var req Request
	_ = json.Unmarshal([]byte(raw), &req)
	res := e.Execute(req)
	out, _ := json.Marshal(res)
	return string(out)
}

// Execute runs synthetic probe sweeps, toggles endpoint faults, or tests TLS certificate expiry alerts.
func (e *Engine) Execute(req Request) Response {
	e.mu.Lock()
	defer e.mu.Unlock()

	if req.Action == "reset" {
		e.now = time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
		e.faults = []bool{false, false, false}
		e.certDays = 42
		e.initLocked()
	}
	if req.CertDays > 0 {
		e.certDays = req.CertDays
	}
	if req.Action == "toggle_fault" && req.ToggleIndex >= 0 && req.ToggleIndex < len(e.faults) {
		e.faults[req.ToggleIndex] = !e.faults[req.ToggleIndex]
	}

	rounds := req.SweepRounds
	if rounds <= 0 {
		rounds = 1
	}
	if rounds > 12 {
		rounds = 12
	}

	var logLines []string
	for r := 0; r < rounds; r++ {
		e.now = e.now.Add(15 * time.Second)
		samples := e.mon.SweepOnce(context.Background())
		for _, s := range samples {
			tag := "PASS"
			detail := fmt.Sprintf("%.1fms", s.LatencyMs)
			if !s.Healthy {
				tag = "FAIL"
				detail = s.FailureReason
			}
			logLines = append(logLines, fmt.Sprintf("[%s] %-18s -> %-4s (%s)",
				s.Timestamp.Format("15:04:05Z"), s.TargetID, tag, detail))
		}
	}

	if len(e.alerts) > 0 {
		logLines = append(logLines, "\n--- Incident Alert Webhook Log ---")
		logLines = append(logLines, e.alerts...)
	}

	return Response{
		Targets:    e.mon.Reports(),
		Incidents:  e.mon.Incidents(),
		Prometheus: e.mon.PrometheusMetrics(),
		TraceLog:   strings.Join(logLines, "\n"),
	}
}

// RunCLI runs a scripted synthetic monitoring, flap hysteresis, TLS cert expiry, and Prometheus export walkthrough.
func RunCLI(w io.Writer) error {
	eng := NewEngine()
	_, _ = fmt.Fprintln(w, "=== net-uptime-monitor Synthetic SLA Prober, Hysteresis & Prometheus Exporter Demonstration ===")

	_ = eng.Execute(Request{SweepRounds: 2})
	_ = eng.Execute(Request{Action: "toggle_fault", ToggleIndex: 0, SweepRounds: 3})
	res := eng.Execute(Request{Action: "toggle_fault", ToggleIndex: 0, CertDays: 5, SweepRounds: 2})

	_, _ = fmt.Fprintf(w, "\n--- Probe & Incident Transition Timeline ---\n%s\n", res.TraceLog)
	_, _ = fmt.Fprintf(w, "\n--- Exported Prometheus Metrics (/metrics) ---\n%s", res.Prometheus)
	return nil
}
