package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"sort"
	"sync"
	"time"
)

// State represents the debounced operational state of an endpoint.
type State string

// Debounced operational states.
const (
	StateUp       State = "UP"
	StateDegraded State = "DEGRADED"
	StateDown     State = "DOWN"
)

// Incident records an outage lifecycle from DOWN transition until RESOLVED recovery.
type Incident struct {
	ID         string    `json:"id"`
	TargetID   string    `json:"target_id"`
	OpenedAt   time.Time `json:"opened_at"`
	ResolvedAt time.Time `json:"resolved_at,omitempty"`
	Open       bool      `json:"open"`
	Cause      string    `json:"cause"`
}

// TargetReport summarizes rolling SLA availability, latency percentiles, state, and incidents.
type TargetReport struct {
	Target            Target        `json:"target"`
	State             State         `json:"state"`
	TotalChecks       int           `json:"total_checks"`
	HealthyChecks     int           `json:"healthy_checks"`
	ConsecutiveFails  int           `json:"consecutive_fails"`
	ConsecutivePasses int           `json:"consecutive_passes"`
	AvailabilityPct   float64       `json:"availability_pct"`
	P50LatencyMs      float64       `json:"p50_latency_ms"`
	P95LatencyMs      float64       `json:"p95_latency_ms"`
	LastLatencyMs     float64       `json:"last_latency_ms"`
	LastCertDaysLeft  int           `json:"last_cert_days_left,omitempty"`
	LastFailureReason string        `json:"last_failure_reason,omitempty"`
	RecentWindow      []CheckSample `json:"recent_window"`
}

// AlertFunc receives state-transition notifications (such as webhook dispatchers).
type AlertFunc func(inc Incident, newState State)

type targetTracker struct {
	spec              Target
	state             State
	consecutiveFails  int
	consecutivePasses int
	window            []CheckSample
	openIncidentIdx   int
}

// Engine schedules synthetic probes, tracks rolling SLA windows, debounces flapping, and serves Prometheus/JSON endpoints.
type Engine struct {
	windowCap int
	prober    ProberFunc
	clock     func() time.Time
	onAlert   AlertFunc

	mu         sync.RWMutex
	targets    map[string]*targetTracker
	order      []string
	incidents  []Incident
	incCounter int
}

// Config configures the uptime monitoring Engine.
type Config struct {
	Targets   []Target
	WindowCap int
	Prober    ProberFunc
	Clock     func() time.Time
	OnAlert   AlertFunc
}

// New validates all targets and constructs a stateful uptime monitoring Engine.
func New(cfg Config) (*Engine, error) {
	winCap := cfg.WindowCap
	if winCap <= 0 {
		winCap = 120
	}
	prober := cfg.Prober
	if prober == nil {
		prober = DefaultProber
	}
	clk := cfg.Clock
	if clk == nil {
		clk = time.Now
	}

	e := &Engine{
		windowCap: winCap,
		prober:    prober,
		clock:     clk,
		onAlert:   cfg.OnAlert,
		targets:   make(map[string]*targetTracker, len(cfg.Targets)),
	}

	for _, t := range cfg.Targets {
		if err := e.RegisterTarget(t); err != nil {
			return nil, err
		}
	}
	return e, nil
}

// RegisterTarget adds or replaces a monitored Target definition.
func (e *Engine) RegisterTarget(t Target) error {
	if err := ValidateTarget(&t); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, exists := e.targets[t.ID]; !exists {
		e.order = append(e.order, t.ID)
	}
	e.targets[t.ID] = &targetTracker{
		spec:            t,
		state:           StateUp,
		openIncidentIdx: -1,
	}
	return nil
}

// SweepOnce executes one concurrent probe round across all registered targets.
func (e *Engine) SweepOnce(ctx context.Context) []CheckSample {
	e.mu.RLock()
	specs := make([]Target, 0, len(e.order))
	for _, id := range e.order {
		specs = append(specs, e.targets[id].spec)
	}
	e.mu.RUnlock()

	now := e.clock().UTC()
	results := make([]CheckSample, len(specs))
	var wg sync.WaitGroup

	for i, sp := range specs {
		wg.Add(1)
		go func(idx int, tgt Target) {
			defer wg.Done()
			results[idx] = e.prober(ctx, tgt, now)
		}(i, sp)
	}
	wg.Wait()

	for _, sample := range results {
		e.recordSample(sample)
	}
	return results
}

func (e *Engine) recordSample(s CheckSample) {
	var alertToFire *Incident
	var alertState State

	e.mu.Lock()
	tr, ok := e.targets[s.TargetID]
	if !ok {
		e.mu.Unlock()
		return
	}

	if len(tr.window) >= e.windowCap {
		copy(tr.window, tr.window[1:])
		tr.window[len(tr.window)-1] = s
	} else {
		tr.window = append(tr.window, s)
	}

	if s.Healthy {
		tr.consecutivePasses++
		tr.consecutiveFails = 0

		switch tr.state {
		case StateDegraded:
			tr.state = StateUp
		case StateDown:
			if tr.consecutivePasses >= tr.spec.SuccessThreshold {
				tr.state = StateUp
				if tr.openIncidentIdx >= 0 && tr.openIncidentIdx < len(e.incidents) {
					e.incidents[tr.openIncidentIdx].Open = false
					e.incidents[tr.openIncidentIdx].ResolvedAt = s.Timestamp
					resolvedCopy := e.incidents[tr.openIncidentIdx]
					alertToFire = &resolvedCopy
					alertState = StateUp
				}
				tr.openIncidentIdx = -1
			}
		}
	} else {
		tr.consecutiveFails++
		tr.consecutivePasses = 0

		if tr.state != StateDown {
			if tr.consecutiveFails >= tr.spec.FailureThreshold {
				tr.state = StateDown
				e.incCounter++
				inc := Incident{
					ID:       fmt.Sprintf("inc-%04d", e.incCounter),
					TargetID: tr.spec.ID,
					OpenedAt: s.Timestamp,
					Open:     true,
					Cause:    s.FailureReason,
				}
				e.incidents = append(e.incidents, inc)
				tr.openIncidentIdx = len(e.incidents) - 1
				incCopy := inc
				alertToFire = &incCopy
				alertState = StateDown
			} else {
				tr.state = StateDegraded
			}
		}
	}
	e.mu.Unlock()

	if alertToFire != nil && e.onAlert != nil {
		e.onAlert(*alertToFire, alertState)
	}
}

// Reports exports rolling SLA and latency summaries across all monitored targets in registration order.
func (e *Engine) Reports() []TargetReport {
	e.mu.RLock()
	defer e.mu.RUnlock()

	out := make([]TargetReport, 0, len(e.order))
	for _, id := range e.order {
		tr := e.targets[id]
		winCopy := make([]CheckSample, len(tr.window))
		copy(winCopy, tr.window)

		healthy := 0
		lats := make([]float64, 0, len(winCopy))
		var lastLat float64
		var lastCert int
		var lastReason string

		for _, c := range winCopy {
			if c.Healthy {
				healthy++
			} else {
				lastReason = c.FailureReason
			}
			lats = append(lats, c.LatencyMs)
			lastLat = c.LatencyMs
			if c.CertDaysLeft != 0 {
				lastCert = c.CertDaysLeft
			}
		}

		avail := 100.0
		if len(winCopy) > 0 {
			avail = math.Round((float64(healthy)/float64(len(winCopy)))*10000.0) / 100.0
		}
		p50, p95 := computePercentiles(lats)

		out = append(out, TargetReport{
			Target:            tr.spec,
			State:             tr.state,
			TotalChecks:       len(winCopy),
			HealthyChecks:     healthy,
			ConsecutiveFails:  tr.consecutiveFails,
			ConsecutivePasses: tr.consecutivePasses,
			AvailabilityPct:   avail,
			P50LatencyMs:      p50,
			P95LatencyMs:      p95,
			LastLatencyMs:     math.Round(lastLat*100) / 100,
			LastCertDaysLeft:  lastCert,
			LastFailureReason: lastReason,
			RecentWindow:      winCopy,
		})
	}
	return out
}

// Incidents returns a chronological copy of all opened and resolved outage incidents.
func (e *Engine) Incidents() []Incident {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]Incident, len(e.incidents))
	copy(out, e.incidents)
	return out
}

// PrometheusMetrics renders OpenMetrics / Prometheus text exposition format gauges and counters.
func (e *Engine) PrometheusMetrics() string {
	reps := e.Reports()
	var b bytes.Buffer
	b.WriteString("# HELP uptime_target_up 1 if target state is UP or DEGRADED, 0 if DOWN.\n")
	b.WriteString("# TYPE uptime_target_up gauge\n")
	for _, r := range reps {
		val := 1
		if r.State == StateDown {
			val = 0
		}
		fmt.Fprintf(&b, "uptime_target_up{target=%q,kind=%q} %d\n", r.Target.ID, r.Target.Kind, val)
	}

	b.WriteString("# HELP uptime_target_availability_ratio Rolling SLA availability percentage.\n")
	b.WriteString("# TYPE uptime_target_availability_ratio gauge\n")
	for _, r := range reps {
		fmt.Fprintf(&b, "uptime_target_availability_ratio{target=%q} %.2f\n", r.Target.ID, r.AvailabilityPct)
	}

	b.WriteString("# HELP uptime_target_p95_latency_ms Rolling p95 check latency in milliseconds.\n")
	b.WriteString("# TYPE uptime_target_p95_latency_ms gauge\n")
	for _, r := range reps {
		fmt.Fprintf(&b, "uptime_target_p95_latency_ms{target=%q} %.3f\n", r.Target.ID, r.P95LatencyMs)
	}
	return b.String()
}

// HTTPHandler exposes /api/status (JSON) and /metrics (Prometheus exposition) endpoints.
func (e *Engine) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"targets":   e.Reports(),
			"incidents": e.Incidents(),
		})
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(e.PrometheusMetrics()))
	})
	return mux
}

func computePercentiles(vals []float64) (float64, float64) {
	if len(vals) == 0 {
		return 0, 0
	}
	sorted := make([]float64, len(vals))
	copy(sorted, vals)
	sort.Float64s(sorted)
	pick := func(q float64) float64 {
		idx := int(math.Ceil(q*float64(len(sorted)))) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(sorted) {
			idx = len(sorted) - 1
		}
		return math.Round(sorted[idx]*100) / 100
	}
	return pick(0.50), pick(0.95)
}
