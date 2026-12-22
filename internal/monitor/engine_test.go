package monitor_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jmjlabs/net-uptime-monitor/internal/monitor"
)

func TestFlapDebounceIncidentLifecycleAndPrometheusExport(t *testing.T) {
	var healthyHTTP atomic.Bool
	healthyHTTP.Store(true)

	httpOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !healthyHTTP.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("db timeout"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"health":"green"}`))
	}))
	defer httpOrigin.Close()

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, aErr := tcpLn.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	var alertsMu sync.Mutex
	var alertTransitions []monitor.State

	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	eng, err := monitor.New(monitor.Config{
		WindowCap: 32,
		Clock: func() time.Time {
			now = now.Add(10 * time.Second)
			return now
		},
		OnAlert: func(_ monitor.Incident, st monitor.State) {
			alertsMu.Lock()
			alertTransitions = append(alertTransitions, st)
			alertsMu.Unlock()
		},
		Targets: []monitor.Target{
			{
				ID:               "checkout-api",
				Kind:             monitor.ProbeHTTP,
				Address:          httpOrigin.URL,
				ExpectStatus:     200,
				ExpectSubstring:  `"health":"green"`,
				FailureThreshold: 3,
				SuccessThreshold: 2,
			},
			{
				ID:      "redis-tcp",
				Kind:    monitor.ProbeTCP,
				Address: tcpLn.Addr().String(),
			},
		},
	})
	if err != nil {
		t.Fatalf("monitor.New: %v", err)
	}

	eng.SweepOnce(context.Background())
	reps := eng.Reports()
	if reps[0].State != monitor.StateUp || reps[1].State != monitor.StateUp {
		t.Fatalf("expected both targets UP, got %+v", reps)
	}

	healthyHTTP.Store(false)
	eng.SweepOnce(context.Background())
	if eng.Reports()[0].State != monitor.StateDegraded || len(eng.Incidents()) != 0 {
		t.Fatalf("expected DEGRADED without incident on fail #1, got state=%s", eng.Reports()[0].State)
	}
	eng.SweepOnce(context.Background())
	if eng.Reports()[0].State != monitor.StateDegraded || len(eng.Incidents()) != 0 {
		t.Fatalf("expected DEGRADED without incident on fail #2")
	}
	eng.SweepOnce(context.Background())
	if eng.Reports()[0].State != monitor.StateDown || len(eng.Incidents()) != 1 || !eng.Incidents()[0].Open {
		t.Fatalf("expected DOWN with 1 open incident on fail #3, got state=%s inc=%+v", eng.Reports()[0].State, eng.Incidents())
	}

	healthyHTTP.Store(true)
	eng.SweepOnce(context.Background())
	if eng.Reports()[0].State != monitor.StateDown {
		t.Fatalf("expected hysteresis to hold DOWN after 1st pass, got %s", eng.Reports()[0].State)
	}
	eng.SweepOnce(context.Background())
	if eng.Reports()[0].State != monitor.StateUp || eng.Incidents()[0].Open {
		t.Fatalf("expected UP and resolved incident after 2nd pass, got state=%s inc=%+v", eng.Reports()[0].State, eng.Incidents())
	}

	alertsMu.Lock()
	if len(alertTransitions) != 2 || alertTransitions[0] != monitor.StateDown || alertTransitions[1] != monitor.StateUp {
		t.Fatalf("expected [DOWN, UP] alert transitions, got %v", alertTransitions)
	}
	alertsMu.Unlock()

	statusSrv := httptest.NewServer(eng.HTTPHandler())
	defer statusSrv.Close()

	resp, err := http.Get(statusSrv.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(eng.PrometheusMetrics(), `uptime_target_up{target="checkout-api"`) {
		t.Fatalf("unexpected Prometheus exposition:\n%s", eng.PrometheusMetrics())
	}
}
