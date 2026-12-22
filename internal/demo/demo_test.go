package demo

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestUptimeMonitorDemoEngine(t *testing.T) {
	eng := NewEngine()
	_ = eng.Execute(Request{SweepRounds: 2})
	raw := eng.DispatchJSON(`{"action":"toggle_fault","toggle_index":0,"sweep_rounds":3}`)

	var res Response
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if len(res.Incidents) != 1 || !res.Incidents[0].Open || res.Targets[0].State != "DOWN" {
		t.Fatalf("expected storefront-https DOWN with open incident, got state=%s inc=%+v", res.Targets[0].State, res.Incidents)
	}

	var buf bytes.Buffer
	if err := RunCLI(&buf); err != nil {
		t.Fatalf("RunCLI: %v", err)
	}
	if !strings.Contains(buf.String(), "uptime_target_availability_ratio") {
		t.Fatalf("expected Prometheus gauges in CLI walkthrough")
	}
}
