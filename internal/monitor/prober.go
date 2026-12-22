package monitor

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// ProbeKind enumerates supported synthetic endpoint check protocols.
type ProbeKind string

// Supported synthetic check modes.
const (
	ProbeHTTP ProbeKind = "http"
	ProbeTCP  ProbeKind = "tcp"
	ProbeTLS  ProbeKind = "tls"
)

// Target defines a monitored service endpoint, assertions, and flap thresholds.
type Target struct {
	ID               string        `json:"id"`
	Kind             ProbeKind     `json:"kind"`
	Address          string        `json:"address"`
	ExpectStatus     int           `json:"expect_status,omitempty"`
	ExpectSubstring  string        `json:"expect_substring,omitempty"`
	MinCertDaysValid int           `json:"min_cert_days_valid,omitempty"`
	Interval         time.Duration `json:"interval_ns,omitempty"`
	Timeout          time.Duration `json:"timeout_ns,omitempty"`
	FailureThreshold int           `json:"failure_threshold"`
	SuccessThreshold int           `json:"success_threshold"`
}

// CheckSample records the raw measurement of a single synthetic probe execution.
type CheckSample struct {
	TargetID      string    `json:"target_id"`
	Timestamp     time.Time `json:"timestamp"`
	Healthy       bool      `json:"healthy"`
	LatencyMs     float64   `json:"latency_ms"`
	StatusCode    int       `json:"status_code,omitempty"`
	CertDaysLeft  int       `json:"cert_days_left,omitempty"`
	FailureReason string    `json:"failure_reason,omitempty"`
}

// ProberFunc executes a single check against a Target.
type ProberFunc func(ctx context.Context, t Target, now time.Time) CheckSample

// DefaultProber performs live network HTTP/HTTPS, TCP connect, and TLS X.509 expiry checks.
func DefaultProber(ctx context.Context, t Target, now time.Time) CheckSample {
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	pCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	switch t.Kind {
	case ProbeTCP:
		d := &net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(pCtx, "tcp", t.Address)
		lat := float64(time.Since(start).Microseconds()) / 1000.0
		if err != nil {
			return CheckSample{
				TargetID:      t.ID,
				Timestamp:     now,
				Healthy:       false,
				LatencyMs:     lat,
				FailureReason: err.Error(),
			}
		}
		_ = conn.Close()
		return CheckSample{
			TargetID:  t.ID,
			Timestamp: now,
			Healthy:   true,
			LatencyMs: lat,
		}

	case ProbeTLS:
		d := &net.Dialer{Timeout: timeout}
		host, _, err := net.SplitHostPort(t.Address)
		if err != nil {
			host = t.Address
		}
		conn, err := tls.DialWithDialer(d, "tcp", t.Address, &tls.Config{ServerName: host})
		lat := float64(time.Since(start).Microseconds()) / 1000.0
		if err != nil {
			return CheckSample{
				TargetID:      t.ID,
				Timestamp:     now,
				Healthy:       false,
				LatencyMs:     lat,
				FailureReason: err.Error(),
			}
		}
		st := conn.ConnectionState()
		_ = conn.Close()

		daysLeft := -1
		if len(st.PeerCertificates) > 0 {
			leaf := st.PeerCertificates[0]
			daysLeft = int(leaf.NotAfter.Sub(now).Hours() / 24.0)
		}
		minDays := t.MinCertDaysValid
		if minDays <= 0 {
			minDays = 7
		}
		if daysLeft < minDays {
			return CheckSample{
				TargetID:      t.ID,
				Timestamp:     now,
				Healthy:       false,
				LatencyMs:     lat,
				CertDaysLeft:  daysLeft,
				FailureReason: fmt.Sprintf("certificate expires in %d days (threshold %d)", daysLeft, minDays),
			}
		}
		return CheckSample{
			TargetID:     t.ID,
			Timestamp:    now,
			Healthy:      true,
			LatencyMs:    lat,
			CertDaysLeft: daysLeft,
		}

	default: // ProbeHTTP
		client := &http.Client{Timeout: timeout}
		req, err := http.NewRequestWithContext(pCtx, http.MethodGet, t.Address, nil)
		if err != nil {
			return CheckSample{
				TargetID:      t.ID,
				Timestamp:     now,
				Healthy:       false,
				FailureReason: err.Error(),
			}
		}
		req.Header.Set("User-Agent", "net-uptime-monitor/1.0")
		resp, err := client.Do(req)
		lat := float64(time.Since(start).Microseconds()) / 1000.0
		if err != nil {
			return CheckSample{
				TargetID:      t.ID,
				Timestamp:     now,
				Healthy:       false,
				LatencyMs:     lat,
				FailureReason: err.Error(),
			}
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		_ = resp.Body.Close()

		certDays := 0
		if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
			certDays = int(resp.TLS.PeerCertificates[0].NotAfter.Sub(now).Hours() / 24.0)
		}

		wantStatus := t.ExpectStatus
		if wantStatus == 0 {
			wantStatus = http.StatusOK
		}
		if resp.StatusCode != wantStatus {
			return CheckSample{
				TargetID:      t.ID,
				Timestamp:     now,
				Healthy:       false,
				LatencyMs:     lat,
				StatusCode:    resp.StatusCode,
				CertDaysLeft:  certDays,
				FailureReason: fmt.Sprintf("unexpected HTTP status %d (want %d)", resp.StatusCode, wantStatus),
			}
		}
		if t.ExpectSubstring != "" && !strings.Contains(string(bodyBytes), t.ExpectSubstring) {
			return CheckSample{
				TargetID:      t.ID,
				Timestamp:     now,
				Healthy:       false,
				LatencyMs:     lat,
				StatusCode:    resp.StatusCode,
				CertDaysLeft:  certDays,
				FailureReason: fmt.Sprintf("body missing expected substring %q", t.ExpectSubstring),
			}
		}
		if t.MinCertDaysValid > 0 && resp.TLS != nil && certDays < t.MinCertDaysValid {
			return CheckSample{
				TargetID:      t.ID,
				Timestamp:     now,
				Healthy:       false,
				LatencyMs:     lat,
				StatusCode:    resp.StatusCode,
				CertDaysLeft:  certDays,
				FailureReason: fmt.Sprintf("TLS certificate expires in %d days (< %d)", certDays, t.MinCertDaysValid),
			}
		}

		return CheckSample{
			TargetID:     t.ID,
			Timestamp:    now,
			Healthy:      true,
			LatencyMs:    lat,
			StatusCode:   resp.StatusCode,
			CertDaysLeft: certDays,
		}
	}
}

// ValidateTarget normalizes default thresholds and verifies required fields.
func ValidateTarget(t *Target) error {
	t.ID = strings.TrimSpace(t.ID)
	t.Address = strings.TrimSpace(t.Address)
	if t.ID == "" || t.Address == "" {
		return errors.New("target requires non-empty id and address")
	}
	if t.Kind == "" {
		t.Kind = ProbeHTTP
	}
	if t.FailureThreshold <= 0 {
		t.FailureThreshold = 3
	}
	if t.SuccessThreshold <= 0 {
		t.SuccessThreshold = 2
	}
	if t.Interval <= 0 {
		t.Interval = 15 * time.Second
	}
	if t.Timeout <= 0 {
		t.Timeout = 5 * time.Second
	}
	return nil
}
