package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jmjlabs/net-uptime-monitor/internal/demo"
	"github.com/jmjlabs/net-uptime-monitor/internal/monitor"
)

func main() {
	runDemo := flag.Bool("demo", false, "run self-contained synthetic SLA, flap debounce & Prometheus walkthrough and exit")
	listenAddr := flag.String("listen", ":8095", "HTTP status API & Prometheus /metrics listen address")
	httpTargets := flag.String("http-targets", "https://example.com", "comma-separated HTTP/HTTPS URLs to monitor")
	tcpTargets := flag.String("tcp-targets", "", "comma-separated TCP host:port endpoints to monitor")
	tlsTargets := flag.String("tls-targets", "", "comma-separated TLS host:port endpoints to check X.509 expiry")
	interval := flag.Duration("interval", 15*time.Second, "probe sweep interval")
	timeout := flag.Duration("timeout", 5*time.Second, "per-probe timeout")
	failThresh := flag.Int("fail-threshold", 3, "consecutive failures before opening DOWN incident")
	passThresh := flag.Int("pass-threshold", 2, "consecutive passes before resolving DOWN incident")
	webhookURL := flag.String("webhook-url", "", "optional HTTP POST webhook URL for incident alerts")
	once := flag.Bool("once", false, "execute a single probe sweep, print JSON status, and exit")
	shutdownTimeout := flag.Duration("shutdown-timeout", 10*time.Second, "graceful drain timeout")
	flag.Parse()

	if *runDemo {
		if err := demo.RunCLI(os.Stdout); err != nil {
			os.Exit(1)
		}
		return
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	targets := buildCLITargets(*httpTargets, *tcpTargets, *tlsTargets, *interval, *timeout, *failThresh, *passThresh)
	if len(targets) == 0 {
		logger.Error("at least one target must be configured")
		os.Exit(2)
	}

	eng, err := monitor.New(monitor.Config{
		Targets:   targets,
		WindowCap: 120,
		OnAlert: func(inc monitor.Incident, st monitor.State) {
			logger.Warn("incident_transition", "id", inc.ID, "target", inc.TargetID, "state", st, "cause", inc.Cause)
			if *webhookURL != "" {
				postWebhook(*webhookURL, inc, st)
			}
		},
	})
	if err != nil {
		logger.Error("failed to initialize monitor engine", "error", err)
		os.Exit(1)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	eng.SweepOnce(ctx)
	if *once {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(eng.Reports())
		return
	}

	go func() {
		ticker := time.NewTicker(*interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				eng.SweepOnce(ctx)
			}
		}
	}()

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           eng.HTTPHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		logger.Info("uptime monitor started", "listen", *listenAddr, "targets", len(targets))
		if sErr := srv.ListenAndServe(); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			logger.Error("http server error", "error", sErr)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	sCtx, sCancel := context.WithTimeout(context.Background(), *shutdownTimeout)
	defer sCancel()
	_ = srv.Shutdown(sCtx)
}

func buildCLITargets(httpCSV, tcpCSV, tlsCSV string, iv, to time.Duration, failT, passT int) []monitor.Target {
	var out []monitor.Target
	addGroup := func(csv string, kind monitor.ProbeKind) {
		for _, raw := range strings.Split(csv, ",") {
			addr := strings.TrimSpace(raw)
			if addr == "" {
				continue
			}
			out = append(out, monitor.Target{
				ID:               string(kind) + ":" + addr,
				Kind:             kind,
				Address:          addr,
				Interval:         iv,
				Timeout:          to,
				FailureThreshold: failT,
				SuccessThreshold: passT,
			})
		}
	}
	addGroup(httpCSV, monitor.ProbeHTTP)
	addGroup(tcpCSV, monitor.ProbeTCP)
	addGroup(tlsCSV, monitor.ProbeTLS)
	return out
}

func postWebhook(url string, inc monitor.Incident, st monitor.State) {
	payload, _ := json.Marshal(map[string]any{
		"state":    st,
		"incident": inc,
	})
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Post(url, "application/json", bytes.NewReader(payload))
	if err == nil {
		_ = resp.Body.Close()
	}
}
