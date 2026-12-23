package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	statePath := flag.String("state", envOr("PANEL_STATE", "/etc/xray/panel.json"), "path to the panel state file")
	probe := flag.String("probe-stats", "", "debug: query Xray StatsService at this address and print counters")
	hashPW := flag.String("hash-password", "", "print a bcrypt hash for the given password and exit")
	flag.Parse()

	if *hashPW != "" {
		h, err := bcrypt.GenerateFromPassword([]byte(*hashPW), bcrypt.DefaultCost)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(string(h))
		return
	}

	if *probe != "" {
		m, err := probeStats(*probe)
		if err != nil {
			log.Fatalf("probe: %v", err)
		}
		for k, v := range m {
			fmt.Printf("%s %d\n", k, v)
		}
		return
	}

	st, err := loadState(*statePath)
	if err != nil {
		log.Fatalf("load state %s: %v", *statePath, err)
	}
	normalizeSettings(&st.Settings)
	_, codeGenerated := ensureSecurityCode(&st.Settings)

	trafficPath := envOr("PANEL_TRAFFIC", filepath.Join(filepath.Dir(*statePath), "traffic_history.json"))
	traffic := loadTrafficStore(trafficPath)

	p := &Panel{
		statePath:  *statePath,
		State:      st,
		xray:       NewXray(st.Settings.XrayBin, st.Settings.XrayConfig),
		traffic:    traffic,
		loginFails: map[string][]time.Time{},
	}
	if codeGenerated {
		if err := p.saveLocked(); err != nil {
			log.Fatalf("save generated security code to %s: %v", *statePath, err)
		}
	}

	log.Printf("xray-lite-panel starting: state=%s traffic_history=%s xray=%q", *statePath, trafficPath, p.xray.Status().Version)
	logPanelSecurityCode(st.Settings.PanelBasePath, codeGenerated)
	if err := p.reload("startup"); err != nil {
		log.Fatalf("initial config apply: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.statsLoop(ctx)

	panelSrv := &http.Server{Addr: st.Settings.PanelListen, Handler: p.webHandler(), ReadHeaderTimeout: 10 * time.Second}
	subSrv := &http.Server{Addr: st.Settings.SubListen, Handler: p.subHandler(), ReadHeaderTimeout: 10 * time.Second}

	errCh := make(chan error, 2)
	go func() {
		log.Printf("panel listening on %s (base path %q)", st.Settings.PanelListen, st.Settings.PanelBasePath)
		if err := panelSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- fmt.Errorf("panel server: %w", err)
		}
	}()
	go func() {
		log.Printf("subscription server listening on %s (path %q)", st.Settings.SubListen, st.Settings.SubPath)
		if err := subSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- fmt.Errorf("subscription server: %w", err)
		}
	}()

	exitCode := 0
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	select {
	case s := <-sigCh:
		log.Printf("received %v, shutting down", s)
	case err := <-errCh:
		log.Printf("fatal: %v", err)
		exitCode = 1
	}

	cancel()
	shCtx, shCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shCancel()
	_ = panelSrv.Shutdown(shCtx)
	_ = subSrv.Shutdown(shCtx)
	p.xray.Stop()
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}
