package main

import (
	"context"
	"errors"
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

func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}

func main() {
	statePath := flag.String("state", envOr("PANEL_STATE", "/etc/xray/panel.json"), "path to the panel state file")
	probe := flag.String("probe-stats", "", "debug: query Xray StatsService at this address and print counters")
	hashPW := flag.String("hash-password", "", "print a bcrypt hash for the given password and exit")
	makeStandalone := flag.Bool("make-standalone", false, "convert this state into a loopback-only standalone panel (emergency mode for a managed node) and exit")
	restoreNode := flag.Bool("restore-node", false, "restore node role on this state and exit (resume long-polling the master)")
	adminUser := flag.String("admin-user", "", "with -make-standalone: local panel admin username (default admin)")
	adminPass := flag.String("admin-pass", "", "with -make-standalone: local panel admin password (default: generate and print)")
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

	roleEnv := firstEnv("PANEL_ROLE", "ROLE")
	masterURLEnv := normalizeMasterURL(firstEnv("MASTER_URL", "PANEL_MASTER_URL"))
	joinTokenEnv := firstEnv("NODE_JOIN_TOKEN", "PANEL_NODE_JOIN_TOKEN")

	if *makeStandalone {
		st, err := loadState(*statePath)
		if err != nil {
			log.Fatalf("load state %s: %v", *statePath, err)
		}
		generated, err := convertToStandalone(st, *adminUser, *adminPass)
		if err != nil {
			log.Fatalf("make standalone: %v", err)
		}
		normalizeFederation(st)
		if err := saveState(*statePath, st); err != nil {
			log.Fatalf("save state %s: %v", *statePath, err)
		}
		fmt.Println("mode=standalone")
		fmt.Printf("admin_user=%s\n", st.Settings.AdminUser)
		if generated != "" {
			fmt.Printf("admin_pass=%s\n", generated)
		} else {
			fmt.Println("admin_pass=(已按 -admin-pass 设置)")
		}
		fmt.Printf("panel_listen=%s\n", st.Settings.PanelListen)
		fmt.Printf("sub_listen=%s\n", st.Settings.SubListen)
		fmt.Printf("base_path=%s\n", st.Settings.PanelBasePath)
		fmt.Printf("security_code=%s\n", securityCodeFromBasePath(st.Settings.PanelBasePath))
		fmt.Println("本地面板仅监听 127.0.0.1，请重启容器后用 SSH 隧道访问。")
		return
	}
	if *restoreNode {
		st, err := loadState(*statePath)
		if err != nil {
			log.Fatalf("load state %s: %v", *statePath, err)
		}
		if st.Node == nil || st.Node.NodeID == "" || st.Node.NodeSecret == "" {
			log.Fatal("当前 state 没有已加入主控的节点凭据（node_id/node_secret），无法恢复从端模式")
		}
		st.Role = RoleNode
		if err := saveState(*statePath, st); err != nil {
			log.Fatalf("save state %s: %v", *statePath, err)
		}
		fmt.Println("mode=node")
		fmt.Printf("node_id=%s\n", st.Node.NodeID)
		fmt.Printf("master_url=%s\n", st.Node.MasterURL)
		fmt.Println("已恢复从端模式；请重启容器，主控如检测到本地配置分叉会要求选择冲突解决方式。")
		return
	}

	st, err := loadState(*statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && roleEnv == RoleNode {
			// Brand-new node container: no panel.json needed. Start with an empty
			// state; the master's join bootstrap supplies the initial inbound.
			st = &State{
				Version:  1,
				Settings: defaultSettings(),
				Role:     RoleNode,
				Node:     &NodeConfig{MasterURL: masterURLEnv},
			}
			normalizeSettings(&st.Settings)
			normalizeFederation(st)
			if masterURLEnv == "" {
				log.Printf("warning: MASTER_URL is empty; node will wait for a valid MASTER_URL")
			}
			if err := saveState(*statePath, st); err != nil {
				log.Fatalf("create node state %s: %v", *statePath, err)
			}
		} else {
			log.Fatalf("load state %s: %v", *statePath, err)
		}
	}
	normalizeSettings(&st.Settings)
	if st.Role == "" && roleEnv == RoleNode {
		// Existing empty-role state started with ROLE=node becomes a managed node.
		st.Role = RoleNode
		if st.Node == nil {
			st.Node = &NodeConfig{}
		}
		if masterURLEnv != "" {
			st.Node.MasterURL = masterURLEnv
		}
		if err := saveState(*statePath, st); err != nil {
			log.Fatalf("save node role: %v", err)
		}
	}
	role := st.Role
	if role == "" {
		role = RoleStandalone
	}
	// Only the full panel needs a web security code. Node mode never listens on
	// the panel/subscription ports.
	codeGenerated := false
	if role != RoleNode {
		_, codeGenerated = ensureSecurityCode(&st.Settings)
	}

	trafficPath := envOr("PANEL_TRAFFIC", filepath.Join(filepath.Dir(*statePath), "traffic_history.json"))
	traffic := loadTrafficStore(trafficPath)

	p := &Panel{
		statePath:     *statePath,
		State:         st,
		xray:          NewXray(st.Settings.XrayBin, st.Settings.XrayConfig),
		traffic:       traffic,
		loginFails:    map[string][]time.Time{},
		nodeMasterURL: masterURLEnv,
		nodeJoinToken: joinTokenEnv,
	}
	if p.nodeMasterURL == "" && st.Node != nil {
		p.nodeMasterURL = normalizeMasterURL(st.Node.MasterURL)
	}
	if codeGenerated {
		if err := p.saveLocked(); err != nil {
			log.Fatalf("save generated security code to %s: %v", *statePath, err)
		}
	}

	log.Printf("xray-lite-panel starting: role=%s state=%s traffic_history=%s xray=%q", role, *statePath, trafficPath, p.xray.Status().Version)
	if role != RoleNode {
		logPanelSecurityCode(st.Settings.PanelBasePath, codeGenerated)
	}
	if err := p.reload("startup"); err != nil {
		log.Fatalf("initial config apply: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.statsLoop(ctx)

	if role == RoleNode {
		log.Printf("node mode: outbound long-poll to master=%s (panel/subscription ports are NOT listening)", normalizeMasterURL(p.masterBaseURL()))
		go p.runNodeAgent(ctx)
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
		s := <-sigCh
		log.Printf("received %v, shutting down", s)
		cancel()
		p.xray.Stop()
		return
	}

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
