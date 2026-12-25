package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func startJoinedTestNode(t *testing.T, m *Panel) (node *Panel, nodeID string, stop func()) {
	t.Helper()
	rr := callHandler(m.handleNodes, http.MethodPost, "/api/nodes", map[string]any{
		"name": "OS", "node_host": "node.example.com", "port": 8443, "sni": "www.example.com", "bootstrap": true,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create node: %d %s", rr.Code, rr.Body.String())
	}
	var created struct {
		Node      map[string]any `json:"node"`
		JoinToken string         `json:"join_token"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	nodeID, _ = created.Node["id"].(string)
	if nodeID == "" || created.JoinToken == "" {
		t.Fatalf("bad create node response: %s", rr.Body.String())
	}
	srv := httptest.NewServer(m.webHandler())
	node = newManagedNodePanel(t, false)
	node.nodeMasterURL = srv.URL
	node.nodeJoinToken = created.JoinToken
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { node.runNodeAgent(ctx); close(done) }()
	stop = func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Log("node agent did not stop in time")
		}
		srv.Close()
	}
	t.Cleanup(stop)
	waitFor(t, 8*time.Second, "node join", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		n := m.findNodeLocked(nodeID)
		return n != nil && n.KnownHash != "" && len(n.Inbounds) == 1 && nodeOnline(n, time.Now().Unix())
	})
	return node, nodeID, stop
}

func TestSubscriptionLimitsApplyToLocalAndRemote(t *testing.T) {
	now := time.Now().Unix()
	m := makeTestPanel(t, now)
	m.State.Settings.LineName = "OC"
	node, nodeID, _ := startJoinedTestNode(t, m)

	rr := callHandler(m.handleSubscriptions, http.MethodPost, "/api/subscriptions", map[string]any{
		"name": "家庭", "group_name": "家人们", "lines": []string{LocalLineID, nodeID},
		"expire_days": 30, "quota_gb": 10, "reset_period": "30d",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create subscription: %d %s", rr.Code, rr.Body.String())
	}
	var created struct {
		Subscription map[string]any `json:"subscription"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	subID, _ := created.Subscription["id"].(string)
	if subID == "" {
		t.Fatalf("missing sub id: %s", rr.Body.String())
	}
	// New subscription limits cover both the local client and the remote client.
	m.mu.Lock()
	local := findClientByName(m.State.Clients, "家庭")
	if local == nil || local.QuotaBytes != 10*oneGB || local.ResetPeriod != ResetPeriod30d || local.ExpireAt < time.Now().Unix()+29*86400 {
		m.mu.Unlock()
		t.Fatalf("local limits not applied: %+v", local)
	}
	m.mu.Unlock()
	waitFor(t, 8*time.Second, "remote client created with limits", func() bool {
		node.mu.Lock()
		defer node.mu.Unlock()
		c := findClientByName(node.State.Clients, "家庭")
		return c != nil && c.QuotaBytes == 10*oneGB && c.ResetPeriod == ResetPeriod30d && c.ExpireAt > time.Now().Unix()+29*86400
	})

	// Updating the subscription limits with apply_limits=true overwrites both.
	before := time.Now().Unix()
	rr = callHandler(m.handleSubscriptionItem, http.MethodPost, "/api/subscriptions/"+subID+"/update", map[string]any{
		"expire_days": 7, "quota_gb": 25, "reset_period": "month", "apply_limits": true,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("apply subscription limits: %d %s", rr.Code, rr.Body.String())
	}
	m.mu.Lock()
	local = findClientByName(m.State.Clients, "家庭")
	if local == nil || local.QuotaBytes != 25*oneGB || local.ResetPeriod != ResetPeriodMonth || local.ExpireAt < before+7*86400-10 || local.ExpireAt > before+7*86400+10 {
		m.mu.Unlock()
		t.Fatalf("local limits not overwritten: %+v", local)
	}
	m.mu.Unlock()
	waitFor(t, 8*time.Second, "remote client limits overwritten", func() bool {
		node.mu.Lock()
		defer node.mu.Unlock()
		c := findClientByName(node.State.Clients, "家庭")
		return c != nil && c.QuotaBytes == 25*oneGB && c.ResetPeriod == ResetPeriodMonth &&
			c.ExpireAt > before+7*86400-10 && c.ExpireAt < before+7*86400+30
	})

	// Updating only metadata without apply_limits keeps each line's limits.
	rr = callHandler(m.handleSubscriptionItem, http.MethodPost, "/api/subscriptions/"+subID+"/update", map[string]any{
		"note": "仅改备注",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("update note: %d %s", rr.Code, rr.Body.String())
	}
	m.mu.Lock()
	local = findClientByName(m.State.Clients, "家庭")
	if local == nil || local.QuotaBytes != 25*oneGB {
		m.mu.Unlock()
		t.Fatalf("limits changed without apply_limits: %+v", local)
	}
	m.mu.Unlock()
}

func TestRemoteNodeConfigAndLogs(t *testing.T) {
	now := time.Now().Unix()
	m := makeTestPanel(t, now)
	m.State.Settings.LineName = "OC"
	node, nodeID, _ := startJoinedTestNode(t, m)

	// Direct node command helpers: logs ring retains 500, Tail returns the requested slice.
	node.xray.logs = newRingLog(500)
	for i := 0; i < 520; i++ {
		node.xray.logs.Add("[Info] line")
	}
	node.xray.logs.Add("[Warning] slow dial")
	node.xray.logs.Add("[Error] failed to dial")
	if got := node.xray.logs.Count(); got != 500 {
		t.Fatalf("ring count = %d, want 500", got)
	}
	raw, err := node.nodeGetLogs(json.RawMessage(`{"lines":200,"level":"warn"}`))
	if err != nil {
		t.Fatalf("nodeGetLogs: %v", err)
	}
	var logsResp nodeLogsResponse
	if err := json.Unmarshal(raw, &logsResp); err != nil {
		t.Fatal(err)
	}
	if len(logsResp.Logs) != 2 || !strings.Contains(logsResp.Logs[0], "Warning") || !strings.Contains(logsResp.Logs[1], "Error") || logsResp.BufferedLines != 500 {
		t.Fatalf("unexpected filtered logs: %+v", logsResp)
	}

	// Master fetches remote logs through the node command channel.
	rr := callHandler(func(w http.ResponseWriter, r *http.Request) {
		m.handleNodeLogs(w, r, nodeID)
	}, http.MethodGet, "/api/nodes/"+nodeID+"/logs?lines=200&level=error", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("master node logs: %d %s", rr.Code, rr.Body.String())
	}
	var masterLogs struct {
		Logs          []string `json:"logs"`
		BufferedLines int      `json:"buffered_lines"`
		Level         string   `json:"level"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &masterLogs); err != nil {
		t.Fatal(err)
	}
	if len(masterLogs.Logs) != 1 || !strings.Contains(masterLogs.Logs[0], "Error") || masterLogs.Level != "error" {
		t.Fatalf("master logs wrong: %s", rr.Body.String())
	}

	// Read global config from the remote node.
	rr = callHandler(func(w http.ResponseWriter, r *http.Request) {
		m.handleNodeGlobalConfig(w, r, nodeID)
	}, http.MethodGet, "/api/nodes/"+nodeID+"/global-config", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("get remote global config: %d %s", rr.Code, rr.Body.String())
	}
	var cfgView struct {
		Config     map[string]any  `json:"config"`
		Overridden map[string]bool `json:"overridden"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &cfgView); err != nil {
		t.Fatal(err)
	}
	if _, ok := cfgView.Config["log"]; !ok {
		t.Fatalf("missing log in remote config: %s", rr.Body.String())
	}

	// Write global config through the master; node validates, applies and stores Advanced.
	rr = callHandler(func(w http.ResponseWriter, r *http.Request) {
		m.handleNodeGlobalConfig(w, r, nodeID)
	}, http.MethodPost, "/api/nodes/"+nodeID+"/global-config", map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"dns":       map[string]any{},
		"routing":   map[string]any{"rules": []any{}},
		"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("set remote global config: %d %s", rr.Code, rr.Body.String())
	}
	node.mu.Lock()
	adv := node.State.Advanced
	node.mu.Unlock()
	if adv == nil || !strings.Contains(string(adv.Log), "warning") {
		t.Fatalf("node advanced config not updated: %+v", adv)
	}

	// Inbound update must refuse removing an inbound still referenced by clients.
	node.mu.Lock()
	boundKey := node.State.Inbounds[0].Key
	node.State.Clients = []*Client{{ID: "bound-1", Name: "bound", Inbound: boundKey, Enable: true, Token: "tok-bound"}}
	node.mu.Unlock()
	invalid := `[{"key":"other","name":"other","protocol":"vless","port":8444,"enable":true,"settings":{},"streamSettings":{},"sniffing":{}}]`
	rr = callHandler(func(w http.ResponseWriter, r *http.Request) {
		m.handleNodeInbounds(w, r, nodeID)
	}, http.MethodPost, "/api/nodes/"+nodeID+"/inbounds", json.RawMessage(invalid))
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), boundKey) {
		t.Fatalf("expected inbound removal rejection, got %d %s", rr.Code, rr.Body.String())
	}
}

func TestSnapshotDeleteBackupSanitizeAndRebind(t *testing.T) {
	now := time.Now().Unix()
	p := makeTestPanel(t, now)
	p.State.Federation = &Federation{
		Nodes: []*Node{{
			ID: "node-os", Name: "OS", JoinedAt: now - 100, LastSeen: now, KnownHash: "h1", SecretHash: "secret-hash",
			Conflict: true, InflightCommandID: "cmd-old", InflightSince: now - 5, LiveReport: &NodeReport{Now: now},
		}},
		Subscriptions: []*Subscription{{
			ID: "sub-1", Name: "家庭", GroupName: "家人们", Token: "sub-token",
			Lines: []*SubscriptionLine{
				{LineID: LocalLineID, ClientID: "old-local-id", ClientName: "dan"},
				{LineID: "node-os", ClientID: "remote-c1", ClientName: "家庭"},
				{LineID: LocalLineID, ClientID: "gone-id", ClientName: "已删除"},
			},
		}},
		Commands: []*NodeCommand{{ID: "cmd-old", NodeID: "node-os", Type: cmdDeleteClient, Status: cmdStatusSent}},
	}
	p.State.Clients[0].ID = "new-local-id"
	p.State.Clients[0].Name = "dan"
	p.State.Clients[1].SubscriptionName = "陈旧订阅"

	// Backup restore validation clears stale runtime fields/commands.
	b, _ := json.Marshal(p.State)
	var restored State
	if err := json.Unmarshal(b, &restored); err != nil {
		t.Fatal(err)
	}
	if err := prepareRestoredState(&restored, p.State.Settings); err != nil {
		t.Fatalf("prepareRestoredState: %v", err)
	}
	if restored.Federation == nil || len(restored.Federation.Commands) != 0 {
		t.Fatalf("commands not cleared: %+v", restored.Federation)
	}
	n := restored.Federation.Nodes[0]
	if n.Conflict || n.InflightCommandID != "" || n.LiveReport != nil || n.LastSeen != 0 {
		t.Fatalf("node runtime state not cleared: %+v", n)
	}
	// A joined node without credentials must be rejected.
	bad := *n
	bad.SecretHash = ""
	badState := restored
	badState.Federation = &Federation{Nodes: []*Node{&bad}}
	if err := prepareRestoredState(&badState, p.State.Settings); err == nil {
		t.Fatal("expected missing node credentials to be rejected")
	}

	// Restoring rebinds local subscription lines by name and keeps remote bindings.
	p2 := makeTestPanel(t, now)
	p2.State = &restored
	p2.reconcileLocalSubscriptionBindingsLocked()
	sub := p2.State.Federation.Subscriptions[0]
	if len(sub.Lines) != 2 {
		t.Fatalf("expected 2 bindings after reconcile, got %+v", sub.Lines)
	}
	if sub.Lines[0].LineID != LocalLineID || sub.Lines[0].ClientID != p2.State.Clients[0].ID || sub.Lines[0].ClientName != "dan" {
		t.Fatalf("local binding not rebound: %+v", sub.Lines[0])
	}
	if sub.Lines[1].LineID != "node-os" || sub.Lines[1].ClientID != "remote-c1" {
		t.Fatalf("remote binding changed: %+v", sub.Lines[1])
	}
	if p2.State.Clients[0].SubscriptionName != "家庭" || p2.State.Clients[0].GroupName != "家人们" {
		t.Fatalf("local client subscription metadata not synced: %+v", p2.State.Clients[0])
	}
	if p2.State.Clients[1].SubscriptionName != "" {
		t.Fatalf("stale subscription name not cleared: %+v", p2.State.Clients[1])
	}

	// Snapshot delete removes only the selected file.
	rr := callHandler(p.handleSnapshots, http.MethodPost, "/api/snapshots", map[string]any{"reason": "测试删除"})
	if rr.Code != http.StatusOK {
		t.Fatalf("create snapshot: %d %s", rr.Code, rr.Body.String())
	}
	var snapResp struct {
		ID        string         `json:"id"`
		Snapshots []snapshotMeta `json:"snapshots"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &snapResp); err != nil {
		t.Fatal(err)
	}
	before := len(p.listSnapshots())
	rr = callHandler(p.handleSnapshotItem, http.MethodPost, "/api/snapshots/"+snapResp.ID+"/delete", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete snapshot: %d %s", rr.Code, rr.Body.String())
	}
	if got := len(p.listSnapshots()); got != before-1 {
		t.Fatalf("snapshot count = %d, want %d", got, before-1)
	}
	rr = callHandler(p.handleSnapshotItem, http.MethodPost, "/api/snapshots/"+snapResp.ID+"/delete", nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("deleting missing snapshot = %d, want 404", rr.Code)
	}
	rr = callHandler(p.handleSnapshotItem, http.MethodPost, "/api/snapshots/bad-id/delete", nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("invalid snapshot id = %d, want 400", rr.Code)
	}
}

func TestTrafficAggregatesLocalAndRemoteLines(t *testing.T) {
	now := time.Now().Unix()
	p := makeTestPanel(t, now)
	p.State.Settings.LineName = "OC"
	remoteClient := &Client{ID: "remote-c1", Name: "家庭", Inbound: "reality", Token: "tok-r", Enable: true, CreatedAt: now - 10, SortOrder: 1}
	p.State.Federation = &Federation{
		Nodes: []*Node{{
			ID: "node-os", Name: "OS", NodeHost: "node.example.com", NodeHostEffective: "node.example.com",
			JoinedAt: now - 100, LastSeen: now, KnownHash: "h", SecretHash: "sh", Xray: XrayStatus{Running: true, Version: "test"},
			Clients: []*Client{remoteClient},
		}},
	}
	p.traffic.AddBatch(now, map[string][2]int64{
		p.State.Clients[0].ID: {100, 1000},
		"remote-c1":           {200, 2000},
	})

	rr := callHandler(p.handleTraffic, http.MethodGet, "/api/traffic?range=1d", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("traffic all: %d %s", rr.Code, rr.Body.String())
	}
	var all struct {
		Summary map[string]int64 `json:"summary"`
		Lines   []map[string]any `json:"lines"`
		Clients []map[string]any `json:"clients"`
		Points  []map[string]any `json:"points"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &all); err != nil {
		t.Fatal(err)
	}
	if len(all.Lines) != 2 || len(all.Clients) != 3 {
		t.Fatalf("unexpected all traffic shape: lines=%d clients=%d", len(all.Lines), len(all.Clients))
	}
	if all.Summary["up"] != 300 || all.Summary["down"] != 3000 || all.Summary["total"] != 3300 {
		t.Fatalf("all summary wrong: %+v", all.Summary)
	}
	var remoteLine map[string]any
	for _, ln := range all.Lines {
		if ln["id"] == "node-os" {
			remoteLine = ln
		}
	}
	if remoteLine == nil || remoteLine["name"] != "OS" || remoteLine["line_type"] != "node" || remoteLine["online"] != true || remoteLine["total"].(float64) != 2200 {
		t.Fatalf("remote line row wrong: %+v", remoteLine)
	}

	rr = callHandler(p.handleTraffic, http.MethodGet, "/api/traffic?range=1d&line=node-os", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("traffic line: %d %s", rr.Code, rr.Body.String())
	}
	var remoteView struct {
		Summary map[string]int64 `json:"summary"`
		Clients []map[string]any `json:"clients"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &remoteView); err != nil {
		t.Fatal(err)
	}
	if remoteView.Summary["up"] != 200 || remoteView.Summary["down"] != 2000 || len(remoteView.Clients) != 1 || remoteView.Clients[0]["id"] != "remote-c1" || remoteView.Clients[0]["line_name"] != "OS" {
		t.Fatalf("line-filtered traffic wrong: %s", rr.Body.String())
	}

	rr = callHandler(p.handleTraffic, http.MethodGet, "/api/traffic?line=local&client=remote-c1", nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("client outside line should be rejected, got %d %s", rr.Code, rr.Body.String())
	}

	// Report diff only counts positive deltas and ignores counter resets.
	old := []*Client{{ID: "remote-c1", UsedUp: 100, UsedDown: 200}, {ID: "reset-c", UsedUp: 500, UsedDown: 500}}
	rep := []*Client{{ID: "remote-c1", UsedUp: 140, UsedDown: 250}, {ID: "reset-c", UsedUp: 10, UsedDown: 20}}
	deltas := diffReportUsage(old, rep)
	if len(deltas) != 1 || deltas["remote-c1"] != [2]int64{40, 50} {
		t.Fatalf("diffReportUsage = %+v", deltas)
	}
	p.recordRemoteTrafficDeltas(deltas)
	rr = callHandler(p.handleTraffic, http.MethodGet, "/api/traffic?range=1d&line=node-os", nil)
	if err := json.Unmarshal(rr.Body.Bytes(), &remoteView); err != nil {
		t.Fatal(err)
	}
	if remoteView.Summary["up"] != 240 || remoteView.Summary["down"] != 2050 {
		t.Fatalf("remote delta not accumulated: %+v", remoteView.Summary)
	}

	// Overview exposes aggregated node view for the home page.
	rr = callHandler(p.handleOverview, http.MethodGet, "/api/overview", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("overview: %d %s", rr.Code, rr.Body.String())
	}
	var ov struct {
		Nodes []struct {
			ID      string           `json:"id"`
			Name    string           `json:"name"`
			Online  bool             `json:"online"`
			Clients []map[string]any `json:"clients"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &ov); err != nil {
		t.Fatal(err)
	}
	if len(ov.Nodes) != 1 || ov.Nodes[0].ID != "node-os" || !ov.Nodes[0].Online || len(ov.Nodes[0].Clients) != 1 {
		t.Fatalf("overview nodes wrong: %+v", ov.Nodes)
	}
}
