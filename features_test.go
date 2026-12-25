package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

var fakeXrayPath string
var fakeXrayErr error

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "xlp-fake-xray-*")
	if err == nil {
		src := `package main
import (
	"fmt"
	"os"
)
func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version":
			fmt.Println("Xray 0.0-test")
			return
		case "-test":
			return
		}
	}
}
`
		_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fakexray\n\ngo 1.23\n"), 0o600)
		_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600)
		name := "fake-xray"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		fakeXrayPath = filepath.Join(dir, name)
		cmd := exec.Command("go", "build", "-o", fakeXrayPath, ".")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local")
		if out, err := cmd.CombinedOutput(); err != nil {
			fakeXrayErr = fmt.Errorf("%v: %s", err, out)
		}
	}
	code := m.Run()
	if dir != "" {
		_ = os.RemoveAll(dir)
	}
	os.Exit(code)
}

func requireFakeXray(t *testing.T) {
	t.Helper()
	if fakeXrayPath == "" || fakeXrayErr != nil {
		t.Skipf("fake xray helper unavailable: %v", fakeXrayErr)
	}
}

// makeTestPanel creates a valid panel backed by a temp directory and a fake
// xray binary whose "-test" command exits 0. stopAll makes Restart a no-op so
// handler tests never spawn a long-running process.
func makeTestPanel(t *testing.T, now int64) *Panel {
	t.Helper()
	requireFakeXray(t)
	dir := t.TempDir()
	st := testState(now, fakeXrayPath, filepath.Join(dir, "config.json"))
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dir, "panel.json")
	if err := os.WriteFile(statePath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	traffic := loadTrafficStore(filepath.Join(dir, "traffic_history.json"))
	return &Panel{
		statePath: statePath,
		State:     st,
		xray:      &Xray{bin: fakeXrayPath, cfgPath: st.Settings.XrayConfig, logs: newRingLog(200), stopAll: true},
		traffic:   traffic,
		activeSig: activeSignature(st, now),
	}
}

func testState(now int64, xrayBin, xrayConfig string) *State {
	inb := &InboundDef{
		Key:      "reality",
		Name:     "VLESS-Reality-443",
		Protocol: "vless",
		Port:     443,
		Enable:   true,
		Settings: map[string]any{},
		StreamSettings: map[string]any{
			"network":  "tcp",
			"security": "reality",
			"realitySettings": map[string]any{
				"dest":        "www.oracle.com:443",
				"serverNames": []any{"www.oracle.com"},
				"privateKey":  "test-private-key",
				"shortIds":    []any{"9d9e8b306cc132e2"},
			},
		},
		Sniffing: map[string]any{},
		Share: ShareInfo{
			SNI: "www.oracle.com", PublicKey: "pubkey", ShortID: "9d9e8b306cc132e2",
			Fingerprint: "chrome", Flow: "xtls-rprx-vision", SpiderX: "/",
		},
	}
	c1 := &Client{
		ID: "11111111-1111-4111-8111-111111111111", Name: "dan", Inbound: "reality", Token: "tok-dan",
		Enable: true, ExpireAt: now + 10*86400, QuotaBytes: 10 * oneGB,
		UsedUp: oneGB, UsedDown: oneGB, RawUp: 2 * oneGB, RawDown: 3 * oneGB,
		ResetPeriod: ResetPeriod30d, LastResetAt: now, Alias: "春川-Reality",
		CreatedAt: now - 100, SortOrder: 1,
	}
	c2 := &Client{
		ID: "22222222-2222-4222-8222-222222222222", Name: "rong", Inbound: "reality", Token: "tok-rong",
		Enable: false, ExpireAt: now + 5*86400, CreatedAt: now - 50, SortOrder: 2,
	}
	return &State{
		Version: 1,
		Settings: Settings{
			AdminUser: "cloud", AdminPassHash: "hash", SessionSecret: "session-secret",
			PanelListen: "127.0.0.1:2053", PanelBasePath: "/panel",
			SubListen: "127.0.0.1:2096", SubPath: "/sub/",
			PublicHost: "129.154.61.212", SubPublicBase: "https://xrsub.example.com:8443", NodeHost: "oc.example.com",
			XrayBin: xrayBin, XrayConfig: xrayConfig, APIPort: 62789,
		},
		Inbounds: []*InboundDef{inb},
		Clients:  []*Client{c1, c2},
	}
}

func TestAutoResetCycle(t *testing.T) {
	base := time.Date(2026, 1, 15, 12, 0, 0, 0, time.Local)
	now := base.Unix()
	c30 := &Client{ID: "a", Name: "a", ResetPeriod: ResetPeriod30d, LastResetAt: now, UsedUp: 100, UsedDown: 50, RawUp: 1000, RawDown: 2000}
	cMonth := &Client{ID: "b", Name: "b", ResetPeriod: ResetPeriodMonth, LastResetAt: now, UsedUp: 5, UsedDown: 6, RawUp: 7, RawDown: 8, QuotaBytes: 11, Enable: true}
	cNone := &Client{ID: "c", Name: "c", UsedUp: 9, UsedDown: 9}
	p := &Panel{State: &State{Clients: []*Client{c30, cMonth, cNone}}}

	beforeDue := time.Date(2026, 1, 31, 23, 59, 0, 0, time.Local)
	if p.applyDueResetsLocked(beforeDue.Unix()) {
		t.Fatal("unexpected reset before due date")
	}
	if got, want := nextResetAt(c30, beforeDue.Unix()), base.AddDate(0, 0, 30).Unix(); got != want {
		t.Fatalf("30d nextResetAt = %d, want %d", got, want)
	}
	if got, want := nextResetAt(cMonth, beforeDue.Unix()), time.Date(2026, 2, 1, 0, 0, 0, 0, time.Local).Unix(); got != want {
		t.Fatalf("month nextResetAt = %d, want %d", got, want)
	}

	feb1 := time.Date(2026, 2, 1, 0, 1, 0, 0, time.Local).Unix()
	beforeSig := activeSignature(p.State, feb1)
	if !p.applyDueResetsLocked(feb1) {
		t.Fatal("monthly client should be due on Feb 1")
	}
	if cMonth.UsedUp != 0 || cMonth.UsedDown != 0 || cMonth.RawUp != 7 || cMonth.RawDown != 8 || cMonth.LastResetAt != feb1 {
		t.Fatalf("monthly reset wrong: %+v", cMonth)
	}
	if c30.UsedUp != 100 || c30.UsedDown != 50 {
		t.Fatalf("30d client reset too early: %+v", c30)
	}
	if cNone.UsedUp != 9 || cNone.UsedDown != 9 {
		t.Fatalf("no-period client changed: %+v", cNone)
	}
	// Quota was 11, so the client becomes active after reset.
	if cMonth.Status(feb1) != "active" {
		t.Fatalf("status after reset = %s, want active", cMonth.Status(feb1))
	}
	if activeSignature(p.State, feb1) == beforeSig {
		t.Fatal("activeSignature should change after reset activates quota client")
	}

	due30 := base.AddDate(0, 0, 30).Unix()
	if !p.applyDueResetsLocked(due30) {
		t.Fatal("30d client should be due")
	}
	if c30.UsedUp != 0 || c30.UsedDown != 0 || c30.RawUp != 1000 || c30.RawDown != 2000 || c30.LastResetAt != due30 {
		t.Fatalf("30d reset wrong: %+v", c30)
	}
	if got, want := nextResetAt(cMonth, feb1), time.Date(2026, 3, 1, 0, 0, 0, 0, time.Local).Unix(); got != want {
		t.Fatalf("next month = %d, want %d", got, want)
	}
}

func TestPrepareRestoredState(t *testing.T) {
	p := makeTestPanel(t, time.Now().Unix())
	cur := p.State.Settings

	raw, _ := json.Marshal(p.State)
	var restored State
	if err := json.Unmarshal(raw, &restored); err != nil {
		t.Fatal(err)
	}
	restored.Settings.AdminUser = "evil"
	restored.Settings.AdminPassHash = "bad-hash"
	restored.Settings.SessionSecret = "bad-secret"
	restored.Settings.PanelListen = ":9999"
	restored.Settings.PanelBasePath = "/bad"
	restored.Settings.SubListen = ":9998"
	restored.Settings.SubPath = "/badsub/"
	restored.Settings.XrayBin = "/bad/xray"
	restored.Settings.XrayConfig = "/bad/config.json"
	restored.Settings.APIPort = 12345
	restored.Settings.PublicHost = "restored.example.com"
	restored.Settings.SubPublicBase = "https://sub.example.com:8443/"
	restored.Settings.NodeHost = "node.example.com"
	restored.Settings.DefaultGroupName = "恢复默认分组"
	restored.Clients[0].Alias = "恢复别名"

	if err := prepareRestoredState(&restored, cur); err != nil {
		t.Fatalf("prepare valid state: %v", err)
	}
	if restored.Settings.AdminUser != cur.AdminUser || restored.Settings.AdminPassHash != cur.AdminPassHash ||
		restored.Settings.SessionSecret != cur.SessionSecret || restored.Settings.PanelListen != cur.PanelListen ||
		restored.Settings.PanelBasePath != cur.PanelBasePath || restored.Settings.SubListen != cur.SubListen ||
		restored.Settings.SubPath != cur.SubPath || restored.Settings.XrayBin != cur.XrayBin ||
		restored.Settings.XrayConfig != cur.XrayConfig || restored.Settings.APIPort != cur.APIPort {
		t.Fatalf("runtime/auth settings not preserved: %+v", restored.Settings)
	}
	if restored.Settings.PublicHost != "restored.example.com" || restored.Settings.NodeHost != "node.example.com" ||
		restored.Settings.DefaultGroupName != "恢复默认分组" ||
		restored.Settings.SubPublicBase != "https://sub.example.com:8443" || restored.Clients[0].Alias != "恢复别名" {
		t.Fatalf("restorable settings not applied: %+v", restored.Settings)
	}

	badCases := []struct {
		name string
		mod  func(*State)
	}{
		{"bad node host", func(s *State) { s.Settings.NodeHost = "bad host!" }},
		{"bad default group", func(s *State) { s.Settings.DefaultGroupName = strings.Repeat("x", 41) }},
		{"port conflict with api", func(s *State) { s.Inbounds[0].Port = cur.APIPort }},
		{"duplicate inbound port", func(s *State) {
			cp := *s.Inbounds[0]
			cp.Key = "reality2"
			s.Inbounds = append(s.Inbounds, &cp)
		}},
		{"bad reset period", func(s *State) { s.Clients[0].ResetPeriod = "year" }},
		{"duplicate token", func(s *State) { s.Clients[1].Token = s.Clients[0].Token }},
		{"missing inbound", func(s *State) { s.Clients[0].Inbound = "missing" }},
	}
	for _, tc := range badCases {
		var x State
		_ = json.Unmarshal(raw, &x)
		tc.mod(&x)
		if err := prepareRestoredState(&x, cur); err == nil {
			t.Errorf("%s: expected error", tc.name)
		}
	}
}

func TestClientQuickActions(t *testing.T) {
	now := time.Now().Unix()
	p := makeTestPanel(t, now)
	c := p.State.Clients[1] // disabled -> no reload needed

	// Reset usage: Raw counters preserved, history untouched, persisted.
	c.UsedUp, c.UsedDown, c.RawUp, c.RawDown = 100, 50, 1000, 900
	rr := httptest.NewRecorder()
	p.handleClientResetUsage(rr, httptest.NewRequest("POST", "/api/clients/"+c.ID+"/reset-usage", strings.NewReader("{}")), c.ID)
	if rr.Code != 200 {
		t.Fatalf("reset-usage status %d: %s", rr.Code, rr.Body.String())
	}
	if c.UsedUp != 0 || c.UsedDown != 0 || c.RawUp != 1000 || c.RawDown != 900 || c.LastResetAt == 0 {
		t.Fatalf("reset-usage fields wrong: %+v", c)
	}
	disk, err := loadState(p.statePath)
	if err != nil {
		t.Fatal(err)
	}
	if got := disk.Clients[1]; got.UsedUp != 0 || got.RawUp != 1000 {
		t.Fatalf("reset-usage not persisted: %+v", got)
	}

	// Renewal of a finite disabled client extends its existing expiry.
	oldExp := c.ExpireAt
	rr = httptest.NewRecorder()
	p.handleClientRenew(rr, httptest.NewRequest("POST", "/api/clients/"+c.ID+"/renew", strings.NewReader(`{"days":7}`)), c.ID)
	if rr.Code != 200 {
		t.Fatalf("renew status %d: %s", rr.Code, rr.Body.String())
	}
	if c.ExpireAt != oldExp+7*86400 {
		t.Fatalf("renew expire_at = %d, want %d", c.ExpireAt, oldExp+7*86400)
	}
	c.ExpireAt = 0
	rr = httptest.NewRecorder()
	p.handleClientRenew(rr, httptest.NewRequest("POST", "/api/clients/"+c.ID+"/renew", strings.NewReader(`{"days":7}`)), c.ID)
	if rr.Code != 400 {
		t.Fatalf("permanent renew status = %d, want 400", rr.Code)
	}

	// Credential rotation changes both UUID and token, and invalidates old ID.
	oldID, oldToken := c.ID, c.Token
	rr = httptest.NewRecorder()
	p.handleClientRotate(rr, httptest.NewRequest("POST", "/api/clients/"+c.ID+"/rotate", strings.NewReader("{}")), c.ID)
	if rr.Code != 200 {
		t.Fatalf("rotate status %d: %s", rr.Code, rr.Body.String())
	}
	var out struct {
		OK     bool   `json:"ok"`
		ID     string `json:"id"`
		SubURL string `json:"sub_url"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.OK || out.ID == "" || out.ID == oldID {
		t.Fatalf("rotate response wrong: %+v", out)
	}
	if p.findClientLocked(oldID) != nil {
		t.Fatal("old client ID still exists")
	}
	rotated := p.findClientLocked(out.ID)
	if rotated == nil || rotated.Token == oldToken || !strings.Contains(out.SubURL, rotated.Token) {
		t.Fatalf("rotated client wrong: %+v url=%s", rotated, out.SubURL)
	}
	disk, _ = loadState(p.statePath)
	if disk == nil || disk.Clients[1].ID != out.ID || disk.Clients[1].Token == oldToken {
		t.Fatalf("rotate not persisted correctly: %+v", disk.Clients[1])
	}

	// Active quota client: resetting usage reloads Xray (fake helper validates).
	p2 := makeTestPanel(t, now)
	active := p2.State.Clients[0]
	active.UsedUp, active.UsedDown = active.QuotaBytes, 0
	p2.activeSig = activeSignature(p2.State, now)
	if active.Status(now) != "quota" {
		t.Fatalf("setup status = %s, want quota", active.Status(now))
	}
	rr = httptest.NewRecorder()
	p2.handleClientResetUsage(rr, httptest.NewRequest("POST", "/api/clients/"+active.ID+"/reset-usage", strings.NewReader("{}")), active.ID)
	if rr.Code != 200 {
		t.Fatalf("active reset-usage status %d: %s", rr.Code, rr.Body.String())
	}
	if active.Status(time.Now().Unix()) != "active" {
		t.Fatalf("active client status after reset = %s", active.Status(time.Now().Unix()))
	}
	if _, err := os.Stat(p2.State.Settings.XrayConfig); err != nil {
		t.Fatalf("xray config was not written by reload: %v", err)
	}
}

func TestBackupAndSnapshots(t *testing.T) {
	now := time.Now().Unix()
	p := makeTestPanel(t, now)
	p.traffic.AddBatch(now, map[string][2]int64{p.State.Clients[0].ID: {1111, 2222}})

	// 1) Export backup
	rr := httptest.NewRecorder()
	p.handleBackup(rr, httptest.NewRequest("GET", "/api/backup", nil))
	if rr.Code != 200 {
		t.Fatalf("backup status %d: %s", rr.Code, rr.Body.String())
	}
	if cd := rr.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Fatalf("missing attachment header: %q", cd)
	}
	var bundle BackupBundle
	if err := json.Unmarshal(rr.Body.Bytes(), &bundle); err != nil {
		t.Fatalf("decode backup: %v", err)
	}
	if bundle.FormatVersion != 1 || bundle.State == nil || bundle.Traffic == nil || len(bundle.State.Clients) != 2 {
		t.Fatalf("backup content incomplete: %+v", bundle)
	}
	if len(bundle.Traffic.Clients[p.State.Clients[0].ID].Hourly) == 0 {
		t.Fatalf("backup traffic missing hourly data: %+v", bundle.Traffic.Clients[p.State.Clients[0].ID])
	}

	// 2) Create snapshot and verify list
	rr = httptest.NewRecorder()
	p.handleSnapshots(rr, httptest.NewRequest("POST", "/api/snapshots", strings.NewReader(`{"reason":"手动快照"}`)))
	if rr.Code != 200 {
		t.Fatalf("create snapshot status %d: %s", rr.Code, rr.Body.String())
	}
	var snapResp struct {
		OK        bool           `json:"ok"`
		ID        string         `json:"id"`
		Snapshots []snapshotMeta `json:"snapshots"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &snapResp); err != nil {
		t.Fatal(err)
	}
	if !snapResp.OK || snapResp.ID == "" || len(snapResp.Snapshots) != 1 {
		t.Fatalf("snapshot response wrong: %+v", snapResp)
	}

	// Mutate live state after the snapshot: alias, usage counters, admin name.
	// Rolling back should restore alias but keep live usage and current admin.
	p.State.Clients[0].Alias = "changed-later"
	p.State.Clients[0].UsedUp = 42 * oneGB
	p.State.Clients[0].RawUp = 99 * oneGB
	p.State.Settings.AdminUser = "cloud-new"

	rr = httptest.NewRecorder()
	p.handleSnapshotItem(rr, httptest.NewRequest("POST", "/api/snapshots/"+snapResp.ID+"/restore", strings.NewReader("{}")))
	if rr.Code != 200 {
		t.Fatalf("restore snapshot status %d: %s", rr.Code, rr.Body.String())
	}
	c := p.State.Clients[0]
	if c.Alias != "春川-Reality" {
		t.Fatalf("snapshot alias not restored: %q", c.Alias)
	}
	if c.UsedUp != 42*oneGB || c.RawUp != 99*oneGB {
		t.Fatalf("live usage not preserved: %+v", c)
	}
	if p.State.Settings.AdminUser != "cloud-new" || p.State.Settings.PanelBasePath != "/panel" {
		t.Fatalf("runtime/auth settings not preserved after snapshot: %+v", p.State.Settings)
	}
	var listResp struct {
		Snapshots []snapshotMeta `json:"snapshots"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &listResp)
	if len(listResp.Snapshots) < 2 {
		t.Fatalf("expected pre-rollback snapshot too, got %d", len(listResp.Snapshots))
	}

	// 3) Restore backup with tampered runtime fields + extra live client/traffic.
	p.State.Clients = append(p.State.Clients, &Client{
		ID: "33333333-3333-4333-8333-333333333333", Name: "extra", Inbound: "reality", Token: "tok-extra",
		Enable: true, CreatedAt: now, SortOrder: 3,
	})
	p.traffic.AddBatch(now, map[string][2]int64{p.State.Clients[0].ID: {5000, 6000}})
	tampered := bundle
	bundleCopy := bundle
	rawState, _ := json.Marshal(bundle.State)
	var stCopy State
	_ = json.Unmarshal(rawState, &stCopy)
	stCopy.Settings.AdminUser = "evil"
	stCopy.Settings.PanelBasePath = "/evil"
	stCopy.Settings.PublicHost = "restored.example.com"
	tampered.State = &stCopy
	_ = bundleCopy
	body, _ := json.Marshal(tampered)

	rr = httptest.NewRecorder()
	p.handleBackupRestore(rr, httptest.NewRequest("POST", "/api/backup/restore", bytes.NewReader(body)))
	if rr.Code != 200 {
		t.Fatalf("restore backup status %d: %s", rr.Code, rr.Body.String())
	}
	if len(p.State.Clients) != 2 || p.findClientLocked("33333333-3333-4333-8333-333333333333") != nil {
		t.Fatalf("extra live client should be removed on backup restore")
	}
	if p.State.Settings.AdminUser != "cloud-new" || p.State.Settings.PanelBasePath != "/panel" {
		t.Fatalf("runtime/auth settings not preserved after backup restore: %+v", p.State.Settings)
	}
	if p.State.Settings.PublicHost != "restored.example.com" {
		t.Fatalf("backup PublicHost not restored: %q", p.State.Settings.PublicHost)
	}
	gotTraffic, _ := json.Marshal(p.traffic.Snapshot())
	wantTraffic, _ := json.Marshal(cloneTrafficFile(*bundle.Traffic))
	if string(gotTraffic) != string(wantTraffic) {
		t.Fatalf("traffic history not restored from backup")
	}

	// 4) Bad backup rejected without state change.
	badBody := `{"format_version":99,"state":null}`
	rr = httptest.NewRecorder()
	p.handleBackupRestore(rr, httptest.NewRequest("POST", "/api/backup/restore", strings.NewReader(badBody)))
	if rr.Code != 400 {
		t.Fatalf("bad backup status = %d, want 400", rr.Code)
	}
	if len(p.State.Clients) != 2 || p.State.Settings.AdminUser != "cloud-new" {
		t.Fatal("bad backup modified state")
	}

	// 5) Snapshot retention keeps at most maxConfigSnapshots.
	p.mu.Lock()
	for i := 0; i < maxConfigSnapshots+3; i++ {
		_, _ = p.writeSnapshotLocked(fmt.Sprintf("retention %d", i))
		time.Sleep(2 * time.Millisecond)
	}
	p.mu.Unlock()
	if got := len(p.listSnapshots()); got != maxConfigSnapshots {
		t.Fatalf("snapshot retention = %d, want %d", got, maxConfigSnapshots)
	}
}

func TestTrafficReplaceAndSnapshotIsolation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "traffic.json")
	ts := loadTrafficStore(path)
	now := time.Unix(time.Now().Unix(), 0)
	ts.AddBatch(now.Unix(), map[string][2]int64{"c1": {10, 20}})
	snap := ts.Snapshot()
	hourKey := now.Format("2006-01-02T15")
	// Further writes must not mutate the earlier snapshot.
	ts.AddBatch(now.Unix(), map[string][2]int64{"c1": {100, 200}})
	if snap.Clients["c1"] == nil || snap.Clients["c1"].Hourly[hourKey] == nil || snap.Clients["c1"].Hourly[hourKey].Up != 10 {
		t.Fatalf("snapshot was mutated by later writes: %+v", snap.Clients["c1"])
	}
	// Replace writes to disk and swaps memory.
	repl := trafficFile{Version: 1, Clients: map[string]*ClientTraffic{}}
	repl.Clients["c2"] = &ClientTraffic{Hourly: map[string]*TrafficBucket{hourKey: {Up: 7, Down: 8}}}
	if err := ts.Replace(repl); err != nil {
		t.Fatal(err)
	}
	loaded := loadTrafficStore(path)
	got := loaded.Snapshot()
	if got.Clients["c1"] != nil || got.Clients["c2"] == nil || got.Clients["c2"].Hourly[hourKey].Down != 8 {
		t.Fatalf("replace not loaded from disk: %+v", got.Clients)
	}

	// RenameClient moves history to the new credential ID.
	tsRename := loadTrafficStore(filepath.Join(dir, "rename.json"))
	tsRename.AddBatch(now.Unix(), map[string][2]int64{"old": {33, 44}})
	tsRename.RenameClient("old", "new")
	snapRename := loadTrafficStore(filepath.Join(dir, "rename.json")).Snapshot()
	if snapRename.Clients["old"] != nil || snapRename.Clients["new"] == nil || snapRename.Clients["new"].Hourly[hourKey].Up != 33 {
		t.Fatalf("rename traffic history failed: %+v", snapRename.Clients)
	}
}
