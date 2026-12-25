package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func waitFor(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func callHandler(h http.HandlerFunc, method, path string, body any) *httptest.ResponseRecorder {
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func newManagedNodePanel(t *testing.T, joined bool) *Panel {
	t.Helper()
	n := makeTestPanel(t, time.Now().Unix())
	n.State.Role = RoleNode
	if n.State.Node == nil {
		n.State.Node = &NodeConfig{}
	}
	if !joined {
		n.State.Inbounds = nil
		n.State.Clients = nil
	}
	normalizeFederation(n.State)
	return n
}

func TestChineseSubscriptionNameGroupInheritanceAndRotate(t *testing.T) {
	now := time.Now().Unix()
	m := makeTestPanel(t, now)
	m.State.Settings.LineName = "OC"
	srv := httptest.NewServer(m.webHandler())
	defer srv.Close()

	rr := callHandler(m.handleNodes, http.MethodPost, "/api/nodes", map[string]any{
		"name": "os", "node_host": "os.example.com", "port": 8443, "sni": "www.oracle.com", "bootstrap": true,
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
	nodeID, _ := created.Node["id"].(string)

	node := newManagedNodePanel(t, false)
	node.nodeMasterURL = srv.URL
	node.nodeJoinToken = created.JoinToken
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { node.runNodeAgent(ctx); close(done) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}()
	waitFor(t, 8*time.Second, "node join", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		n := m.findNodeLocked(nodeID)
		return n != nil && n.KnownHash != "" && len(n.Inbounds) == 1 && nodeOnline(n, time.Now().Unix())
	})

	// Chinese subscription name creates clients with Chinese email/name and
	// inherits the subscription group on both the local and node lines.
	rr = callHandler(m.handleSubscriptions, http.MethodPost, "/api/subscriptions", map[string]any{
		"name": "家庭", "group_name": "家人们", "lines": []string{LocalLineID, nodeID},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create chinese subscription: %d %s", rr.Code, rr.Body.String())
	}
	var subResp struct {
		Subscription map[string]any `json:"subscription"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &subResp); err != nil {
		t.Fatal(err)
	}
	subID, _ := subResp.Subscription["id"].(string)
	oldSubURL, _ := subResp.Subscription["sub_url"].(string)
	if subID == "" || oldSubURL == "" {
		t.Fatalf("bad subscription response: %s", rr.Body.String())
	}
	waitFor(t, 8*time.Second, "node chinese client with inherited group", func() bool {
		node.mu.Lock()
		defer node.mu.Unlock()
		for _, c := range node.State.Clients {
			if c != nil && c.Name == "家庭" && c.GroupName == "家人们" && c.SubscriptionName == "家庭" {
				return true
			}
		}
		return false
	})
	m.mu.Lock()
	for _, c := range m.State.Clients {
		if c.Name == "家庭" && (c.GroupName != "家人们" || c.SubscriptionName != "家庭") {
			m.mu.Unlock()
			t.Fatalf("local client group not inherited: %+v", c)
		}
	}
	oldLocalID := ""
	for _, c := range m.State.Clients {
		if c.Name == "家庭" {
			oldLocalID = c.ID
		}
	}
	m.mu.Unlock()
	if oldLocalID == "" {
		t.Fatal("local chinese client missing")
	}
	node.mu.Lock()
	oldNodeID := ""
	var oldNodeToken string
	for _, c := range node.State.Clients {
		if c != nil && c.Name == "家庭" {
			oldNodeID, oldNodeToken = c.ID, c.Token
		}
	}
	node.mu.Unlock()

	// Updating the subscription group pushes the new group to the node client.
	rr = callHandler(m.handleSubscriptionItem, http.MethodPost, "/api/subscriptions/"+subID+"/update", map[string]any{
		"group_name": "亲友",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("update group: %d %s", rr.Code, rr.Body.String())
	}
	waitFor(t, 8*time.Second, "node group update propagated", func() bool {
		node.mu.Lock()
		defer node.mu.Unlock()
		for _, c := range node.State.Clients {
			if c != nil && c.Name == "家庭" && c.GroupName == "亲友" {
				return true
			}
		}
		return false
	})

	// One-click rotate changes the aggregate token and every line's client UUID.
	rr = callHandler(m.handleSubscriptionItem, http.MethodPost, "/api/subscriptions/"+subID+"/rotate", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("rotate subscription: %d %s", rr.Code, rr.Body.String())
	}
	var rotResp struct {
		Subscription map[string]any `json:"subscription"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &rotResp); err != nil {
		t.Fatal(err)
	}
	newSubURL, _ := rotResp.Subscription["sub_url"].(string)
	if newSubURL == "" || newSubURL == oldSubURL {
		t.Fatalf("subscription url not rotated: old=%q new=%q", oldSubURL, newSubURL)
	}
	newLocalID := ""
	m.mu.Lock()
	for _, c := range m.State.Clients {
		if c.Name == "家庭" {
			newLocalID = c.ID
			if c.GroupName != "亲友" {
				m.mu.Unlock()
				t.Fatalf("local group not updated: %+v", c)
			}
		}
	}
	m.mu.Unlock()
	if newLocalID == "" || newLocalID == oldLocalID {
		t.Fatalf("local client uuid not rotated: old=%q new=%q", oldLocalID, newLocalID)
	}
	waitFor(t, 8*time.Second, "node client uuid rotated and line relinked", func() bool {
		node.mu.Lock()
		nodeIDNew, nodeToken := "", ""
		for _, c := range node.State.Clients {
			if c != nil && c.Name == "家庭" {
				nodeIDNew, nodeToken = c.ID, c.Token
			}
		}
		node.mu.Unlock()
		if nodeIDNew == "" || nodeIDNew == oldNodeID || nodeToken == oldNodeToken {
			return false
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		sub := m.findSubscriptionLocked(subID)
		if sub == nil {
			return false
		}
		for _, ln := range sub.Lines {
			if ln != nil && ln.LineID == nodeID && ln.ClientID == nodeIDNew {
				return true
			}
		}
		return false
	})
}

func TestNodeJoinPollAndAggregateSubscription(t *testing.T) {
	now := time.Now().Unix()
	m := makeTestPanel(t, now)
	m.State.Settings.LineName = "OC"
	srv := httptest.NewServer(m.webHandler())
	defer srv.Close()

	// 1. Master creates a node with a bootstrap Reality inbound.
	rr := callHandler(m.handleNodes, http.MethodPost, "/api/nodes", map[string]any{
		"name": "os", "node_host": "os.example.com", "port": 8443, "sni": "www.oracle.com", "bootstrap": true,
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
	nodeID, _ := created.Node["id"].(string)
	if nodeID == "" || created.JoinToken == "" {
		t.Fatalf("missing node id or join token: %s", rr.Body.String())
	}

	// 2. New node container starts with ROLE=node and joins via long-poll.
	node := newManagedNodePanel(t, false)
	node.nodeMasterURL = srv.URL
	node.nodeJoinToken = created.JoinToken
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		node.runNodeAgent(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}()

	waitFor(t, 8*time.Second, "node join report", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		n := m.findNodeLocked(nodeID)
		return n != nil && n.KnownHash != "" && len(n.Inbounds) == 1 && len(n.Clients) == 0 && nodeOnline(n, time.Now().Unix())
	})

	m.mu.Lock()
	mn := m.findNodeLocked(nodeID)
	bootHost := mn.NodeHostEffective
	bootInboundCount := len(mn.Inbounds)
	m.mu.Unlock()
	if bootHost != "os.example.com" || bootInboundCount != 1 {
		t.Fatalf("unexpected bootstrap cache: host=%q inbounds=%d", bootHost, bootInboundCount)
	}
	node.mu.Lock()
	nodeInboundKey := node.State.Inbounds[0].Key
	node.mu.Unlock()
	if nodeInboundKey == "" {
		t.Fatal("node did not receive bootstrap inbound")
	}

	// 3. Create a subscription on the node line: auto-creates the client there.
	rr = callHandler(m.handleSubscriptions, http.MethodPost, "/api/subscriptions", map[string]any{
		"name": "alice", "group_name": "Alice 订阅", "lines": []string{nodeID},
		"expire_days": 30, "quota_gb": 20, "reset_period": ResetPeriod30d,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create subscription: %d %s", rr.Code, rr.Body.String())
	}
	var subResp struct {
		Subscription map[string]any `json:"subscription"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &subResp); err != nil {
		t.Fatal(err)
	}
	subID, _ := subResp.Subscription["id"].(string)
	subToken, _ := subResp.Subscription["token"].(string)
	if subID == "" || subToken == "" {
		t.Fatalf("bad subscription response: %s", rr.Body.String())
	}

	m.mu.Lock()
	mn = m.findNodeLocked(nodeID)
	remoteClient := findClientByName(mn.Clients, "alice")
	var remoteClientID string
	m.mu.Unlock()
	if remoteClient == nil {
		t.Fatal("remote client alice was not created on node cache")
	}
	remoteClientID = remoteClient.ID
	if remoteClient.QuotaBytes != 20*oneGB || remoteClient.ExpireAt <= now || remoteClient.SubscriptionName != "alice" {
		t.Fatalf("unexpected remote client: %+v", remoteClient)
	}
	node.mu.Lock()
	localOnNode := findClientByName(node.State.Clients, "alice")
	nodeHasAlice := localOnNode != nil && localOnNode.SubscriptionName == "alice" && localOnNode.QuotaBytes == 20*oneGB
	node.mu.Unlock()
	if !nodeHasAlice {
		t.Fatal("node state missing auto-created client alice")
	}
	cfgBytes, err := readFileBytes(node.State.Settings.XrayConfig)
	if err != nil || !strings.Contains(string(cfgBytes), `"email": "alice"`) {
		t.Fatalf("node xray config missing alice: err=%v", err)
	}

	// 4. Aggregate subscription output (base64 / clash / json).
	sub := m.subHandler()
	fetch := func(query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/sub/s/"+subToken+query, nil)
		rec := httptest.NewRecorder()
		sub.ServeHTTP(rec, req)
		return rec
	}
	rec := fetch("")
	if rec.Code != http.StatusOK {
		t.Fatalf("sub base64: %d %s", rec.Code, rec.Body.String())
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rec.Body.String()))
	if err != nil {
		t.Fatalf("sub base64 decode: %v", err)
	}
	if !strings.Contains(string(raw), "vless://"+remoteClientID+"@os.example.com:8443") || !strings.Contains(string(raw), "#os") {
		t.Fatalf("unexpected base64 link: %s", raw)
	}
	rec = fetch("?format=clash")
	clashBody := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(clashBody, `name: "os"`) || !strings.Contains(clashBody, "server: os.example.com") {
		t.Fatalf("clash output bad: %d %s", rec.Code, clashBody)
	}
	if !strings.Contains(clashBody, "proxy-groups:") || !strings.Contains(clashBody, `      - "os"`) || !strings.Contains(clashBody, "rules:") || !strings.Contains(clashBody, "MATCH,节点选择") || !strings.Contains(clashBody, "support-x25519mlkem768: true") {
		t.Fatalf("clash output missing complete profile structure: %s", clashBody)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, `filename="alice"`) || !strings.Contains(cd, "filename*=UTF-8''alice") {
		t.Fatalf("subscription filename header = %q", cd)
	}
	rec = fetch("?format=json")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"server": "os.example.com"`) {
		t.Fatalf("json output bad: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Subscription-Userinfo") != "" {
		t.Fatal("aggregate subscription must not emit unified userinfo header")
	}

	// 5. Add the local line: auto-creates a local client and uses line names as node aliases.
	rr = callHandler(m.handleSubscriptionItem, http.MethodPost, "/api/subscriptions/"+subID+"/update", map[string]any{
		"lines": []string{LocalLineID, nodeID},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("update subscription add local: %d %s", rr.Code, rr.Body.String())
	}
	m.mu.Lock()
	localClient := findClientByName(m.State.Clients, "alice")
	subNow := m.findSubscriptionLocked(subID)
	lineCount := len(subNow.Lines)
	m.mu.Unlock()
	if localClient == nil || localClient.SubscriptionName != "alice" || lineCount != 2 {
		t.Fatalf("local line not added correctly: client=%+v lines=%d", localClient, lineCount)
	}
	rec = fetch("")
	raw, _ = base64.StdEncoding.DecodeString(strings.TrimSpace(rec.Body.String()))
	links := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(links) != 2 {
		t.Fatalf("expected 2 aggregate links, got %d: %s", len(links), raw)
	}
	joined := string(raw)
	if !strings.Contains(joined, "#OC") && !strings.Contains(joined, urlPathEscapeForTest("OC")) {
		t.Fatalf("local node should use local line name directly: %s", joined)
	}
	if !strings.Contains(joined, "#os") {
		t.Fatalf("remote node should use remote line name directly: %s", joined)
	}
	if strings.Contains(joined, "OC-alice") || strings.Contains(joined, "os-alice") {
		t.Fatalf("aggregate node alias must not include client alias: %s", joined)
	}
	if !strings.Contains(joined, "@os.example.com:8443") || !strings.Contains(joined, "@oc.example.com:443") {
		t.Fatalf("missing either line in aggregate: %s", joined)
	}
	// Single-client subscription link also follows the local line name directly.
	reqSingle := httptest.NewRequest(http.MethodGet, "/sub/"+localClient.Token, nil)
	recSingle := httptest.NewRecorder()
	sub.ServeHTTP(recSingle, reqSingle)
	if recSingle.Code != http.StatusOK {
		t.Fatalf("single local client sub: %d", recSingle.Code)
	}
	singleRaw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(recSingle.Body.String()))
	if !strings.Contains(string(singleRaw), "#OC") || strings.Contains(string(singleRaw), "#alice") {
		t.Fatalf("single local client sub should use line name: %s", singleRaw)
	}

	// Local client shows its subscription and is protected from direct delete/rename.
	ov := callHandler(m.handleOverview, http.MethodGet, "/api/overview", nil)
	if ov.Code != http.StatusOK || !strings.Contains(ov.Body.String(), `"subscription_name":"alice"`) {
		t.Fatalf("overview missing subscription_name: %s", ov.Body.String())
	}
	rr = callHandler(m.handleClientItem, http.MethodPost, "/api/clients/"+localClient.ID+"/delete", nil)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting subscription-bound local client, got %d %s", rr.Code, rr.Body.String())
	}
	rr = callHandler(m.handleClientItem, http.MethodPost, "/api/clients/"+localClient.ID+"/update", map[string]any{"name": "other"})
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 renaming subscription-bound local client, got %d %s", rr.Code, rr.Body.String())
	}

	// 6. Deleting the subscription removes its local and remote clients.
	rr = callHandler(m.handleSubscriptionItem, http.MethodPost, "/api/subscriptions/"+subID+"/delete", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete subscription: %d %s", rr.Code, rr.Body.String())
	}
	m.mu.Lock()
	localGone := findClientByName(m.State.Clients, "alice") == nil
	m.mu.Unlock()
	if !localGone {
		t.Fatal("local subscription client was not removed")
	}
	waitFor(t, 8*time.Second, "remote client deletion", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		n := m.findNodeLocked(nodeID)
		return n != nil && findClientByName(n.Clients, "alice") == nil
	})
	node.mu.Lock()
	nodeClientGone := findClientByName(node.State.Clients, "alice") == nil
	node.mu.Unlock()
	if !nodeClientGone {
		t.Fatal("node state still has deleted subscription client")
	}
	rec = fetch("")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("deleted subscription URL should 404, got %d", rec.Code)
	}
}

func urlPathEscapeForTest(s string) string {
	// vless share links use url.PathEscape for the fragment alias; Chinese
	// characters percent-encode, ASCII stays the same. Check either form.
	return strings.ReplaceAll(s, "本机", "%E6%9C%AC%E6%9C%BA")
}

func readFileBytes(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	return os.ReadFile(path)
}

func TestSubscriptionBindsExistingSameNameAndProtectsIt(t *testing.T) {
	now := time.Now().Unix()
	m := makeTestPanel(t, now)
	m.nowFunc = func() time.Time { return time.Now() }

	m.mu.Lock()
	orig := findClientByName(m.State.Clients, "dan")
	origID, origToken, origUsed := orig.ID, orig.Token, orig.UsedUp
	m.mu.Unlock()

	// Existing local client "dan" should be bound (not recreated) with credentials
	// and usage preserved, while subscription-level limits apply uniformly.
	rr := callHandler(m.handleSubscriptions, http.MethodPost, "/api/subscriptions", map[string]any{
		"name": "dan", "lines": []string{LocalLineID}, "expire_days": 90, "quota_gb": 999,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create subscription binding existing: %d %s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Subscription map[string]any `json:"subscription"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &resp)
	subID, _ := resp.Subscription["id"].(string)

	m.mu.Lock()
	bound := findClientByName(m.State.Clients, "dan")
	clientCount := len(m.State.Clients)
	m.mu.Unlock()
	if clientCount != 2 {
		t.Fatalf("expected no new client, got %d clients", clientCount)
	}
	if bound.ID != origID || bound.Token != origToken || bound.UsedUp != origUsed {
		t.Fatalf("binding existing client modified credentials/usage: %+v", bound)
	}
	if bound.QuotaBytes != int64(999)*oneGB {
		t.Fatalf("subscription quota not applied to bound client: got %d", bound.QuotaBytes)
	}
	if bound.ExpireAt < time.Now().Unix()+89*86400 || bound.ExpireAt > time.Now().Unix()+91*86400 {
		t.Fatalf("subscription expiry not applied to bound client: %d", bound.ExpireAt)
	}
	if bound.SubscriptionName != "dan" {
		t.Fatalf("bound client missing subscription label: %q", bound.SubscriptionName)
	}

	// Quota/expiry/alias edits stay allowed; rename/delete/rotate are blocked.
	if rr := callHandler(m.handleClientItem, http.MethodPost, "/api/clients/"+origID+"/update", map[string]any{"quota_gb": 50}); rr.Code != http.StatusOK {
		t.Fatalf("quota edit should be allowed: %d %s", rr.Code, rr.Body.String())
	}
	if rr := callHandler(m.handleClientItem, http.MethodPost, "/api/clients/"+origID+"/update", map[string]any{"inbound": "reality"}); rr.Code != http.StatusOK {
		// same inbound value is a no-op and allowed
		t.Fatalf("same-inbound edit should be allowed: %d %s", rr.Code, rr.Body.String())
	}
	if rr := callHandler(m.handleClientItem, http.MethodPost, "/api/clients/"+origID+"/rotate", nil); rr.Code != http.StatusConflict {
		t.Fatalf("rotate should be blocked, got %d %s", rr.Code, rr.Body.String())
	}
	if rr := callHandler(m.handleClientItem, http.MethodPost, "/api/clients/"+origID+"/delete", nil); rr.Code != http.StatusConflict {
		t.Fatalf("delete should be blocked, got %d %s", rr.Code, rr.Body.String())
	}

	// Duplicate subscription name is rejected.
	rr = callHandler(m.handleSubscriptions, http.MethodPost, "/api/subscriptions", map[string]any{"name": "dan", "lines": []string{LocalLineID}})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("duplicate subscription should fail: %d %s", rr.Code, rr.Body.String())
	}

	// Subscription QR share: valid redirect, then expired after TTL.
	base := time.Now()
	m.nowFunc = func() time.Time { return base }
	rr = callHandler(m.handleSubscriptionItem, http.MethodPost, "/api/subscriptions/"+subID+"/qr", map[string]any{"ttl": 30})
	if rr.Code != http.StatusOK {
		t.Fatalf("sub qr: %d %s", rr.Code, rr.Body.String())
	}
	var qrResp struct {
		URL string `json:"url"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &qrResp)
	if !strings.Contains(qrResp.URL, "/sub/s/q/") || !strings.Contains(qrResp.URL, "#dan") {
		t.Fatalf("unexpected sub qr url: %s", qrResp.URL)
	}
	qrPath := strings.TrimPrefix(qrResp.URL, "https://xrsub.example.com:8443")
	qrPath = strings.SplitN(qrPath, "#", 2)[0]
	req := httptest.NewRequest(http.MethodGet, qrPath, nil)
	rec := httptest.NewRecorder()
	m.subHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/sub/s/"+respToken(t, m, subID)) {
		t.Fatalf("sub qr redirect bad: %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	for _, format := range []string{"clash", "json"} {
		req = httptest.NewRequest(http.MethodGet, qrPath+"?format="+format, nil)
		rec = httptest.NewRecorder()
		m.subHandler().ServeHTTP(rec, req)
		loc := rec.Header().Get("Location")
		if rec.Code != http.StatusFound || !strings.Contains(loc, "/sub/s/"+respToken(t, m, subID)) || !strings.Contains(loc, "format="+format) {
			t.Fatalf("sub qr %s redirect bad: %d loc=%q", format, rec.Code, loc)
		}
	}
	m.nowFunc = func() time.Time { return base.Add(31 * time.Second) }
	req = httptest.NewRequest(http.MethodGet, qrPath, nil)
	rec = httptest.NewRecorder()
	m.subHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusGone {
		t.Fatalf("expired sub qr should 410, got %d", rec.Code)
	}
	m.nowFunc = nil

	// Removing the line via update deletes the bound local client.
	rr = callHandler(m.handleSubscriptionItem, http.MethodPost, "/api/subscriptions/"+subID+"/update", map[string]any{"lines": []string{}})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("empty lines update should fail, got %d", rr.Code)
	}
	rr = callHandler(m.handleSubscriptionItem, http.MethodPost, "/api/subscriptions/"+subID+"/delete", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete sub: %d %s", rr.Code, rr.Body.String())
	}
	m.mu.Lock()
	stillThere := m.findClientLocked(origID) != nil
	m.mu.Unlock()
	if stillThere {
		t.Fatal("bound existing client should be removed with subscription")
	}
}

func respToken(t *testing.T, m *Panel, subID string) string {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	sub := m.findSubscriptionLocked(subID)
	if sub == nil {
		t.Fatal("subscription missing")
	}
	return sub.Token
}

func TestNodeConflictDetectionAndResolution(t *testing.T) {
	now := time.Now().Unix()
	m := makeTestPanel(t, now)
	srv := httptest.NewServer(m.webHandler())
	defer srv.Close()

	// Join an existing panel state without bootstrap (preserves its clients).
	rr := callHandler(m.handleNodes, http.MethodPost, "/api/nodes", map[string]any{"name": "os", "bootstrap": false})
	if rr.Code != http.StatusOK {
		t.Fatalf("create node: %d %s", rr.Code, rr.Body.String())
	}
	var created struct {
		Node      map[string]any `json:"node"`
		JoinToken string         `json:"join_token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	nodeID, _ := created.Node["id"].(string)

	node := newManagedNodePanel(t, true)
	node.State.Settings.NodeHost = "os.example.com"
	node.State.Settings.PublicHost = "9.9.9.9"
	node.nodeMasterURL = srv.URL
	node.nodeJoinToken = created.JoinToken
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		node.runNodeAgent(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}()

	waitFor(t, 8*time.Second, "existing node join", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		n := m.findNodeLocked(nodeID)
		return n != nil && n.KnownHash != "" && len(n.Clients) == 2
	})
	rr = callHandler(m.handleSubscriptions, http.MethodPost, "/api/subscriptions", map[string]any{
		"name": "alice", "lines": []string{nodeID},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create sub: %d %s", rr.Code, rr.Body.String())
	}
	var subResp struct {
		Subscription map[string]any `json:"subscription"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &subResp)
	subID, _ := subResp.Subscription["id"].(string)

	// Simulate local emergency edit on node while master is unaware.
	addLocalClient := func(name string) {
		node.mu.Lock()
		node.State.Clients = append(node.State.Clients, &Client{
			ID: newUUID(), Name: name, Inbound: "reality", Token: newSubToken(), Enable: true,
			CreatedAt: time.Now().Unix(), SortOrder: node.nextClientOrderLocked(),
		})
		_ = node.saveLocked()
		node.mu.Unlock()
	}
	addLocalClient("localonly")
	conflict, err := node.postNodeStatus(ctx)
	if err != nil {
		t.Fatalf("post conflict status: %v", err)
	}
	if !conflict {
		t.Fatal("expected conflict flag from master")
	}
	m.mu.Lock()
	mn := m.findNodeLocked(nodeID)
	if !mn.Conflict || mn.LiveReport == nil || !hasClientNamed(mn.LiveReport.Clients, "localonly") || hasClientNamed(mn.Clients, "localonly") {
		m.mu.Unlock()
		t.Fatalf("master conflict state wrong: conflict=%v live=%v cacheHasLocalOnly=%v", mn.Conflict, mn.LiveReport != nil, hasClientNamed(mn.Clients, "localonly"))
	}
	m.mu.Unlock()

	// Resolve with "remote": adopt node state and reconcile subscription binding.
	rr = callHandler(m.handleNodeItem, http.MethodPost, "/api/nodes/"+nodeID+"/resolve", map[string]any{"choice": "remote"})
	if rr.Code != http.StatusOK {
		t.Fatalf("resolve remote: %d %s", rr.Code, rr.Body.String())
	}
	m.mu.Lock()
	mn = m.findNodeLocked(nodeID)
	remoteResolved := !mn.Conflict && mn.LiveReport == nil && hasClientNamed(mn.Clients, "localonly")
	subNow := m.findSubscriptionLocked(subID)
	bindingAlive := subNow != nil && len(subNow.Lines) == 1 && findClientByID(mn.Clients, subNow.Lines[0].ClientID) != nil
	m.mu.Unlock()
	if !remoteResolved || !bindingAlive {
		t.Fatalf("remote resolve failed: resolved=%v bindingAlive=%v", remoteResolved, bindingAlive)
	}

	// Second divergence: node has an extra client; resolve with "master".
	addLocalClient("stray")
	conflict, err = node.postNodeStatus(ctx)
	if err != nil || !conflict {
		t.Fatalf("second conflict expected, err=%v conflict=%v", err, conflict)
	}
	rr = callHandler(m.handleNodeItem, http.MethodPost, "/api/nodes/"+nodeID+"/resolve", map[string]any{"choice": "master"})
	if rr.Code != http.StatusOK {
		t.Fatalf("resolve master: %d %s", rr.Code, rr.Body.String())
	}
	waitFor(t, 5*time.Second, "master state applied on node", func() bool {
		node.mu.Lock()
		defer node.mu.Unlock()
		return !hasClientNamed(node.State.Clients, "stray") && hasClientNamed(node.State.Clients, "alice") && hasClientNamed(node.State.Clients, "localonly")
	})
	m.mu.Lock()
	mn = m.findNodeLocked(nodeID)
	if mn.Conflict || hasClientNamed(mn.Clients, "stray") {
		m.mu.Unlock()
		t.Fatal("master cache should be conflict-free without stray")
	}
	m.mu.Unlock()

	// Offline deletion: stop the agent, age LastSeen, delete subscription, then
	// bring the node back; pending delete should clean the client automatically.
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
	m.mu.Lock()
	mn = m.findNodeLocked(nodeID)
	mn.LastSeen = time.Now().Add(-10 * time.Minute).Unix()
	m.mu.Unlock()
	rr = callHandler(m.handleSubscriptionItem, http.MethodPost, "/api/subscriptions/"+subID+"/delete", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("offline delete sub: %d %s", rr.Code, rr.Body.String())
	}
	m.mu.Lock()
	mn = m.findNodeLocked(nodeID)
	pending := len(mn.PendingDeletes)
	m.mu.Unlock()
	if pending == 0 {
		t.Fatal("expected pending delete for offline node")
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	go func() {
		node.runNodeAgent(ctx2)
		close(done2)
	}()
	defer func() {
		cancel2()
		select {
		case <-done2:
		case <-time.After(3 * time.Second):
		}
	}()
	waitFor(t, 8*time.Second, "pending delete cleanup", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		n := m.findNodeLocked(nodeID)
		if n == nil || findClientByName(n.Clients, "alice") != nil || len(n.PendingDeletes) != 0 {
			return false
		}
		node.mu.Lock()
		defer node.mu.Unlock()
		return findClientByName(node.State.Clients, "alice") == nil
	})
}

func hasClientNamed(clients []*Client, name string) bool {
	return findClientByName(clients, name) != nil
}

func TestConvertNodeToStandaloneAndBack(t *testing.T) {
	st := &State{
		Version: 1,
		Role:    RoleNode,
		Settings: Settings{
			AdminUser: "admin", AdminPassHash: "old", SessionSecret: "sec",
			PanelListen: "0.0.0.0:2053", SubListen: "0.0.0.0:2096", SubPath: "/sub/",
			PanelBasePath: "/oldpath", PublicHost: "1.2.3.4", NodeHost: "os.example.com",
		},
		Node:     &NodeConfig{MasterURL: "https://master.example.com", NodeID: "node-1", NodeSecret: "secret-1"},
		Inbounds: []*InboundDef{{Key: "reality", Name: "in", Protocol: "vless", Port: 443, Enable: true}},
	}
	pass, err := convertToStandalone(st, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if pass == "" {
		t.Fatal("expected generated password")
	}
	if st.Role != RoleStandalone {
		t.Fatalf("role = %q", st.Role)
	}
	if !strings.HasPrefix(st.Settings.PanelListen, "127.0.0.1:") || !strings.HasPrefix(st.Settings.SubListen, "127.0.0.1:") {
		t.Fatalf("listeners not forced to loopback: %s %s", st.Settings.PanelListen, st.Settings.SubListen)
	}
	if bcrypt.CompareHashAndPassword([]byte(st.Settings.AdminPassHash), []byte(pass)) != nil {
		t.Fatal("generated password does not verify against hash")
	}
	if st.Node == nil || st.Node.NodeID != "node-1" || st.Node.MasterURL == "" {
		t.Fatal("node credentials should be preserved for later restore-node")
	}
	// Snapshot/backup restore must preserve runtime identity/federation.
	live := &State{Role: RoleNode, Node: &NodeConfig{NodeID: "node-live", NodeSecret: "s"}, Federation: &Federation{}}
	restored := &State{Role: RoleStandalone, Federation: &Federation{}}
	carryRuntimeIdentity(restored, live)
	if restored.Role != RoleNode || restored.Node == nil || restored.Node.NodeID != "node-live" {
		t.Fatal("carryRuntimeIdentity did not preserve node identity")
	}
}

func TestNodeRemoteRenewAndResetQuotaClient(t *testing.T) {
	now := time.Now().Unix()
	m := makeTestPanel(t, now)
	srv := httptest.NewServer(m.webHandler())
	defer srv.Close()

	rr := callHandler(m.handleNodes, http.MethodPost, "/api/nodes", map[string]any{
		"name": "os", "node_host": "os.example.com", "port": 443, "bootstrap": true,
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
	nodeID, _ := created.Node["id"].(string)

	node := newManagedNodePanel(t, false)
	node.nodeMasterURL = srv.URL
	node.nodeJoinToken = created.JoinToken
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		node.runNodeAgent(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}()
	waitFor(t, 8*time.Second, "node join", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		n := m.findNodeLocked(nodeID)
		return n != nil && n.KnownHash != "" && nodeOnline(n, time.Now().Unix())
	})

	rr = callHandler(m.handleSubscriptions, http.MethodPost, "/api/subscriptions", map[string]any{
		"name": "alice", "lines": []string{nodeID}, "expire_days": 30, "quota_gb": 20, "reset_period": ResetPeriod30d,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create subscription: %d %s", rr.Code, rr.Body.String())
	}
	m.mu.Lock()
	mn := m.findNodeLocked(nodeID)
	mc := findClientByName(mn.Clients, "alice")
	m.mu.Unlock()
	if mc == nil {
		t.Fatal("remote client alice missing on master")
	}
	clientID := mc.ID

	// Simulate the node's local state drifting to a finite expiry that is
	// over quota (for example edited while the master was unreachable).
	baseExp := now + 10*86400
	node.mu.Lock()
	nc := findClientByName(node.State.Clients, "alice")
	if nc == nil {
		node.mu.Unlock()
		t.Fatal("client alice missing on node")
	}
	nc.ExpireAt = baseExp
	nc.UsedUp = 21 * oneGB
	nc.UsedDown = 0
	nc.RawUp = 21 * oneGB
	nc.RawDown = 0
	node.mu.Unlock()

	action := func(suffix string, body any) *httptest.ResponseRecorder {
		return callHandler(func(w http.ResponseWriter, r *http.Request) {
			m.handleRemoteClientAction(w, r, nodeID, clientID+"/"+suffix)
		}, http.MethodPost, "/api/nodes/"+nodeID+"/clients/"+clientID+"/"+suffix, body)
	}

	// Renewal must extend from the existing expiry (not from now) and sync back.
	rr = action("renew", map[string]any{"days": 7})
	if rr.Code != http.StatusOK {
		t.Fatalf("remote renew: %d %s", rr.Code, rr.Body.String())
	}
	wantExp := baseExp + 7*86400
	node.mu.Lock()
	nc = findClientByName(node.State.Clients, "alice")
	gotExp := nc.ExpireAt
	gotStatus := nc.Status(time.Now().Unix())
	node.mu.Unlock()
	if gotExp != wantExp {
		t.Fatalf("node expiry = %d, want %d", gotExp, wantExp)
	}
	if gotStatus != "quota" {
		t.Fatalf("node status = %q, want quota", gotStatus)
	}
	m.mu.Lock()
	mc = findClientByName(m.findNodeLocked(nodeID).Clients, "alice")
	masterExp := mc.ExpireAt
	m.mu.Unlock()
	if masterExp != wantExp {
		t.Fatalf("master cached expiry = %d, want %d", masterExp, wantExp)
	}

	// Resetting usage on a quota-blocked node client must reload Xray so the
	// client becomes usable again, preserve raw counters and sync usage back.
	rr = action("reset-usage", map[string]any{})
	if rr.Code != http.StatusOK {
		t.Fatalf("remote reset-usage: %d %s", rr.Code, rr.Body.String())
	}
	node.mu.Lock()
	nc = findClientByName(node.State.Clients, "alice")
	gotUsedUp, gotUsedDown, gotRawUp := nc.UsedUp, nc.UsedDown, nc.RawUp
	gotResetAt := nc.LastResetAt
	gotStatus = nc.Status(time.Now().Unix())
	node.mu.Unlock()
	if gotUsedUp != 0 || gotUsedDown != 0 {
		t.Fatalf("node usage after reset = %d/%d, want 0/0", gotUsedUp, gotUsedDown)
	}
	if gotRawUp != 21*oneGB {
		t.Fatalf("node raw counter changed: %d", gotRawUp)
	}
	if gotResetAt == 0 {
		t.Fatal("node LastResetAt not updated")
	}
	if gotStatus != "active" {
		t.Fatalf("node status after reset = %q, want active", gotStatus)
	}
	m.mu.Lock()
	mc = findClientByName(m.findNodeLocked(nodeID).Clients, "alice")
	masterUsed := mc.UsedUp + mc.UsedDown
	m.mu.Unlock()
	if masterUsed != 0 {
		t.Fatalf("master cached usage after reset = %d, want 0", masterUsed)
	}
}
