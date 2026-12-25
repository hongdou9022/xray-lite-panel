package main

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

func TestRemoteClientReorderAndPin(t *testing.T) {
	now := time.Now().Unix()
	m := makeTestPanel(t, now)
	m.State.Settings.LineName = "OC"
	node, nodeID, _ := startJoinedTestNode(t, m)

	for _, name := range []string{"alpha", "beta"} {
		rr := callHandler(m.handleSubscriptions, http.MethodPost, "/api/subscriptions", map[string]any{
			"name": name, "group_name": "g", "lines": []string{nodeID},
		})
		if rr.Code != http.StatusOK {
			t.Fatalf("create subscription %s: %d %s", name, rr.Code, rr.Body.String())
		}
	}
	waitFor(t, 8*time.Second, "remote clients created", func() bool {
		node.mu.Lock()
		defer node.mu.Unlock()
		return len(node.State.Clients) == 2
	})
	node.mu.Lock()
	alphaID := findClientByName(node.State.Clients, "alpha").ID
	betaID := findClientByName(node.State.Clients, "beta").ID
	node.mu.Unlock()

	// Plain reorder: beta first, alpha second.
	rr := callHandler(m.handleNodeItem, http.MethodPost, "/api/nodes/"+nodeID+"/clients/reorder", map[string]any{
		"ids": []string{betaID, alphaID},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("reorder remote clients: %d %s", rr.Code, rr.Body.String())
	}
	check := func(desc string, wantIDs []string, wantPinned map[string]bool) {
		t.Helper()
		node.mu.Lock()
		got := orderedClients(node.State.Clients)
		node.mu.Unlock()
		if len(got) != len(wantIDs) {
			t.Fatalf("%s: node clients=%d want %d", desc, len(got), len(wantIDs))
		}
		for i, c := range got {
			if c.ID != wantIDs[i] {
				t.Fatalf("%s: node order[%d]=%s want %s", desc, i, c.Name, wantIDs[i])
			}
			if wantPinned != nil && c.Pinned != wantPinned[c.ID] {
				t.Fatalf("%s: node pinned[%s]=%v want %v", desc, c.Name, c.Pinned, wantPinned[c.ID])
			}
		}
		m.mu.Lock()
		n := m.findNodeLocked(nodeID)
		var master []*Client
		if n != nil {
			master = orderedClients(n.Clients)
		}
		m.mu.Unlock()
		if len(master) != len(wantIDs) {
			t.Fatalf("%s: master clients=%d want %d", desc, len(master), len(wantIDs))
		}
		for i, c := range master {
			if c.ID != wantIDs[i] {
				t.Fatalf("%s: master order[%d]=%s want %s", desc, i, c.Name, wantIDs[i])
			}
			if wantPinned != nil && c.Pinned != wantPinned[c.ID] {
				t.Fatalf("%s: master pinned[%s]=%v want %v", desc, c.Name, c.Pinned, wantPinned[c.ID])
			}
		}
	}
	check("plain reorder", []string{betaID, alphaID}, nil)

	// Pinning alpha should move it before beta even though its SortOrder is larger.
	rr = callHandler(m.handleNodeItem, http.MethodPost, "/api/nodes/"+nodeID+"/clients/reorder", map[string]any{
		"ids": []string{betaID, alphaID}, "pinned": map[string]bool{alphaID: true},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("pin remote client: %d %s", rr.Code, rr.Body.String())
	}
	check("pin alpha", []string{alphaID, betaID}, map[string]bool{alphaID: true, betaID: false})

	// Invalid client ids must be rejected.
	rr = callHandler(m.handleNodeItem, http.MethodPost, "/api/nodes/"+nodeID+"/clients/reorder", map[string]any{
		"ids": []string{alphaID, "missing"},
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("invalid remote reorder should be 400, got %d %s", rr.Code, rr.Body.String())
	}
}

func TestLineAndSubscriptionReorder(t *testing.T) {
	now := time.Now().Unix()
	m := makeTestPanel(t, now)
	m.State.Settings.LineName = "OC"
	_, nodeID, _ := startJoinedTestNode(t, m)

	// Line order: move the remote node before the local line.
	rr := callHandler(m.handleNodesReorder, http.MethodPost, "/api/nodes/reorder", map[string]any{
		"ids": []string{nodeID, LocalLineID},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("reorder lines: %d %s", rr.Code, rr.Body.String())
	}
	rr = callHandler(m.handleNodes, http.MethodGet, "/api/nodes", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("get nodes: %d %s", rr.Code, rr.Body.String())
	}
	var nodesResp struct {
		Local map[string]any   `json:"local"`
		Nodes []map[string]any `json:"nodes"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &nodesResp); err != nil {
		t.Fatal(err)
	}
	if len(nodesResp.Nodes) != 1 || nodesResp.Nodes[0]["sort_order"].(float64) != 1 {
		t.Fatalf("node sort order not persisted: %s", rr.Body.String())
	}
	if nodesResp.Local["sort_order"].(float64) != 2 {
		t.Fatalf("local sort order not persisted: %s", rr.Body.String())
	}
	rr = callHandler(m.handleNodesReorder, http.MethodPost, "/api/nodes/reorder", map[string]any{
		"ids": []string{LocalLineID},
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("incomplete line order should be 400, got %d", rr.Code)
	}

	// Subscription ordering.
	ids := make([]string, 0, 2)
	for _, name := range []string{"A", "B"} {
		rr = callHandler(m.handleSubscriptions, http.MethodPost, "/api/subscriptions", map[string]any{
			"name": name, "lines": []string{LocalLineID},
		})
		if rr.Code != http.StatusOK {
			t.Fatalf("create sub %s: %d %s", name, rr.Code, rr.Body.String())
		}
		var created struct {
			Subscription map[string]any `json:"subscription"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, created.Subscription["id"].(string))
	}
	rr = callHandler(m.handleSubscriptionsReorder, http.MethodPost, "/api/subscriptions/reorder", map[string]any{
		"ids": []string{ids[1], ids[0]},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("reorder subscriptions: %d %s", rr.Code, rr.Body.String())
	}
	rr = callHandler(m.handleSubscriptions, http.MethodGet, "/api/subscriptions", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("get subscriptions: %d %s", rr.Code, rr.Body.String())
	}
	var subsResp struct {
		Subscriptions []map[string]any `json:"subscriptions"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &subsResp); err != nil {
		t.Fatal(err)
	}
	if len(subsResp.Subscriptions) != 2 || subsResp.Subscriptions[0]["id"] != ids[1] || subsResp.Subscriptions[1]["id"] != ids[0] {
		t.Fatalf("subscription order not updated: %s", rr.Body.String())
	}
	if subsResp.Subscriptions[0]["sort_order"].(float64) != 1 || subsResp.Subscriptions[1]["sort_order"].(float64) != 2 {
		t.Fatalf("subscription sort_order not persisted: %s", rr.Body.String())
	}
}

func TestLegacySortOrderMigration(t *testing.T) {
	st := testState(time.Now().Unix(), "/bin/true", "/tmp/config.json")
	st.Federation = &Federation{
		Nodes:         []*Node{{ID: "node-1", Name: "OS"}, {ID: "node-2", Name: "SJ"}},
		Subscriptions: []*Subscription{{ID: "sub-1", Name: "A"}, {ID: "sub-2", Name: "B"}},
	}
	normalizeFederation(st)
	if st.Settings.LineSortOrder != 1 {
		t.Fatalf("local line order=%d want 1", st.Settings.LineSortOrder)
	}
	if st.Federation.Nodes[0].SortOrder != 2 || st.Federation.Nodes[1].SortOrder != 3 {
		t.Fatalf("node sort orders=%d,%d want 2,3", st.Federation.Nodes[0].SortOrder, st.Federation.Nodes[1].SortOrder)
	}
	if st.Federation.Subscriptions[0].SortOrder != 1 || st.Federation.Subscriptions[1].SortOrder != 2 {
		t.Fatalf("subscription sort orders=%d,%d want 1,2", st.Federation.Subscriptions[0].SortOrder, st.Federation.Subscriptions[1].SortOrder)
	}
}