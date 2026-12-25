package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---- runtime helpers -------------------------------------------------------

func nodeHostForNode(n *Node) string {
	if n == nil {
		return ""
	}
	if h := strings.TrimSpace(n.NodeHostEffective); h != "" {
		return h
	}
	if h := strings.TrimSpace(n.NodeHost); h != "" {
		return h
	}
	return strings.TrimSpace(n.Hostname)
}

func (p *Panel) nodeNotifyLocked(n *Node) chan struct{} {
	if n.Notify == nil {
		n.Notify = make(chan struct{}, 1)
	}
	return n.Notify
}

func (p *Panel) signalNodeLocked(n *Node) {
	ch := p.nodeNotifyLocked(n)
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (p *Panel) trimCommandsLocked(f *Federation) {
	if f == nil {
		return
	}
	const maxCommands = 300
	if len(f.Commands) <= maxCommands {
		return
	}
	keep := make([]*NodeCommand, 0, len(f.Commands))
	drop := len(f.Commands) - maxCommands
	for _, cmd := range f.Commands {
		if cmd == nil {
			continue
		}
		if drop > 0 && (cmd.Status == cmdStatusDone || cmd.Status == cmdStatusFailed) {
			drop--
			continue
		}
		keep = append(keep, cmd)
	}
	f.Commands = keep
}

// enqueueCommandLocked appends a persistent command and wakes any long poll.
// Caller must hold p.mu and should save state after making related changes.
func (p *Panel) enqueueCommandLocked(n *Node, typ string, payload any) (*NodeCommand, error) {
	f := ensureFederation(p.State)
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	cmd := &NodeCommand{
		ID:        "cmd-" + randomHex(8),
		NodeID:    n.ID,
		Type:      typ,
		Payload:   raw,
		Status:    cmdStatusPending,
		CreatedAt: p.now().Unix(),
	}
	f.Commands = append(f.Commands, cmd)
	p.trimCommandsLocked(f)
	p.signalNodeLocked(n)
	return cmd, nil
}

func (p *Panel) findCommandLocked(id string) *NodeCommand {
	if p.State.Federation == nil {
		return nil
	}
	for _, cmd := range p.State.Federation.Commands {
		if cmd != nil && cmd.ID == id {
			return cmd
		}
	}
	return nil
}

func (p *Panel) hasPendingDeleteCommandLocked(nodeID, clientID, clientName string) bool {
	if p.State.Federation == nil {
		return false
	}
	for _, cmd := range p.State.Federation.Commands {
		if cmd == nil || cmd.NodeID != nodeID || cmd.Type != cmdDeleteClient {
			continue
		}
		if cmd.Status != cmdStatusPending && cmd.Status != cmdStatusSent {
			continue
		}
		var pl clientDeletePayload
		if json.Unmarshal(cmd.Payload, &pl) != nil {
			continue
		}
		if clientID != "" && pl.ClientID == clientID {
			return true
		}
		if clientName != "" && pl.ClientName == clientName {
			return true
		}
	}
	return false
}

func (p *Panel) registerCommandWaiter(cmdID string) chan NodeCommandResult {
	p.masterMu.Lock()
	defer p.masterMu.Unlock()
	if p.cmdWaiters == nil {
		p.cmdWaiters = map[string]chan NodeCommandResult{}
	}
	if p.cmdResults == nil {
		p.cmdResults = map[string]NodeCommandResult{}
	}
	if res, ok := p.cmdResults[cmdID]; ok {
		delete(p.cmdResults, cmdID)
		ch := make(chan NodeCommandResult, 1)
		ch <- res
		return ch
	}
	ch := make(chan NodeCommandResult, 1)
	p.cmdWaiters[cmdID] = ch
	return ch
}

func (p *Panel) waitCommandResult(cmdID string, timeout time.Duration) (NodeCommandResult, bool) {
	ch := p.registerCommandWaiter(cmdID)
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case res := <-ch:
		return res, false
	case <-t.C:
		p.masterMu.Lock()
		delete(p.cmdWaiters, cmdID)
		p.masterMu.Unlock()
		return NodeCommandResult{}, true
	}
}

func (p *Panel) resolveCommandWaiter(res NodeCommandResult) {
	p.masterMu.Lock()
	defer p.masterMu.Unlock()
	if p.cmdWaiters == nil {
		p.cmdWaiters = map[string]chan NodeCommandResult{}
	}
	if p.cmdResults == nil {
		p.cmdResults = map[string]NodeCommandResult{}
	}
	if ch := p.cmdWaiters[res.CommandID]; ch != nil {
		delete(p.cmdWaiters, res.CommandID)
		select {
		case ch <- res:
		default:
		}
		return
	}
	p.cmdResults[res.CommandID] = res
	if len(p.cmdResults) > 200 {
		// Keep runtime bookkeeping bounded; stale entries are only a race
		// cushion for results that complete before a waiter registers.
		p.cmdResults = map[string]NodeCommandResult{res.CommandID: res}
	}
}

// enqueueCommand schedules a command for a node and saves the state.
func (p *Panel) enqueueCommand(nodeID, typ string, payload any) (*NodeCommand, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := p.findNodeLocked(nodeID)
	if n == nil {
		return nil, errors.New("节点不存在")
	}
	cmd, err := p.enqueueCommandLocked(n, typ, payload)
	if err != nil {
		return nil, err
	}
	if err := p.saveLocked(); err != nil {
		return nil, err
	}
	return cmd, nil
}

// runNodeCommand queues a command and waits briefly for the node result.
func (p *Panel) runNodeCommand(nodeID, typ string, payload any, timeout time.Duration) (NodeCommandResult, bool, error) {
	cmd, err := p.enqueueCommand(nodeID, typ, payload)
	if err != nil {
		return NodeCommandResult{}, false, err
	}
	res, timedOut := p.waitCommandResult(cmd.ID, timeout)
	return res, timedOut, nil
}

// ---- report ingestion / conflict handling ---------------------------------

func sanitizeNodeReport(rep *NodeReport) *NodeReport {
	if rep == nil {
		return nil
	}
	out := *rep
	out.Inbounds = out.Inbounds[:0]
	inbounds := make([]*InboundDef, 0, len(rep.Inbounds))
	for i, in := range rep.Inbounds {
		if in == nil || i >= 64 {
			continue
		}
		cp := *in
		cp.Settings = nil
		cp.StreamSettings = nil
		cp.Sniffing = nil
		inbounds = append(inbounds, &cp)
	}
	out.Inbounds = inbounds
	clients := make([]*Client, 0, len(rep.Clients))
	for i, c := range rep.Clients {
		if c == nil || c.ID == "" || c.Name == "" || i >= 2000 {
			continue
		}
		cp := *c
		cp.Token = ""
		cp.RawUp = 0
		cp.RawDown = 0
		cp.SubscriptionName = strings.TrimSpace(cp.SubscriptionName)
		normalizeClientReset(&cp)
		clients = append(clients, &cp)
	}
	normalizeClientOrder(clients)
	out.Clients = clients
	return &out
}

// diffReportUsage compares the previous cached client counters with a fresh
// node report and returns per-client positive deltas for the master-side
// aggregated traffic history.
func diffReportUsage(oldClients, reportClients []*Client) map[string][2]int64 {
	if len(oldClients) == 0 || len(reportClients) == 0 {
		return nil
	}
	oldByID := make(map[string]*Client, len(oldClients))
	for _, c := range oldClients {
		if c != nil {
			oldByID[c.ID] = c
		}
	}
	var out map[string][2]int64
	for _, c := range reportClients {
		if c == nil {
			continue
		}
		old := oldByID[c.ID]
		if old == nil {
			continue
		}
		up := c.UsedUp - old.UsedUp
		down := c.UsedDown - old.UsedDown
		if up < 0 || down < 0 {
			// Counter reset on the node; skip this sample instead of
			// subtracting history.
			continue
		}
		if up == 0 && down == 0 {
			continue
		}
		if out == nil {
			out = map[string][2]int64{}
		}
		out[c.ID] = [2]int64{up, down}
	}
	return out
}

func (p *Panel) recordRemoteTrafficDeltas(deltas map[string][2]int64) {
	if len(deltas) == 0 || p.traffic == nil {
		return
	}
	p.traffic.AddBatch(p.now().Unix(), deltas)
}

func (p *Panel) applyReportCacheLocked(n *Node, report *NodeReport) map[string][2]int64 {
	if n == nil || report == nil {
		return nil
	}
	deltas := diffReportUsage(n.Clients, report.Clients)
	oldByID := map[string]*Client{}
	for _, c := range n.Clients {
		if c != nil {
			oldByID[c.ID] = c
		}
	}
	host := strings.TrimSpace(report.NodeHost)
	if host == "" {
		host = strings.TrimSpace(n.NodeHost)
	}
	if host == "" {
		host = strings.TrimSpace(n.NodeHostEffective)
	}
	n.NodeHostEffective = host
	if report.Hostname != "" {
		n.Hostname = report.Hostname
	}
	if report.AgentVersion != "" {
		n.AgentVersion = report.AgentVersion
	}
	n.Xray = report.Xray
	inbounds := make([]*InboundDef, 0, len(report.Inbounds))
	for _, in := range report.Inbounds {
		if in != nil {
			cp := *in
			inbounds = append(inbounds, &cp)
		}
	}
	n.Inbounds = inbounds
	next := make([]*Client, 0, len(report.Clients))
	for _, c := range report.Clients {
		if c == nil {
			continue
		}
		cp := *c
		cp.Token = ""
		cp.RawUp = 0
		cp.RawDown = 0
		if old := oldByID[cp.ID]; old != nil && strings.TrimSpace(old.SubscriptionName) != "" {
			cp.SubscriptionName = strings.TrimSpace(old.SubscriptionName)
		}
		if sub := p.findSubscriptionByClientLocked(n.ID, cp.ID); sub != nil {
			cp.SubscriptionName = sub.Name
			cp.GroupName = subscriptionEffectiveGroup(sub)
		}
		next = append(next, &cp)
	}
	normalizeClientOrder(next)
	n.Clients = next
	p.prunePendingDeletesLocked(n)
	return deltas
}

// acceptReportAsKnownLocked makes the report the new authoritative cache.
// Used for the first report, command results, conflict resolution and cases
// where the node proves it matches the master's known hash.
func (p *Panel) acceptReportAsKnownLocked(n *Node, report *NodeReport, now int64) map[string][2]int64 {
	if n == nil || report == nil {
		return nil
	}
	deltas := p.applyReportCacheLocked(n, report)
	n.KnownHash = report.StateHash
	n.Conflict = false
	n.LiveReport = nil
	n.LastError = ""
	n.LastSeen = now
	n.Hostname = report.Hostname
	n.AgentVersion = report.AgentVersion
	n.Xray = report.Xray
	if n.JoinedAt == 0 {
		n.JoinedAt = now
	}
	// The join token and bootstrap template are only needed until the node
	// reports for the first time.
	n.JoinToken = ""
	n.JoinExpiresAt = 0
	n.Bootstrap = nil
	n.InflightCommandID = ""
	n.InflightSince = 0
	p.prunePendingDeletesLocked(n)
	return deltas
}

func (p *Panel) prunePendingDeletesLocked(n *Node) {
	if n == nil || len(n.PendingDeletes) == 0 {
		return
	}
	keep := n.PendingDeletes[:0]
	for _, pd := range n.PendingDeletes {
		if pd == nil {
			continue
		}
		found := false
		for _, c := range n.Clients {
			if c == nil {
				continue
			}
			if (pd.ClientID != "" && c.ID == pd.ClientID) || (pd.ClientID == "" && pd.ClientName != "" && c.Name == pd.ClientName) {
				found = true
				break
			}
		}
		if found {
			keep = append(keep, pd)
		}
	}
	n.PendingDeletes = keep
}

// ingestNodeReportLocked processes a status report and detects local divergence.
func (p *Panel) ingestNodeReportLocked(n *Node, report *NodeReport, now int64) map[string][2]int64 {
	if n == nil || report == nil {
		return nil
	}
	n.LastSeen = now
	if report.Hostname != "" {
		n.Hostname = report.Hostname
	}
	if report.AgentVersion != "" {
		n.AgentVersion = report.AgentVersion
	}
	n.Xray = report.Xray
	if report.NodeHost != "" && n.NodeHostEffective == "" {
		n.NodeHostEffective = report.NodeHost
	}

	if n.KnownHash == "" {
		return p.acceptReportAsKnownLocked(n, report, now)
	}
	if n.Conflict {
		if report.StateHash == n.KnownHash {
			return p.acceptReportAsKnownLocked(n, report, now)
		}
		n.LiveReport = report
		return nil
	}
	if report.StateHash == n.KnownHash {
		deltas := p.applyReportCacheLocked(n, report)
		n.LastError = ""
		n.LiveReport = nil
		return deltas
	}
	// A command we just sent may be applied on the node before its result
	// arrives; don't flag conflict during that short window.
	if n.InflightCommandID != "" && now-n.InflightSince < 30 {
		n.LiveReport = report
		return nil
	}
	if n.InflightCommandID != "" {
		if cmd := p.findCommandLocked(n.InflightCommandID); cmd != nil && (cmd.Status == cmdStatusSent || cmd.Status == cmdStatusPending) {
			cmd.Status = cmdStatusFailed
			cmd.Error = "命令结果超时/节点状态已变化"
			cmd.DoneAt = now
		}
		n.InflightCommandID = ""
		n.InflightSince = 0
	}
	n.Conflict = true
	n.LiveReport = report
	n.LastError = "节点本地状态与主控记录不一致，请选择以从端为准或以主控为准"
	return nil
}

func reconcileRemoteSubscriptionsLocked(p *Panel, n *Node, report *NodeReport) {
	if p.State == nil || p.State.Federation == nil || n == nil || report == nil {
		return
	}
	byID := map[string]*Client{}
	byName := map[string]*Client{}
	for _, c := range report.Clients {
		if c == nil {
			continue
		}
		byID[c.ID] = c
		if _, exists := byName[c.Name]; !exists {
			byName[c.Name] = c
		}
	}
	bound := map[string]*Subscription{}
	for _, sub := range p.State.Federation.Subscriptions {
		if sub == nil {
			continue
		}
		kept := make([]*SubscriptionLine, 0, len(sub.Lines))
		for _, ln := range sub.Lines {
			if ln == nil {
				continue
			}
			if ln.LineID != n.ID {
				kept = append(kept, ln)
				continue
			}
			c := byID[ln.ClientID]
			if c == nil && ln.ClientName != "" {
				c = byName[ln.ClientName]
			}
			if c == nil {
				// The client no longer exists locally; drop this line binding.
				continue
			}
			ln.ClientID = c.ID
			ln.ClientName = c.Name
			bound[c.ID] = sub
			kept = append(kept, ln)
		}
		sub.Lines = kept
		sub.UpdatedAt = p.now().Unix()
	}
	for _, c := range n.Clients {
		if c == nil {
			continue
		}
		if sub := bound[c.ID]; sub != nil {
			c.SubscriptionName = sub.Name
			c.GroupName = subscriptionEffectiveGroup(sub)
		} else {
			c.SubscriptionName = ""
		}
	}
}

// processPendingDeletes queues delete commands for clients left over from
// deleted subscriptions while a node was offline.
func (p *Panel) processPendingDeletes(nodeID string) {
	p.mu.Lock()
	n := p.findNodeLocked(nodeID)
	if n == nil || n.Conflict || len(n.PendingDeletes) == 0 || n.LastSeen == 0 {
		p.mu.Unlock()
		return
	}
	now := p.now().Unix()
	if now-n.LastSeen > int64(nodeOnlineWindow.Seconds()) {
		p.mu.Unlock()
		return
	}
	changed := false
	for _, pd := range n.PendingDeletes {
		if pd == nil {
			continue
		}
		if p.hasPendingDeleteCommandLocked(n.ID, pd.ClientID, pd.ClientName) {
			continue
		}
		_, err := p.enqueueCommandLocked(n, cmdDeleteClient, clientDeletePayload{ClientID: pd.ClientID, ClientName: pd.ClientName})
		if err == nil {
			changed = true
		}
	}
	if changed {
		_ = p.saveLocked()
	}
	p.mu.Unlock()
}

// ---- master-side node API handlers ----------------------------------------

func (p *Panel) nodeViewLocked(n *Node, now int64) map[string]any {
	clients := make([]map[string]any, 0, len(n.Clients))
	ordered := orderedClients(n.Clients)
	for _, c := range ordered {
		inName := ""
		if in := inboundByKeyIn(n.Inbounds, c.Inbound); in != nil {
			inName = in.Name
		}
		subName := ""
		if sub := p.findSubscriptionByClientLocked(n.ID, c.ID); sub != nil {
			subName = sub.Name
		} else {
			subName = strings.TrimSpace(c.SubscriptionName)
		}
		clients = append(clients, map[string]any{
			"id": c.ID, "name": c.Name, "inbound": c.Inbound, "inbound_name": inName,
			"enable": c.Enable, "status": c.Status(now),
			"expire_at": c.ExpireAt, "quota_bytes": c.QuotaBytes,
			"used_up": c.UsedUp, "used_down": c.UsedDown, "used_total": c.UsedUp + c.UsedDown,
			"group_name": c.GroupName, "group_effective": func() string {
				if sub := p.findSubscriptionByClientLocked(n.ID, c.ID); sub != nil {
					return subscriptionEffectiveGroup(sub)
				}
				if strings.TrimSpace(c.GroupName) != "" {
					return c.GroupName
				}
				return c.Name
			}(), "alias": "", "alias_effective": n.Name,
			"note": c.Note, "created_at": c.CreatedAt,
			"pinned": c.Pinned, "sort_order": c.SortOrder,
			"reset_period": c.ResetPeriod, "last_reset_at": c.LastResetAt,
			"next_reset_at":     nextResetAt(c, now),
			"subscription_name": subName,
		})
	}
	inbounds := make([]map[string]any, 0, len(n.Inbounds))
	for _, in := range n.Inbounds {
		inbounds = append(inbounds, map[string]any{
			"key": in.Key, "name": in.Name, "protocol": in.Protocol, "port": in.Port,
			"listen": in.effectiveListen(), "public_port": in.effectivePublicPort(), "enable": in.Enable,
		})
	}
	status := nodeStatusLabel(n, now)
	pendingDeletes := make([]map[string]any, 0, len(n.PendingDeletes))
	for _, pd := range n.PendingDeletes {
		if pd != nil {
			pendingDeletes = append(pendingDeletes, map[string]any{
				"client_id": pd.ClientID, "client_name": pd.ClientName, "created_at": pd.CreatedAt,
			})
		}
	}
	var liveClients []map[string]any
	if n.LiveReport != nil {
		liveClients = make([]map[string]any, 0, len(n.LiveReport.Clients))
		for _, c := range orderedClients(n.LiveReport.Clients) {
			liveClients = append(liveClients, map[string]any{
				"id": c.ID, "name": c.Name, "inbound": c.Inbound, "enable": c.Enable,
				"expire_at": c.ExpireAt, "quota_bytes": c.QuotaBytes,
				"used_total": c.UsedUp + c.UsedDown, "alias": c.Alias,
			})
		}
	}
	var joinToken any
	if n.JoinToken != "" && n.JoinExpiresAt > now {
		joinToken = n.JoinToken
	}
	return map[string]any{
		"id": n.ID, "name": n.Name, "node_host": n.NodeHost,
		"node_host_effective": n.NodeHostEffective,
		"status":              status, "online": nodeOnline(n, now),
		"joined_at": n.JoinedAt, "last_seen": n.LastSeen,
		"hostname": n.Hostname, "agent_version": n.AgentVersion,
		"xray": n.Xray, "inbounds": inbounds, "clients": clients,
		"pending_deletes": pendingDeletes,
		"conflict":        n.Conflict, "live_report": map[string]any{
			"hostname": func() string {
				if n.LiveReport != nil {
					return n.LiveReport.Hostname
				}
				return ""
			}(),
			"now": func() int64 {
				if n.LiveReport != nil {
					return n.LiveReport.Now
				}
				return 0
			}(),
			"clients": liveClients,
		},
		"pending_command": n.InflightCommandID,
		"last_error":      n.LastError,
		"sort_order":      n.SortOrder,
		"join_token":      joinToken, "join_expires_at": n.JoinExpiresAt,
		"has_bootstrap": n.Bootstrap != nil && len(n.Bootstrap.Inbounds) > 0,
	}
}

func inboundByKeyIn(list []*InboundDef, key string) *InboundDef {
	for _, in := range list {
		if in != nil && in.Key == key {
			return in
		}
	}
	return nil
}

func (p *Panel) lineSortOrderLocalLocked() int64 {
	if p.State.Settings.LineSortOrder > 0 {
		return p.State.Settings.LineSortOrder
	}
	return 1
}

func (p *Panel) maxLineSortOrderLocked() int64 {
	max := p.lineSortOrderLocalLocked()
	if p.State.Federation != nil {
		for _, n := range p.State.Federation.Nodes {
			if n != nil && n.SortOrder > max {
				max = n.SortOrder
			}
		}
	}
	return max
}

func (p *Panel) handleNodesReorder(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req reorderIDsReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	p.mu.Lock()
	f := p.State.Federation
	if f == nil {
		p.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "当前没有可排序的线路")
		return
	}
	nodeByID := map[string]*Node{}
	nodeCount := 0
	for _, n := range f.Nodes {
		if n != nil {
			nodeByID[n.ID] = n
			nodeCount++
		}
	}
	if len(req.IDs) != nodeCount+1 {
		p.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "排序列表与当前线路不一致，请刷新后重试")
		return
	}
	seen := map[string]bool{}
	for _, id := range req.IDs {
		if seen[id] || (id != LocalLineID && nodeByID[id] == nil) {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "排序列表与当前线路不一致，请刷新后重试")
			return
		}
		seen[id] = true
	}
	if !seen[LocalLineID] {
		p.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "排序列表与当前线路不一致，请刷新后重试")
		return
	}
	prevLocal := p.State.Settings.LineSortOrder
	prevNodes := make(map[string]int64, len(nodeByID))
	for id, n := range nodeByID {
		prevNodes[id] = n.SortOrder
	}
	for i, id := range req.IDs {
		if id == LocalLineID {
			p.State.Settings.LineSortOrder = int64(i + 1)
		} else {
			nodeByID[id].SortOrder = int64(i + 1)
		}
	}
	if err := p.saveLocked(); err != nil {
		p.State.Settings.LineSortOrder = prevLocal
		for id, order := range prevNodes {
			if n := nodeByID[id]; n != nil {
				n.SortOrder = order
			}
		}
		p.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "保存线路排序失败")
		return
	}
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *Panel) handleNodeClientsReorder(w http.ResponseWriter, r *http.Request, nodeID string) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !p.checkNodeOnlineForCommand(w, nodeID) {
		return
	}
	var req reorderClientsReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	p.mu.Lock()
	n := p.findNodeLocked(nodeID)
	if n == nil {
		p.mu.Unlock()
		writeErr(w, http.StatusNotFound, "节点不存在")
		return
	}
	err := validateClientOrderRequest(n.Clients, req)
	p.mu.Unlock()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	res, timedOut, err := p.runNodeCommand(nodeID, cmdReorderClients, req, 8*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if timedOut {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pending": true})
		return
	}
	if !res.OK {
		writeErr(w, http.StatusBadRequest, "从端排序失败: "+res.Error)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *Panel) handleNodes(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		now := p.now().Unix()
		p.mu.Lock()
		var sortedNodes []*Node
		if p.State.Federation != nil {
			for _, n := range p.State.Federation.Nodes {
				if n != nil {
					sortedNodes = append(sortedNodes, n)
				}
			}
		}
		sort.SliceStable(sortedNodes, func(i, j int) bool { return sortedNodes[i].SortOrder < sortedNodes[j].SortOrder })
		nodes := make([]map[string]any, 0, len(sortedNodes))
		for _, n := range sortedNodes {
			nodes = append(nodes, p.nodeViewLocked(n, now))
		}
		localName := p.effectiveLineNameLocked()
		localHost := nodeHostForSettings(p.State.Settings)
		localClients := len(p.State.Clients)
		localInbounds := len(p.State.Inbounds)
		localSortOrder := p.State.Settings.LineSortOrder
		if localSortOrder <= 0 {
			localSortOrder = 1
		}
		p.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"local": map[string]any{
				"id": LocalLineID, "name": localName, "node_host": localHost,
				"client_count": localClients, "inbound_count": localInbounds,
				"sort_order": localSortOrder,
			},
			"nodes":       nodes,
			"server_time": now,
		})
	case http.MethodPost:
		p.handleNodeCreate(w, r)
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

type createNodeReq struct {
	Name      string        `json:"name"`
	NodeHost  string        `json:"node_host"`
	Port      int           `json:"port"`
	SNI       string        `json:"sni"`
	Bootstrap *bool         `json:"bootstrap"`
	Inbounds  []*InboundDef `json:"inbounds,omitempty"`
}

func (p *Panel) handleNodeCreate(w http.ResponseWriter, r *http.Request) {
	var req createNodeReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || !validGroupName(name) {
		writeErr(w, http.StatusBadRequest, "线路名称无效（最长 40 字符）")
		return
	}
	if name == "local" || name == "本机" {
		writeErr(w, http.StatusBadRequest, "线路名称不能使用保留名")
		return
	}
	host := strings.TrimSpace(req.NodeHost)
	if host != "" && !validNodeHost(host) {
		writeErr(w, http.StatusBadRequest, "线路地址需为纯域名或 IP")
		return
	}
	port := req.Port
	if port == 0 {
		port = 443
	}
	if port < 1 || port > 65535 {
		writeErr(w, http.StatusBadRequest, "端口无效")
		return
	}
	wantBootstrap := req.Bootstrap != nil && *req.Bootstrap
	if len(req.Inbounds) > 0 {
		wantBootstrap = true
	}
	var bootstrap *NodeBootstrap
	if wantBootstrap {
		if host == "" {
			writeErr(w, http.StatusBadRequest, "为新节点生成初始线路时必须填写线路地址")
			return
		}
		var inbounds []*InboundDef
		if len(req.Inbounds) > 0 {
			for _, in := range req.Inbounds {
				if in == nil || strings.TrimSpace(in.Name) == "" {
					writeErr(w, http.StatusBadRequest, "初始入站配置无效")
					return
				}
				cp := *in
				if cp.Key == "" {
					cp.Key = "reality"
				}
				if cp.Protocol != "vless" && cp.Protocol != "vmess" {
					writeErr(w, http.StatusBadRequest, "初始入站仅支持 vless / vmess")
					return
				}
				if err := validateInboundNetwork(&cp); err != nil {
					writeErr(w, http.StatusBadRequest, err.Error())
					return
				}
				inbounds = append(inbounds, &cp)
			}
		} else {
			inb, err := generateRealityInbound("VLESS-Reality-"+name, host, port, req.SNI)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			inbounds = []*InboundDef{inb}
		}
		bootstrap = &NodeBootstrap{NodeHost: host, PublicHost: host, Inbounds: inbounds}
	}

	now := p.now().Unix()
	p.mu.Lock()
	f := ensureFederation(p.State)
	if p.State.Settings.LineSortOrder <= 0 {
		p.State.Settings.LineSortOrder = 1
	}
	if p.findNodeByNameLocked(name) != nil {
		p.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "线路名称已存在")
		return
	}
	n := &Node{
		ID:            "node-" + randomHex(6),
		Name:          name,
		NodeHost:      host,
		JoinToken:     newJoinToken(),
		JoinExpiresAt: now + int64(joinTokenTTL.Seconds()),
		Bootstrap:     bootstrap,
		SortOrder:     p.maxLineSortOrderLocked() + 1,
	}
	f.Nodes = append(f.Nodes, n)
	if err := p.saveLocked(); err != nil {
		f.Nodes = f.Nodes[:len(f.Nodes)-1]
		p.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "保存节点失败")
		return
	}
	view := p.nodeViewLocked(n, now)
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node": view, "join_token": n.JoinToken, "join_expires_at": n.JoinExpiresAt})
}

func (p *Panel) handleNodeItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/nodes/")
	parts := strings.SplitN(rest, "/", 2)
	id := parts[0]
	action := ""
	if len(parts) == 2 {
		action = parts[1]
	}
	switch action {
	case "global-config":
		p.handleNodeGlobalConfig(w, r, id)
		return
	case "inbounds":
		p.handleNodeInbounds(w, r, id)
		return
	case "logs":
		p.handleNodeLogs(w, r, id)
		return
	case "clients/reorder":
		p.handleNodeClientsReorder(w, r, id)
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	switch action {
	case "join-token":
		p.handleNodeRegenerateJoinToken(w, r, id)
	case "delete":
		p.handleNodeDelete(w, r, id)
	case "resolve":
		p.handleNodeResolve(w, r, id)
	case "update":
		if id == LocalLineID {
			p.handleLocalLineUpdate(w, r)
			return
		}
		p.handleNodeUpdate(w, r, id)
	default:
		if strings.HasPrefix(action, "clients/") {
			p.handleRemoteClientAction(w, r, id, strings.TrimPrefix(action, "clients/"))
			return
		}
		writeErr(w, http.StatusNotFound, "unknown action")
	}
}

func (p *Panel) checkNodeOnlineForCommand(w http.ResponseWriter, id string) bool {
	p.mu.Lock()
	n := p.findNodeLocked(id)
	if n == nil {
		p.mu.Unlock()
		writeErr(w, http.StatusNotFound, "节点不存在")
		return false
	}
	name := n.Name
	conflict := n.Conflict
	online := nodeOnline(n, p.now().Unix())
	p.mu.Unlock()
	if conflict {
		writeErr(w, http.StatusConflict, "线路「"+name+"」存在状态冲突，请先处理冲突")
		return false
	}
	if !online {
		writeErr(w, http.StatusConflict, "线路「"+name+"」当前离线，无法执行实时操作")
		return false
	}
	return true
}

func (p *Panel) handleNodeGlobalConfig(w http.ResponseWriter, r *http.Request, id string) {
	if !p.checkNodeOnlineForCommand(w, id) {
		return
	}
	if r.Method == http.MethodGet {
		res, timedOut, err := p.runNodeCommand(id, cmdGetConfig, getConfigPayload{Section: "global"}, 8*time.Second)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		if timedOut {
			writeErr(w, http.StatusGatewayTimeout, "从端响应超时，请稍后重试")
			return
		}
		if !res.OK {
			writeErr(w, http.StatusBadGateway, res.Error)
			return
		}
		if len(res.Data) == 0 {
			writeErr(w, http.StatusBadGateway, "从端未返回配置数据")
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(res.Data)
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 512*1024))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "读取请求失败")
		return
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil {
		writeErr(w, http.StatusBadRequest, "需要 JSON 对象，包含 log / dns / routing / outbounds")
		return
	}
	res, timedOut, err := p.runNodeCommand(id, cmdSetGlobalConfig, json.RawMessage(body), 12*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	if timedOut {
		writeErr(w, http.StatusGatewayTimeout, "从端执行超时，命令可能稍后生效，请刷新确认")
		return
	}
	if !res.OK {
		writeErr(w, http.StatusBadRequest, res.Error)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *Panel) handleNodeInbounds(w http.ResponseWriter, r *http.Request, id string) {
	if !p.checkNodeOnlineForCommand(w, id) {
		return
	}
	if r.Method == http.MethodGet {
		res, timedOut, err := p.runNodeCommand(id, cmdGetConfig, getConfigPayload{Section: "inbounds"}, 8*time.Second)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		if timedOut {
			writeErr(w, http.StatusGatewayTimeout, "从端响应超时，请稍后重试")
			return
		}
		if !res.OK {
			writeErr(w, http.StatusBadGateway, res.Error)
			return
		}
		if len(res.Data) == 0 {
			writeErr(w, http.StatusBadGateway, "从端未返回配置数据")
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(res.Data)
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 512*1024))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "读取请求失败")
		return
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(body, &arr); err != nil {
		writeErr(w, http.StatusBadRequest, "需要 JSON 数组（入站定义列表）")
		return
	}
	res, timedOut, err := p.runNodeCommand(id, cmdSetInbounds, json.RawMessage(body), 12*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	if timedOut {
		writeErr(w, http.StatusGatewayTimeout, "从端执行超时，命令可能稍后生效，请刷新确认")
		return
	}
	if !res.OK {
		writeErr(w, http.StatusBadRequest, res.Error)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *Panel) handleNodeLogs(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !p.checkNodeOnlineForCommand(w, id) {
		return
	}
	lines := 200
	if raw := strings.TrimSpace(r.URL.Query().Get("lines")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			lines = n
		}
	}
	if lines > 500 {
		lines = 500
	}
	level := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("level")))
	if level == "" {
		level = "all"
	}
	if level != "all" && level != "warn" && level != "error" {
		writeErr(w, http.StatusBadRequest, "level 仅支持 all / warn / error")
		return
	}
	res, timedOut, err := p.runNodeCommand(id, cmdGetLogs, getLogsPayload{Lines: lines, Level: level}, 8*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	if timedOut {
		writeErr(w, http.StatusGatewayTimeout, "获取从端日志超时，请稍后重试")
		return
	}
	if !res.OK {
		writeErr(w, http.StatusBadGateway, res.Error)
		return
	}
	var data nodeLogsResponse
	if err := json.Unmarshal(res.Data, &data); err != nil {
		writeErr(w, http.StatusBadGateway, "从端返回的日志数据无效")
		return
	}
	if data.Logs == nil {
		data.Logs = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id": id, "logs": data.Logs, "running": data.Running,
		"version": data.Version, "started_at": data.StartedAt,
		"buffered_lines": data.BufferedLines, "level": data.Level,
		"requested": data.Requested, "fetched_at": p.now().Unix(),
	})
}

func (p *Panel) handleNodeRegenerateJoinToken(w http.ResponseWriter, r *http.Request, id string) {
	now := p.now().Unix()
	p.mu.Lock()
	n := p.findNodeLocked(id)
	if n == nil {
		p.mu.Unlock()
		writeErr(w, http.StatusNotFound, "节点不存在")
		return
	}
	if n.KnownHash != "" || n.JoinedAt != 0 {
		p.mu.Unlock()
		writeErr(w, http.StatusConflict, "节点已加入，无需重新生成加入令牌")
		return
	}
	n.JoinToken = newJoinToken()
	n.JoinExpiresAt = now + int64(joinTokenTTL.Seconds())
	if err := p.saveLocked(); err != nil {
		p.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "保存失败")
		return
	}
	token := n.JoinToken
	exp := n.JoinExpiresAt
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "join_token": token, "join_expires_at": exp})
}

// handleLocalLineUpdate edits the local (master) line's display name and node
// host directly from the unified lines page.
func (p *Panel) handleLocalLineUpdate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     *string `json:"name"`
		NodeHost *string `json:"node_host"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	p.mu.Lock()
	next := p.State.Settings
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "local" || !validGroupName(name) {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "线路名称无效（最长 40 个字符，不能使用保留名 local）")
			return
		}
		next.LineName = name
	}
	if req.NodeHost != nil {
		host := strings.TrimSpace(*req.NodeHost)
		if host != "" && !validNodeHost(host) {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "线路地址需为纯域名或 IP（不要带 http://、端口、路径）")
			return
		}
		next.NodeHost = host
	}
	p.State.Settings = next
	if err := p.saveLocked(); err != nil {
		p.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "保存失败")
		return
	}
	now := p.now().Unix()
	local := map[string]any{
		"id": LocalLineID, "name": p.effectiveLineNameLocked(),
		"node_host":           p.State.Settings.NodeHost,
		"node_host_effective": nodeHostForSettings(p.State.Settings),
		"client_count":        len(p.State.Clients), "inbound_count": len(p.State.Inbounds),
		"sort_order": p.lineSortOrderLocalLocked(),
	}
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "local": local, "server_time": now})
}

func (p *Panel) handleNodeUpdate(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Name     *string `json:"name"`
		NodeHost *string `json:"node_host"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	p.mu.Lock()
	n := p.findNodeLocked(id)
	if n == nil {
		p.mu.Unlock()
		writeErr(w, http.StatusNotFound, "节点不存在")
		return
	}
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" || !validGroupName(name) || name == "local" || name == "本机" {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "线路名称无效")
			return
		}
		if other := p.findNodeByNameLocked(name); other != nil && other.ID != id {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "线路名称已存在")
			return
		}
		n.Name = name
	}
	if req.NodeHost != nil {
		host := strings.TrimSpace(*req.NodeHost)
		if host != "" && !validNodeHost(host) {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "线路地址无效")
			return
		}
		n.NodeHost = host
	}
	if err := p.saveLocked(); err != nil {
		p.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "保存失败")
		return
	}
	now := p.now().Unix()
	view := p.nodeViewLocked(n, now)
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node": view})
}

func (p *Panel) handleNodeDelete(w http.ResponseWriter, r *http.Request, id string) {
	p.mu.Lock()
	f := ensureFederation(p.State)
	idx := -1
	var n *Node
	for i, nn := range f.Nodes {
		if nn != nil && nn.ID == id {
			idx = i
			n = nn
			break
		}
	}
	if n == nil {
		p.mu.Unlock()
		writeErr(w, http.StatusNotFound, "节点不存在")
		return
	}
	for _, sub := range f.Subscriptions {
		if sub == nil {
			continue
		}
		for _, ln := range sub.Lines {
			if ln != nil && ln.LineID == id {
				p.mu.Unlock()
				writeErr(w, http.StatusConflict, "该线路仍被订阅「"+sub.Name+"」使用，请先从订阅移除")
				return
			}
		}
	}
	f.Nodes = append(f.Nodes[:idx], f.Nodes[idx+1:]...)
	keptCmd := f.Commands[:0]
	for _, cmd := range f.Commands {
		if cmd == nil || cmd.NodeID == id {
			continue
		}
		keptCmd = append(keptCmd, cmd)
	}
	f.Commands = keptCmd
	if err := p.saveLocked(); err != nil {
		p.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "保存失败")
		return
	}
	name := n.Name
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": name})
}

func (p *Panel) handleNodeResolve(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Choice string `json:"choice"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	choice := strings.ToLower(strings.TrimSpace(req.Choice))
	now := p.now().Unix()
	p.mu.Lock()
	n := p.findNodeLocked(id)
	if n == nil {
		p.mu.Unlock()
		writeErr(w, http.StatusNotFound, "节点不存在")
		return
	}
	if !n.Conflict || n.LiveReport == nil {
		p.mu.Unlock()
		writeErr(w, http.StatusConflict, "节点当前没有待处理的状态冲突")
		return
	}
	if choice == "remote" {
		rep := sanitizeNodeReport(n.LiveReport)
		deltas := p.acceptReportAsKnownLocked(n, rep, now)
		reconcileRemoteSubscriptionsLocked(p, n, rep)
		if err := p.saveLocked(); err != nil {
			p.mu.Unlock()
			writeErr(w, http.StatusInternalServerError, "保存失败")
			return
		}
		p.mu.Unlock()
		p.recordRemoteTrafficDeltas(deltas)
		p.processPendingDeletes(id)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "choice": "remote"})
		return
	}
	if choice != "master" {
		p.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "choice 只能是 remote 或 master")
		return
	}
	if !nodeOnline(n, now) {
		p.mu.Unlock()
		writeErr(w, http.StatusConflict, "节点当前离线，无法以主控为准下发配置；可先在从端本地处理或等待上线")
		return
	}
	clients := cloneClients(n.Clients)
	for _, c := range clients {
		c.Token = ""
		c.RawUp = 0
		c.RawDown = 0
	}
	cmd, err := p.enqueueCommandLocked(n, cmdReplaceClients, replaceClientsPayload{Clients: clients})
	if err != nil {
		p.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "下发命令失败: "+err.Error())
		return
	}
	if err := p.saveLocked(); err != nil {
		p.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "保存失败")
		return
	}
	cmdID := cmd.ID
	p.mu.Unlock()

	res, timedOut := p.waitCommandResult(cmdID, 10*time.Second)
	if timedOut {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "choice": "master", "pending": true})
		return
	}
	if !res.OK {
		writeErr(w, http.StatusBadRequest, "从端应用主控配置失败: "+res.Error)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "choice": "master"})
}

// ---- node-auth API (outside panel base path) -------------------------------

func (p *Panel) authenticateNode(r *http.Request) (string, bool) {
	id := strings.TrimSpace(r.Header.Get("X-Node-ID"))
	secret := strings.TrimSpace(r.Header.Get("X-Node-Secret"))
	if id == "" || secret == "" {
		return "", false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	n := p.findNodeLocked(id)
	if n == nil || n.SecretHash == "" || !secretMatchesHash(secret, n.SecretHash) {
		return "", false
	}
	return id, true
}

func (p *Panel) handleNodeAPI(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, NodeAPIPrefix)
	switch path {
	case "/join":
		p.handleNodeJoin(w, r)
	case "/status":
		p.handleNodeStatus(w, r)
	case "/poll":
		p.handleNodePoll(w, r)
	case "/result":
		p.handleNodeResult(w, r)
	default:
		writeErr(w, http.StatusNotFound, "not found")
	}
}

func (p *Panel) handleNodeJoin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		JoinToken    string `json:"join_token"`
		Hostname     string `json:"hostname"`
		AgentVersion string `json:"agent_version"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	token := strings.TrimSpace(req.JoinToken)
	if token == "" {
		writeErr(w, http.StatusForbidden, "缺少加入令牌")
		return
	}
	now := p.now().Unix()
	p.mu.Lock()
	f := ensureFederation(p.State)
	var n *Node
	for _, nn := range f.Nodes {
		if nn != nil && nn.JoinToken != "" && nn.JoinToken == token {
			n = nn
			break
		}
	}
	if n == nil {
		p.mu.Unlock()
		writeErr(w, http.StatusForbidden, "加入令牌无效或已被使用")
		return
	}
	if n.JoinExpiresAt > 0 && now > n.JoinExpiresAt {
		p.mu.Unlock()
		writeErr(w, http.StatusForbidden, "加入令牌已过期，请在主控重新生成")
		return
	}
	if n.KnownHash != "" {
		p.mu.Unlock()
		writeErr(w, http.StatusForbidden, "节点已加入，加入令牌已失效")
		return
	}
	secret := newNodeSecret()
	n.SecretHash = hashSecret(secret)
	if n.JoinedAt == 0 {
		n.JoinedAt = now
	}
	n.Hostname = strings.TrimSpace(req.Hostname)
	n.AgentVersion = strings.TrimSpace(req.AgentVersion)
	n.LastError = ""
	var bootstrap *NodeBootstrap
	if n.Bootstrap != nil {
		cp := *n.Bootstrap
		cp.Inbounds = make([]*InboundDef, 0, len(n.Bootstrap.Inbounds))
		for _, in := range n.Bootstrap.Inbounds {
			if in != nil {
				ic := *in
				cp.Inbounds = append(cp.Inbounds, &ic)
			}
		}
		bootstrap = &cp
	}
	if err := p.saveLocked(); err != nil {
		p.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "保存失败")
		return
	}
	nodeID := n.ID
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "node_id": nodeID, "node_secret": secret,
		"bootstrap": bootstrap, "server_time": now,
	})
}

func (p *Panel) handleNodeStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	nodeID, ok := p.authenticateNode(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "节点认证失败")
		return
	}
	var rep NodeReport
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&rep); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "状态数据格式错误")
		return
	}
	repPtr := sanitizeNodeReport(&rep)
	now := p.now().Unix()

	p.mu.Lock()
	n := p.findNodeLocked(nodeID)
	if n == nil {
		p.mu.Unlock()
		writeErr(w, http.StatusUnauthorized, "节点不存在")
		return
	}
	deltas := p.ingestNodeReportLocked(n, repPtr, now)
	conflict := n.Conflict
	if !conflict {
		reconcileRemoteSubscriptionsLocked(p, n, repPtr)
	}
	if conflict && n.InflightCommandID == "" {
		// Conflict must block ordinary commands; leave the node polling so it
		// can receive a replace_clients command after administrator resolution.
	}
	if err := p.saveLocked(); err != nil {
		p.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "保存失败")
		return
	}
	p.mu.Unlock()
	p.recordRemoteTrafficDeltas(deltas)
	if !conflict {
		p.processPendingDeletes(nodeID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "conflict": conflict, "server_time": now})
}

func (p *Panel) handleNodePoll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	nodeID, ok := p.authenticateNode(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "节点认证失败")
		return
	}
	waitSec := 25
	if v := r.URL.Query().Get("wait"); v != "" {
		if n, err := parseIntSmall(v); err == nil {
			if n < 0 {
				n = 0
			}
			if n > 25 {
				n = 25
			}
			waitSec = n
		}
	}
	timer := time.NewTimer(time.Duration(waitSec) * time.Second)
	defer timer.Stop()
	for {
		p.mu.Lock()
		n := p.findNodeLocked(nodeID)
		if n == nil {
			p.mu.Unlock()
			writeErr(w, http.StatusUnauthorized, "节点不存在")
			return
		}
		now := p.now().Unix()
		var picked *NodeCommand
		if p.State.Federation != nil {
			for _, cmd := range p.State.Federation.Commands {
				if cmd == nil || cmd.NodeID != nodeID || cmd.Status != cmdStatusPending {
					continue
				}
				if n.Conflict && cmd.Type != cmdReplaceClients {
					continue
				}
				picked = cmd
				break
			}
		}
		if picked != nil {
			picked.Status = cmdStatusSent
			picked.SentAt = now
			n.InflightCommandID = picked.ID
			n.InflightSince = now
			_ = p.saveLocked()
			cmdCopy := *picked
			p.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "command": &cmdCopy, "server_time": now})
			return
		}
		ch := p.nodeNotifyLocked(n)
		p.mu.Unlock()

		select {
		case <-ch:
			continue
		case <-timer.C:
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "command": nil, "server_time": p.now().Unix()})
			return
		case <-r.Context().Done():
			return
		}
	}
}

func parseIntSmall(s string) (int, error) {
	var n int
	_, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &n)
	return n, err
}

func (p *Panel) handleNodeResult(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	nodeID, ok := p.authenticateNode(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "节点认证失败")
		return
	}
	var res NodeCommandResult
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 3<<20)).Decode(&res); err != nil {
		writeErr(w, http.StatusBadRequest, "结果格式错误")
		return
	}
	if strings.TrimSpace(res.CommandID) == "" {
		writeErr(w, http.StatusBadRequest, "缺少 command_id")
		return
	}
	res.Report = sanitizeNodeReport(res.Report)
	now := p.now().Unix()
	shouldProcessDeletes := false
	var deltas map[string][2]int64

	p.mu.Lock()
	n := p.findNodeLocked(nodeID)
	if n == nil {
		p.mu.Unlock()
		writeErr(w, http.StatusUnauthorized, "节点不存在")
		return
	}
	cmd := p.findCommandLocked(res.CommandID)
	if cmd == nil || cmd.NodeID != nodeID {
		p.mu.Unlock()
		// Duplicate/late result for a pruned command: acknowledge so the node
		// does not retry forever.
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ignored": true})
		return
	}
	if cmd.Status == cmdStatusDone || cmd.Status == cmdStatusFailed {
		p.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "already": true})
		return
	}
	if res.OK {
		cmd.Status = cmdStatusDone
		cmd.Error = ""
		if res.Report != nil {
			deltas = p.acceptReportAsKnownLocked(n, res.Report, now)
			reconcileRemoteSubscriptionsLocked(p, n, res.Report)
			shouldProcessDeletes = true
		} else if n.InflightCommandID == cmd.ID {
			n.InflightCommandID = ""
			n.InflightSince = 0
		}
	} else {
		cmd.Status = cmdStatusFailed
		cmd.Error = strings.TrimSpace(res.Error)
		if res.Report != nil {
			deltas = p.ingestNodeReportLocked(n, res.Report, now)
		}
		if n.InflightCommandID == cmd.ID {
			n.InflightCommandID = ""
			n.InflightSince = 0
		}
		if cmd.Type == cmdDeleteClient && !n.Conflict {
			var pl clientDeletePayload
			if json.Unmarshal(cmd.Payload, &pl) == nil {
				p.addPendingDeleteLocked(n, pl.ClientID, pl.ClientName, now)
			}
		}
	}
	cmd.DoneAt = now
	_ = p.saveLocked()
	p.mu.Unlock()

	// Notify waiters after releasing p.mu.
	res.CommandID = cmd.ID
	res.OK = cmd.Status == cmdStatusDone
	if res.Error == "" && cmd.Status == cmdStatusFailed {
		res.Error = cmd.Error
	}
	p.resolveCommandWaiter(res)
	p.recordRemoteTrafficDeltas(deltas)
	if shouldProcessDeletes && !n.Conflict {
		p.processPendingDeletes(nodeID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---- remote client management (master UI -> node commands) ----------------

func (p *Panel) handleRemoteClientAction(w http.ResponseWriter, r *http.Request, nodeID, rest string) {
	parts := strings.SplitN(rest, "/", 2)
	clientID := parts[0]
	action := ""
	if len(parts) == 2 {
		action = parts[1]
	}
	if clientID == "" || action == "" {
		writeErr(w, http.StatusNotFound, "unknown action")
		return
	}
	now := p.now().Unix()
	switch action {
	case "update":
		var req updateClientReq
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "请求格式错误")
			return
		}
		p.mu.Lock()
		n := p.findNodeLocked(nodeID)
		if n == nil {
			p.mu.Unlock()
			writeErr(w, http.StatusNotFound, "节点不存在")
			return
		}
		if n.Conflict {
			p.mu.Unlock()
			writeErr(w, http.StatusConflict, "节点状态冲突，请先处理冲突")
			return
		}
		c := findClientByID(n.Clients, clientID)
		if c == nil {
			p.mu.Unlock()
			writeErr(w, http.StatusNotFound, "客户端不存在")
			return
		}
		sub := p.findSubscriptionByClientLocked(nodeID, clientID)
		if sub != nil {
			if (req.Name != nil && strings.TrimSpace(*req.Name) != c.Name) || (req.Inbound != nil && strings.TrimSpace(*req.Inbound) != c.Inbound) {
				p.mu.Unlock()
				writeErr(w, http.StatusConflict, "客户端已关联订阅「"+sub.Name+"」，不能在客户端侧改名或切换入站")
				return
			}
			if req.GroupName != nil && strings.TrimSpace(*req.GroupName) != subscriptionEffectiveGroup(sub) {
				p.mu.Unlock()
				writeErr(w, http.StatusConflict, "客户端已关联订阅「"+sub.Name+"」，分组名由订阅统一管理")
				return
			}
		}
		p.mu.Unlock()
		res, timedOut, err := p.runNodeCommand(nodeID, cmdUpdateClient, clientUpdatePayload{ClientID: clientID, Update: req}, 8*time.Second)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if timedOut {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pending": true})
			return
		}
		if !res.OK {
			writeErr(w, http.StatusBadRequest, "从端更新失败: "+res.Error)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	case "delete":
		p.mu.Lock()
		c := (*Client)(nil)
		if n := p.findNodeLocked(nodeID); n != nil {
			c = findClientByID(n.Clients, clientID)
		}
		if c == nil {
			p.mu.Unlock()
			writeErr(w, http.StatusNotFound, "客户端不存在")
			return
		}
		if sub := p.findSubscriptionByClientLocked(nodeID, clientID); sub != nil {
			p.mu.Unlock()
			writeErr(w, http.StatusConflict, "客户端已关联订阅「"+sub.Name+"」，请通过删除订阅或从订阅移除线路来清理")
			return
		}
		p.mu.Unlock()
		res, timedOut, err := p.runNodeCommand(nodeID, cmdDeleteClient, clientDeletePayload{ClientID: clientID, ClientName: c.Name}, 8*time.Second)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if timedOut {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pending": true})
			return
		}
		if !res.OK {
			writeErr(w, http.StatusBadRequest, "从端删除失败: "+res.Error)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	case "reset-usage", "renew", "rotate":
		if action == "rotate" {
			p.mu.Lock()
			if sub := p.findSubscriptionByClientLocked(nodeID, clientID); sub != nil {
				p.mu.Unlock()
				writeErr(w, http.StatusConflict, "客户端已关联订阅「"+sub.Name+"」，请在订阅管理中重置订阅凭据")
				return
			}
			p.mu.Unlock()
		}
		// These actions map to lightweight commands executed through update_client
		// semantics where possible; reset/renew/rotate are handled by node_action.
		var body map[string]any
		if r.Body != nil {
			_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
		}
		_ = now
		payload := map[string]any{"client_id": clientID, "action": action}
		for k, v := range body {
			payload[k] = v
		}
		res, timedOut, err := p.runNodeCommand(nodeID, "client_action", payload, 8*time.Second)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if timedOut {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pending": true})
			return
		}
		if !res.OK {
			writeErr(w, http.StatusBadRequest, "从端操作失败: "+res.Error)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
	default:
		writeErr(w, http.StatusNotFound, "unknown action")
	}
}

// sortNodeNames is a tiny helper used by UI-facing node lists.
func sortNodeNames(nodes []*Node) {
	sort.SliceStable(nodes, func(i, j int) bool { return nodes[i].Name < nodes[j].Name })
}
