package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

const (
	nodeStatusInterval = 10 * time.Second
	nodePollWaitSec    = 25
)

func normalizeMasterURL(raw string) string {
	u := strings.TrimRight(strings.TrimSpace(raw), "/")
	if strings.HasSuffix(u, NodeAPIPrefix) {
		u = strings.TrimRight(strings.TrimSuffix(u, NodeAPIPrefix), "/")
	}
	return u
}

func (p *Panel) masterBaseURL() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if u := normalizeMasterURL(p.nodeMasterURL); u != "" {
		return u
	}
	if p.State != nil && p.State.Node != nil {
		return normalizeMasterURL(p.State.Node.MasterURL)
	}
	return ""
}

func (p *Panel) nodeCredentials() (nodeID, secret string, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.State == nil || p.State.Node == nil {
		return "", "", false
	}
	id := strings.TrimSpace(p.State.Node.NodeID)
	sec := strings.TrimSpace(p.State.Node.NodeSecret)
	return id, sec, id != "" && sec != ""
}

func (p *Panel) nodeAgentHTTP() *http.Client {
	return &http.Client{Timeout: 40 * time.Second}
}

func httpErrorSnippet(resp *http.Response) string {
	if resp == nil || resp.Body == nil {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	return strings.TrimSpace(string(b))
}

// joinNode registers a brand-new node with its one-time join token and stores
// the issued node id/secret. It is safe to call again if the previous join
// response was lost before the node's first status report.
func (p *Panel) joinNode(ctx context.Context) error {
	master := p.masterBaseURL()
	if master == "" {
		return errors.New("未配置 MASTER_URL")
	}
	p.mu.Lock()
	token := strings.TrimSpace(p.nodeJoinToken)
	if token == "" && p.State != nil && p.State.Node != nil {
		// A join token is never persisted in state; keep runtime-only.
		token = ""
	}
	p.mu.Unlock()
	if token == "" {
		return errors.New("缺少 NODE_JOIN_TOKEN，无法加入主控")
	}
	hostname, _ := hostnameAndVersion()
	payload := map[string]any{"join_token": token, "hostname": hostname, "agent_version": panelVersion}
	b, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, master+NodeAPIPrefix+"/join", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.nodeAgentHTTP().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("加入主控失败（HTTP %d）: %s", resp.StatusCode, httpErrorSnippet(resp))
	}
	var out struct {
		OK           bool           `json:"ok"`
		NodeID       string         `json:"node_id"`
		NodeSecret   string         `json:"node_secret"`
		Bootstrap    *NodeBootstrap `json:"bootstrap"`
		ServerTime   int64          `json:"server_time"`
		ErrorMessage string         `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return fmt.Errorf("解析加入响应失败: %w", err)
	}
	if !out.OK || out.NodeID == "" || out.NodeSecret == "" {
		return errors.New("加入响应缺少节点凭据")
	}
	appliedBootstrap := false
	p.mu.Lock()
	if p.State.Node == nil {
		p.State.Node = &NodeConfig{}
	}
	p.State.Node.MasterURL = master
	p.State.Node.NodeID = out.NodeID
	p.State.Node.NodeSecret = out.NodeSecret
	if p.State.Node.JoinedAt == 0 {
		p.State.Node.JoinedAt = p.now().Unix()
	}
	if out.Bootstrap != nil && len(out.Bootstrap.Inbounds) > 0 && len(p.State.Inbounds) == 0 {
		p.State.Settings.NodeHost = strings.TrimSpace(out.Bootstrap.NodeHost)
		if p.State.Settings.PublicHost == "" || p.State.Settings.PublicHost == "127.0.0.1" {
			p.State.Settings.PublicHost = strings.TrimSpace(out.Bootstrap.PublicHost)
		}
		for _, in := range out.Bootstrap.Inbounds {
			if in != nil {
				cp := *in
				p.State.Inbounds = append(p.State.Inbounds, &cp)
			}
		}
		p.State.Clients = []*Client{}
		appliedBootstrap = true
	}
	if err := p.saveLocked(); err != nil {
		p.mu.Unlock()
		return err
	}
	p.mu.Unlock()
	p.nodeJoinToken = ""
	if appliedBootstrap {
		if err := p.reload("node join bootstrap"); err != nil {
			return fmt.Errorf("应用主控下发的初始线路失败: %w", err)
		}
	}
	log.Printf("node joined master: node_id=%s master=%s", out.NodeID, master)
	return nil
}

func hostnameAndVersion() (string, string) {
	h := "node"
	return h, panelVersion
}

func (p *Panel) nodeRequest(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	id, secret, ok := p.nodeCredentials()
	if !ok {
		return nil, errors.New("节点尚未加入主控")
	}
	master := p.masterBaseURL()
	if master == "" {
		return nil, errors.New("未配置 MASTER_URL")
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, master+NodeAPIPrefix+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Node-ID", id)
	req.Header.Set("X-Node-Secret", secret)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return p.nodeAgentHTTP().Do(req)
}

// postNodeStatus sends the current redacted state report to the master.
func (p *Panel) postNodeStatus(ctx context.Context) (conflict bool, err error) {
	rep := p.buildNodeReport()
	b, err := json.Marshal(rep)
	if err != nil {
		return false, err
	}
	resp, err := p.nodeRequest(ctx, http.MethodPost, "/status", b)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("上报状态失败（HTTP %d）: %s", resp.StatusCode, httpErrorSnippet(resp))
	}
	var out struct {
		OK       bool `json:"ok"`
		Conflict bool `json:"conflict"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return false, err
	}
	return out.Conflict, nil
}

func (p *Panel) postNodeResult(ctx context.Context, res NodeCommandResult) error {
	b, err := json.Marshal(res)
	if err != nil {
		return err
	}
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		resp, err := p.nodeRequest(ctx, http.MethodPost, "/result", b)
		if err == nil {
			snippet := httpErrorSnippet(resp)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			lastErr = fmt.Errorf("提交命令结果失败（HTTP %d）: %s", resp.StatusCode, snippet)
			if resp.StatusCode >= 400 && resp.StatusCode < 500 {
				return lastErr
			}
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 500 * time.Millisecond):
		}
	}
	return lastErr
}

// pollNodeOnce performs one long-poll request and executes at most one
// command. It returns whether the server interaction succeeded.
func (p *Panel) pollNodeOnce(ctx context.Context) error {
	resp, err := p.nodeRequest(ctx, http.MethodGet, fmt.Sprintf("/poll?wait=%d", nodePollWaitSec), nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("轮询失败（HTTP %d）: %s", resp.StatusCode, httpErrorSnippet(resp))
	}
	var out struct {
		OK      bool         `json:"ok"`
		Command *NodeCommand `json:"command"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return err
	}
	if out.Command == nil {
		return nil
	}
	res := p.executeNodeCommand(out.Command)
	if err := p.postNodeResult(ctx, res); err != nil {
		log.Printf("node %s command %s result delivery failed: %v", res.CommandID, out.Command.Type, err)
		return err
	}
	return nil
}

func backoffDelay(attempt int) time.Duration {
	switch {
	case attempt <= 0:
		return time.Second
	case attempt == 1:
		return 5 * time.Second
	case attempt == 2:
		return 30 * time.Second
	default:
		return 60 * time.Second
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// runNodeAgent runs the slave node's outbound loop: join if needed, report
// status periodically, and long-poll the master for commands. Xray and local
// traffic accounting keep running even while the master is unreachable.
func (p *Panel) runNodeAgent(ctx context.Context) {
	// Join phase (only when no credentials are stored yet).
	attempt := 0
	for {
		if ctx.Err() != nil {
			return
		}
		if _, _, ok := p.nodeCredentials(); ok {
			break
		}
		if err := p.joinNode(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("node join failed: %v", err)
			if !sleepCtx(ctx, backoffDelay(attempt)) {
				return
			}
			attempt++
			continue
		}
		break
	}
	// Register state with the master before long-polling.
	attempt = 0
	for {
		if ctx.Err() != nil {
			return
		}
		conflict, err := p.postNodeStatus(ctx)
		if err == nil {
			if conflict {
				log.Printf("node reports state conflict with master; local Xray continues running")
			}
			break
		}
		if ctx.Err() != nil {
			return
		}
		log.Printf("node status failed: %v", err)
		if !sleepCtx(ctx, backoffDelay(attempt)) {
			return
		}
		attempt++
	}

	statusDone := make(chan struct{})
	go func() {
		defer close(statusDone)
		t := time.NewTicker(nodeStatusInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if _, err := p.postNodeStatus(ctx); err != nil && ctx.Err() == nil {
					log.Printf("node status failed: %v", err)
				}
			}
		}
	}()

	attempt = 0
	for {
		if ctx.Err() != nil {
			return
		}
		err := p.pollNodeOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			log.Printf("node poll failed: %v", err)
			if !sleepCtx(ctx, backoffDelay(attempt)) {
				return
			}
			attempt++
			continue
		}
		attempt = 0
	}
}

// ---- command execution on the node ----------------------------------------

func (p *Panel) commandCompletedLocked(id string) bool {
	if p.State == nil || p.State.Node == nil || p.State.Node.CompletedCommands == nil {
		return false
	}
	_, ok := p.State.Node.CompletedCommands[id]
	return ok
}

func (p *Panel) markCommandCompletedLocked(id string, now int64) {
	if p.State.Node == nil {
		p.State.Node = &NodeConfig{}
	}
	if p.State.Node.CompletedCommands == nil {
		p.State.Node.CompletedCommands = map[string]int64{}
	}
	p.State.Node.CompletedCommands[id] = now
	for len(p.State.Node.CompletedCommands) > 200 {
		oldestKey := ""
		var oldestVal int64
		for k, v := range p.State.Node.CompletedCommands {
			if oldestKey == "" || v < oldestVal {
				oldestKey, oldestVal = k, v
			}
		}
		if oldestKey == "" {
			break
		}
		delete(p.State.Node.CompletedCommands, oldestKey)
	}
}

func (p *Panel) executeNodeCommand(cmd *NodeCommand) NodeCommandResult {
	if cmd == nil {
		return NodeCommandResult{OK: false, Error: "空命令"}
	}
	p.mu.Lock()
	already := p.commandCompletedLocked(cmd.ID)
	p.mu.Unlock()
	if already {
		rep := p.buildNodeReport()
		return NodeCommandResult{CommandID: cmd.ID, OK: true, Report: &rep}
	}
	data, err := p.applyNodeCommandData(cmd)
	now := p.now().Unix()
	p.mu.Lock()
	p.markCommandCompletedLocked(cmd.ID, now)
	_ = p.saveLocked()
	p.mu.Unlock()
	rep := p.buildNodeReport()
	res := NodeCommandResult{CommandID: cmd.ID, OK: err == nil, Report: &rep}
	if err != nil {
		res.Error = err.Error()
	} else if len(data) > 0 {
		res.Data = data
	}
	return res
}

func (p *Panel) applyNodeCommand(cmd *NodeCommand) error {
	_, err := p.applyNodeCommandData(cmd)
	return err
}

func (p *Panel) applyNodeCommandData(cmd *NodeCommand) (json.RawMessage, error) {
	if cmd == nil {
		return nil, errors.New("空命令")
	}
	switch cmd.Type {
	case cmdCreateClient:
		return nil, p.nodeCreateClient(cmd.Payload)
	case cmdUpdateClient:
		return nil, p.nodeUpdateClient(cmd.Payload)
	case cmdDeleteClient:
		return nil, p.nodeDeleteClient(cmd.Payload)
	case cmdSetClientSubscription:
		return nil, p.nodeSetClientSubscription(cmd.Payload)
	case cmdReplaceClients:
		return nil, p.nodeReplaceClients(cmd.Payload)
	case "client_action":
		return nil, p.nodeClientAction(cmd.Payload)
	case cmdGetConfig:
		return p.nodeGetConfig(cmd.Payload)
	case cmdSetGlobalConfig:
		return nil, p.nodeSetGlobalConfig(cmd.Payload)
	case cmdSetInbounds:
		return nil, p.nodeSetInbounds(cmd.Payload)
	case cmdGetLogs:
		return p.nodeGetLogs(cmd.Payload)
	case cmdReorderClients:
		return nil, p.nodeReorderClients(cmd.Payload)
	default:
		return nil, fmt.Errorf("未知命令类型: %s", cmd.Type)
	}
}

func (p *Panel) nodeGetConfig(raw json.RawMessage) (json.RawMessage, error) {
	var pl getConfigPayload
	if err := json.Unmarshal(raw, &pl); err != nil {
		return nil, fmt.Errorf("命令参数无效: %w", err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	switch strings.TrimSpace(pl.Section) {
	case "global":
		cfg, err := buildXrayConfig(p.State)
		if err != nil {
			return nil, err
		}
		over := map[string]bool{}
		if p.State.Advanced != nil {
			over["log"] = len(p.State.Advanced.Log) > 0
			over["dns"] = len(p.State.Advanced.DNS) > 0
			over["routing"] = len(p.State.Advanced.Routing) > 0
			over["outbounds"] = len(p.State.Advanced.Outbounds) > 0
		}
		return json.Marshal(map[string]any{
			"config": map[string]any{
				"log": cfg["log"], "dns": cfg["dns"], "routing": cfg["routing"], "outbounds": cfg["outbounds"],
			},
			"overridden": over,
		})
	case "inbounds":
		return json.Marshal(p.State.Inbounds)
	default:
		return nil, errors.New("未知配置分区")
	}
}

func (p *Panel) nodeSetGlobalConfig(raw json.RawMessage) error {
	var req struct {
		Reset     bool            `json:"reset"`
		Log       json.RawMessage `json:"log"`
		DNS       json.RawMessage `json:"dns"`
		Routing   json.RawMessage `json:"routing"`
		Outbounds json.RawMessage `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return fmt.Errorf("全局配置 JSON 无效: %w", err)
	}
	var next *AdvancedConfig
	if !req.Reset {
		next = &AdvancedConfig{}
		if len(req.Log) > 0 && string(req.Log) != "null" {
			next.Log = req.Log
		}
		if len(req.DNS) > 0 && string(req.DNS) != "null" {
			next.DNS = req.DNS
		}
		if len(req.Routing) > 0 && string(req.Routing) != "null" {
			next.Routing = req.Routing
		}
		if len(req.Outbounds) > 0 && string(req.Outbounds) != "null" {
			next.Outbounds = req.Outbounds
		}
		if len(next.Log) == 0 && len(next.DNS) == 0 && len(next.Routing) == 0 && len(next.Outbounds) == 0 {
			next = nil
		}
	}
	p.mu.Lock()
	p.snapshotBefore("主控修改全局配置")
	old := p.State.Advanced
	p.State.Advanced = next
	_ = p.saveLocked()
	p.mu.Unlock()
	if err := p.reload("master update global config"); err != nil {
		p.mu.Lock()
		p.State.Advanced = old
		_ = p.saveLocked()
		p.mu.Unlock()
		return fmt.Errorf("应用失败（已回滚）: %w", err)
	}
	return nil
}

func (p *Panel) nodeSetInbounds(raw json.RawMessage) error {
	var list []*InboundDef
	if err := json.Unmarshal(raw, &list); err != nil {
		return fmt.Errorf("入站 JSON 无效: %w", err)
	}
	if len(list) == 0 {
		return errors.New("至少保留一个入站")
	}
	p.mu.Lock()
	reserved := reservedPortsForSettings(p.State.Settings)
	seenKey := map[string]bool{}
	seenPort := map[int]bool{}
	for i, in := range list {
		if in == nil {
			p.mu.Unlock()
			return fmt.Errorf("第 %d 个入站为空", i+1)
		}
		in.Key = strings.TrimSpace(in.Key)
		if !inboundKeyRe.MatchString(in.Key) {
			p.mu.Unlock()
			return fmt.Errorf("第 %d 个入站的 key 无效（仅小写字母/数字/_/-）", i+1)
		}
		if seenKey[in.Key] {
			p.mu.Unlock()
			return fmt.Errorf("入站 key 重复: %s", in.Key)
		}
		seenKey[in.Key] = true
		if err := validateInboundNetwork(in); err != nil {
			p.mu.Unlock()
			return fmt.Errorf("入站 %s: %w", in.Key, err)
		}
		if in.Port < 1 || in.Port > 65535 {
			p.mu.Unlock()
			return fmt.Errorf("入站 %s 端口无效", in.Key)
		}
		if seenPort[in.Port] {
			p.mu.Unlock()
			return fmt.Errorf("入站端口重复: %d", in.Port)
		}
		if reserved[in.Port] {
			p.mu.Unlock()
			return fmt.Errorf("端口 %d 被面板/API 占用，不能给入站使用", in.Port)
		}
		seenPort[in.Port] = true
		if in.Protocol != "vless" && in.Protocol != "vmess" {
			p.mu.Unlock()
			return fmt.Errorf("入站 %s 协议仅支持 vless / vmess", in.Key)
		}
		if strings.TrimSpace(in.Name) == "" {
			in.Name = in.Key
		}
		if in.Settings == nil {
			in.Settings = map[string]any{}
		}
		if in.StreamSettings == nil {
			in.StreamSettings = map[string]any{}
		}
		if in.Sniffing == nil {
			in.Sniffing = map[string]any{}
		}
	}
	for _, c := range p.State.Clients {
		if c != nil && !seenKey[c.Inbound] {
			p.mu.Unlock()
			return fmt.Errorf("客户端 %s 绑定的入站 %s 不能删除", c.Name, c.Inbound)
		}
	}
	p.snapshotBefore("主控修改入站配置")
	old := p.State.Inbounds
	p.State.Inbounds = list
	_ = p.saveLocked()
	p.mu.Unlock()
	if err := p.reload("master update inbounds"); err != nil {
		p.mu.Lock()
		p.State.Inbounds = old
		_ = p.saveLocked()
		p.mu.Unlock()
		return fmt.Errorf("应用失败（已回滚）: %w", err)
	}
	return nil
}

func classifyNodeLogLevel(line string) string {
	l := strings.ToLower(line)
	if strings.Contains(l, "error") || strings.Contains(l, "panic") || strings.Contains(l, "fatal") ||
		strings.Contains(l, "failed") || strings.Contains(l, "failure") {
		return "error"
	}
	if strings.Contains(l, "warn") || strings.Contains(l, "deprecated") || strings.Contains(l, "slow") {
		return "warn"
	}
	return "info"
}

func (p *Panel) nodeGetLogs(raw json.RawMessage) (json.RawMessage, error) {
	var pl getLogsPayload
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &pl); err != nil {
			return nil, fmt.Errorf("命令参数无效: %w", err)
		}
	}
	lines := pl.Lines
	if lines <= 0 {
		lines = 200
	}
	if lines > 500 {
		lines = 500
	}
	level := strings.ToLower(strings.TrimSpace(pl.Level))
	if level == "" {
		level = "all"
	}
	if level != "all" && level != "warn" && level != "error" {
		return nil, errors.New("日志级别仅支持 all / warn / error")
	}
	all := p.xray.LogsTail(500)
	filtered := make([]string, 0, len(all))
	for _, ln := range all {
		lv := classifyNodeLogLevel(ln)
		switch level {
		case "error":
			if lv != "error" {
				continue
			}
		case "warn":
			if lv != "error" && lv != "warn" {
				continue
			}
		}
		filtered = append(filtered, ln)
	}
	if len(filtered) > lines {
		filtered = filtered[len(filtered)-lines:]
	}
	xs := p.xray.Status()
	return json.Marshal(nodeLogsResponse{
		Logs: filtered, Running: xs.Running,
		Version: xs.Version, StartedAt: xs.StartedAt,
		BufferedLines: p.xray.LogBufferLen(), Level: level, Requested: lines,
	})
}

func (p *Panel) nodeCreateClient(raw json.RawMessage) error {
	var pl clientCreatePayload
	if err := json.Unmarshal(raw, &pl); err != nil {
		return fmt.Errorf("命令参数无效: %w", err)
	}
	name := strings.TrimSpace(pl.Name)
	if !validClientName(name) {
		return errors.New("名称格式无效")
	}
	if pl.ExpireDays < 0 || pl.QuotaGB < 0 || pl.ExpireDays > 36500 || pl.QuotaGB > 1e7 {
		return errors.New("有效期或流量上限无效")
	}
	resetPeriod := strings.TrimSpace(pl.ResetPeriod)
	if !validResetPeriod(resetPeriod) {
		return errors.New("流量重置周期无效")
	}
	groupName := strings.TrimSpace(pl.GroupName)
	alias := strings.TrimSpace(pl.Alias)
	note := strings.TrimSpace(pl.Note)
	if !validGroupName(groupName) || !validGroupName(alias) {
		return errors.New("分组名或别名无效")
	}
	now := p.now().Unix()
	p.mu.Lock()
	if p.clientNameTakenLocked(name, "") {
		p.mu.Unlock()
		return errors.New("名称已存在")
	}
	def := p.findInboundLocked(strings.TrimSpace(pl.Inbound))
	if def == nil || !def.Enable {
		p.mu.Unlock()
		return errors.New("入站不存在或已禁用")
	}
	if def.Protocol != "vless" && def.Protocol != "vmess" {
		p.mu.Unlock()
		return errors.New("不支持的入站协议")
	}
	c := &Client{
		ID: newUUID(), Name: name, Inbound: def.Key, Token: newSubToken(), Enable: true,
		ResetPeriod: resetPeriod, GroupName: groupName, Alias: alias, Note: note,
		SubscriptionName: strings.TrimSpace(pl.SubscriptionName),
		SortOrder:        p.nextClientOrderLocked(), CreatedAt: now,
	}
	if resetPeriod != ResetPeriodNone {
		c.LastResetAt = now
	}
	if pl.ExpireDays > 0 {
		c.ExpireAt = now + int64(pl.ExpireDays*86400)
	}
	if pl.QuotaGB > 0 {
		c.QuotaBytes = int64(pl.QuotaGB * float64(oneGB))
	}
	p.snapshotBefore("节点命令: 添加客户端 " + name)
	p.State.Clients = append(p.State.Clients, c)
	_ = p.saveLocked()
	id := c.ID
	p.mu.Unlock()

	if err := p.reload("node add client " + name); err != nil {
		p.mu.Lock()
		p.removeLocalClientByIDLocked(id)
		_ = p.saveLocked()
		p.mu.Unlock()
		return fmt.Errorf("生成 Xray 配置失败: %w", err)
	}
	return nil
}

func (p *Panel) nodeReorderClients(raw json.RawMessage) error {
	var req reorderClientsReq
	if err := json.Unmarshal(raw, &req); err != nil {
		return fmt.Errorf("命令参数无效: %w", err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := validateClientOrderRequest(p.State.Clients, req); err != nil {
		return err
	}
	byID := make(map[string]*Client, len(p.State.Clients))
	type snapshot struct {
		order  int64
		pinned bool
	}
	prev := make(map[string]snapshot, len(p.State.Clients))
	for _, c := range p.State.Clients {
		if c == nil {
			continue
		}
		byID[c.ID] = c
		prev[c.ID] = snapshot{order: c.SortOrder, pinned: c.Pinned}
	}
	for id, val := range req.Pinned {
		if c := byID[id]; c != nil {
			c.Pinned = val
		}
	}
	for i, id := range req.IDs {
		if c := byID[id]; c != nil {
			c.SortOrder = int64(i + 1)
		}
	}
	if err := p.saveLocked(); err != nil {
		for id, s := range prev {
			if c := byID[id]; c != nil {
				c.SortOrder = s.order
				c.Pinned = s.pinned
			}
		}
		return fmt.Errorf("保存排序失败: %w", err)
	}
	return nil
}

func (p *Panel) nodeUpdateClient(raw json.RawMessage) error {
	var pl clientUpdatePayload
	if err := json.Unmarshal(raw, &pl); err != nil {
		return fmt.Errorf("命令参数无效: %w", err)
	}
	now := p.now().Unix()
	p.mu.Lock()
	c := p.findClientLocked(pl.ClientID)
	if c == nil {
		p.mu.Unlock()
		return errors.New("客户端不存在")
	}
	old := *c
	next := *c
	req := pl.Update
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if !validClientName(name) {
			p.mu.Unlock()
			return errors.New("名称格式无效")
		}
		if p.clientNameTakenLocked(name, c.ID) {
			p.mu.Unlock()
			return errors.New("名称已存在")
		}
		next.Name = name
	}
	if req.Inbound != nil {
		key := strings.TrimSpace(*req.Inbound)
		def := p.findInboundLocked(key)
		if def == nil {
			p.mu.Unlock()
			return errors.New("入站不存在")
		}
		if def.Protocol != "vless" && def.Protocol != "vmess" {
			p.mu.Unlock()
			return errors.New("不支持的入站协议")
		}
		next.Inbound = key
	}
	if req.Enable != nil {
		next.Enable = *req.Enable
	}
	if req.ExpireDays != nil {
		d := *req.ExpireDays
		if d < 0 || d > 36500 {
			p.mu.Unlock()
			return errors.New("有效期无效")
		}
		if d == 0 {
			next.ExpireAt = 0
		} else {
			next.ExpireAt = now + int64(d*86400)
		}
	}
	if req.QuotaGB != nil {
		q := *req.QuotaGB
		if q < 0 || q > 1e7 {
			p.mu.Unlock()
			return errors.New("流量上限无效")
		}
		if q == 0 {
			next.QuotaBytes = 0
		} else {
			next.QuotaBytes = int64(q * float64(oneGB))
		}
	}
	if req.ResetPeriod != nil {
		rp := strings.TrimSpace(*req.ResetPeriod)
		if !validResetPeriod(rp) {
			p.mu.Unlock()
			return errors.New("流量重置周期无效")
		}
		if rp != next.ResetPeriod {
			next.ResetPeriod = rp
			if rp == ResetPeriodNone {
				next.LastResetAt = 0
			} else {
				next.LastResetAt = now
			}
		}
	}
	if req.GroupName != nil {
		g := strings.TrimSpace(*req.GroupName)
		if !validGroupName(g) {
			p.mu.Unlock()
			return errors.New("分组名无效")
		}
		next.GroupName = g
	}
	if req.Alias != nil {
		a := strings.TrimSpace(*req.Alias)
		if !validGroupName(a) {
			p.mu.Unlock()
			return errors.New("别名无效")
		}
		next.Alias = a
	}
	if req.Note != nil {
		next.Note = strings.TrimSpace(*req.Note)
	}
	if next == old {
		p.mu.Unlock()
		return nil
	}
	p.snapshotBefore("节点命令: 修改客户端 " + old.Name)
	*c = next
	needReload := old.Name != c.Name || old.Inbound != c.Inbound || old.Enable != c.Enable || old.ExpireAt != c.ExpireAt || old.QuotaBytes != c.QuotaBytes
	_ = p.saveLocked()
	p.mu.Unlock()
	if !needReload {
		return nil
	}
	if err := p.reload("node update client " + old.Name); err != nil {
		p.mu.Lock()
		if cur := p.findClientLocked(c.ID); cur != nil {
			*cur = old
		}
		_ = p.saveLocked()
		p.mu.Unlock()
		return fmt.Errorf("生成 Xray 配置失败: %w", err)
	}
	return nil
}

func (p *Panel) nodeDeleteClient(raw json.RawMessage) error {
	var pl clientDeletePayload
	if err := json.Unmarshal(raw, &pl); err != nil {
		return fmt.Errorf("命令参数无效: %w", err)
	}
	p.mu.Lock()
	idx := -1
	var removed *Client
	if pl.ClientID != "" {
		for i, c := range p.State.Clients {
			if c != nil && c.ID == pl.ClientID {
				idx, removed = i, c
				break
			}
		}
	}
	if removed == nil && pl.ClientName != "" {
		if c := findClientByName(p.State.Clients, pl.ClientName); c != nil {
			for i, cc := range p.State.Clients {
				if cc == c {
					idx, removed = i, cc
					break
				}
			}
		}
	}
	if removed == nil {
		p.mu.Unlock()
		return nil
	}
	p.snapshotBefore("节点命令: 删除客户端 " + removed.Name)
	p.State.Clients = append(p.State.Clients[:idx], p.State.Clients[idx+1:]...)
	_ = p.saveLocked()
	p.mu.Unlock()
	if err := p.reload("node delete client " + removed.Name); err != nil {
		p.mu.Lock()
		i := idx
		if i > len(p.State.Clients) {
			i = len(p.State.Clients)
		}
		p.State.Clients = append(p.State.Clients, nil)
		copy(p.State.Clients[i+1:], p.State.Clients[i:])
		p.State.Clients[i] = removed
		_ = p.saveLocked()
		p.mu.Unlock()
		return fmt.Errorf("生成 Xray 配置失败: %w", err)
	}
	return nil
}

func (p *Panel) nodeSetClientSubscription(raw json.RawMessage) error {
	var pl clientSubscriptionPayload
	if err := json.Unmarshal(raw, &pl); err != nil {
		return fmt.Errorf("命令参数无效: %w", err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	c := p.findClientLocked(pl.ClientID)
	if c == nil {
		return errors.New("客户端不存在")
	}
	c.SubscriptionName = strings.TrimSpace(pl.SubscriptionName)
	group := strings.TrimSpace(pl.GroupName)
	if group != "" {
		if !validGroupName(group) {
			return errors.New("分组名无效")
		}
		c.GroupName = group
	}
	return p.saveLocked()
}

func (p *Panel) nodeReplaceClients(raw json.RawMessage) error {
	var pl replaceClientsPayload
	if err := json.Unmarshal(raw, &pl); err != nil {
		return fmt.Errorf("命令参数无效: %w", err)
	}
	now := p.now().Unix()
	p.mu.Lock()
	oldClients := cloneClients(p.State.Clients)
	oldByID := map[string]*Client{}
	for _, c := range oldClients {
		oldByID[c.ID] = c
	}
	seenNames := map[string]bool{}
	seenIDs := map[string]bool{}
	next := make([]*Client, 0, len(pl.Clients))
	order := int64(1)
	for _, incoming := range pl.Clients {
		if incoming == nil {
			continue
		}
		cp := *incoming
		cp.Name = strings.TrimSpace(cp.Name)
		if !validClientName(cp.Name) {
			p.mu.Unlock()
			return fmt.Errorf("客户端名称无效: %s", cp.Name)
		}
		lower := strings.ToLower(cp.Name)
		if seenNames[lower] {
			p.mu.Unlock()
			return fmt.Errorf("客户端名称重复: %s", cp.Name)
		}
		seenNames[lower] = true
		def := p.findInboundLocked(strings.TrimSpace(cp.Inbound))
		if def == nil || (def.Protocol != "vless" && def.Protocol != "vmess") {
			p.mu.Unlock()
			return fmt.Errorf("客户端 %s 的入站不存在或不支持", cp.Name)
		}
		cp.Inbound = def.Key
		cp.ResetPeriod = strings.TrimSpace(cp.ResetPeriod)
		if !validResetPeriod(cp.ResetPeriod) {
			cp.ResetPeriod = ResetPeriodNone
		}
		cp.Token = ""
		cp.RawUp = 0
		cp.RawDown = 0
		if cp.ID == "" {
			cp.ID = newUUID()
		}
		if seenIDs[cp.ID] {
			cp.ID = newUUID()
		}
		seenIDs[cp.ID] = true
		if cp.SortOrder == 0 {
			cp.SortOrder = order
		}
		order++
		if cp.CreatedAt == 0 {
			cp.CreatedAt = now
		}
		cp.SubscriptionName = strings.TrimSpace(cp.SubscriptionName)
		if old := oldByID[cp.ID]; old != nil {
			cp.Token = old.Token
			cp.UsedUp = old.UsedUp
			cp.UsedDown = old.UsedDown
			cp.RawUp = old.RawUp
			cp.RawDown = old.RawDown
			if cp.ResetPeriod == old.ResetPeriod {
				cp.LastResetAt = old.LastResetAt
			}
			cp.CreatedAt = old.CreatedAt
		}
		if cp.Token == "" {
			cp.Token = newSubToken()
		}
		if cp.ResetPeriod != ResetPeriodNone && cp.LastResetAt == 0 {
			cp.LastResetAt = now
		}
		next = append(next, &cp)
	}
	p.snapshotBefore("节点命令: 以主控配置覆盖客户端")
	p.State.Clients = next
	_ = p.saveLocked()
	p.mu.Unlock()
	if err := p.reload("node replace clients"); err != nil {
		p.mu.Lock()
		p.State.Clients = oldClients
		_ = p.saveLocked()
		p.mu.Unlock()
		_ = p.reload("node replace clients rollback")
		return fmt.Errorf("生成 Xray 配置失败: %w", err)
	}
	return nil
}

func (p *Panel) nodeClientAction(raw json.RawMessage) error {
	var pl struct {
		ClientID string  `json:"client_id"`
		Action   string  `json:"action"`
		Days     float64 `json:"days"`
		ExpireAt int64   `json:"expire_at"`
	}
	if err := json.Unmarshal(raw, &pl); err != nil {
		return fmt.Errorf("命令参数无效: %w", err)
	}
	now := p.now().Unix()
	p.mu.Lock()
	c := p.findClientLocked(pl.ClientID)
	if c == nil {
		p.mu.Unlock()
		return errors.New("客户端不存在")
	}
	switch pl.Action {
	case "reset-usage":
		old := *c
		oldStatus := c.Status(now)
		c.UsedUp, c.UsedDown = 0, 0
		c.LastResetAt = now
		newStatus := c.Status(now)
		_ = p.saveLocked()
		p.mu.Unlock()
		if oldStatus != newStatus {
			if err := p.reload("node reset usage " + old.Name); err != nil {
				p.mu.Lock()
				if cur := p.findClientLocked(pl.ClientID); cur != nil {
					*cur = old
				}
				_ = p.saveLocked()
				p.mu.Unlock()
				return err
			}
		}
		return nil
	case "renew":
		if c.ExpireAt == 0 {
			p.mu.Unlock()
			return errors.New("永久有效客户端无需续期，可在编辑中改为有限天数")
		}
		if pl.Days < 1 || pl.Days > 3650 {
			p.mu.Unlock()
			return errors.New("续期天数需在 1-3650 之间")
		}
		old := *c
		base := old.ExpireAt
		if base < now {
			base = now
		}
		c.ExpireAt = base + int64(pl.Days*86400)
		_ = p.saveLocked()
		id := c.ID
		p.mu.Unlock()
		if err := p.reload("node renew client " + old.Name); err != nil {
			p.mu.Lock()
			if cur := p.findClientLocked(id); cur != nil {
				*cur = old
			}
			_ = p.saveLocked()
			p.mu.Unlock()
			return err
		}
		return nil
	case "rotate":
		old := *c
		active := c.Status(now) == "active"
		p.snapshotBefore("节点命令: 重置客户端凭据 " + old.Name)
		c.ID = newUUID()
		c.Token = newSubToken()
		newID := c.ID
		if err := p.saveLocked(); err != nil {
			*c = old
			p.mu.Unlock()
			return err
		}
		p.mu.Unlock()
		if active {
			if err := p.reload("node rotate client " + old.Name); err != nil {
				p.mu.Lock()
				if cur := p.findClientLocked(newID); cur != nil {
					*cur = old
				}
				_ = p.saveLocked()
				p.mu.Unlock()
				return err
			}
		}
		if p.traffic != nil {
			p.traffic.RenameClient(old.ID, newID)
		}
		return nil
	default:
		p.mu.Unlock()
		return fmt.Errorf("未知客户端操作: %s", pl.Action)
	}
}
