package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	backupFormatVersion = 1
	maxConfigSnapshots  = 10
)

var snapshotIDRe = regexp.MustCompile(`^snap-[0-9]{10,20}-[a-f0-9]{6}$`)

// ConfigSnapshot is one point-in-time copy of panel.json stored next to it,
// used for rolling back configuration changes.
type ConfigSnapshot struct {
	ID        string `json:"id"`
	CreatedAt int64  `json:"created_at"`
	Reason    string `json:"reason"`
	State     *State `json:"state"`
}

// BackupBundle is the downloadable disaster-recovery file: full panel state
// plus traffic history. Runtime-only / auth settings are preserved from the
// running panel when restoring (see carryRuntimeSettings).
type BackupBundle struct {
	App           string       `json:"app"`
	FormatVersion int          `json:"format_version"`
	ExportedAt    int64        `json:"exported_at"`
	State         *State       `json:"state"`
	Traffic       *trafficFile `json:"traffic,omitempty"`
}

type snapshotMeta struct {
	ID          string `json:"id"`
	CreatedAt   int64  `json:"created_at"`
	Reason      string `json:"reason"`
	ClientCount int    `json:"client_count"`
}

func (p *Panel) snapshotDir() string {
	return filepath.Join(filepath.Dir(p.statePath), "snapshots")
}

func sanitizeSnapshotReason(s, fallback string) string {
	s = strings.TrimSpace(s)
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if s == "" {
		s = fallback
	}
	rs := []rune(s)
	if len(rs) > 80 {
		s = string(rs[:80])
	}
	return s
}

func (p *Panel) snapshotFiles() ([]string, error) {
	entries, err := os.ReadDir(p.snapshotDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		if snapshotIDRe.MatchString(id) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names, nil
}

func (p *Panel) pruneSnapshotsLocked() {
	files, err := p.snapshotFiles()
	if err != nil {
		return
	}
	for len(files) > maxConfigSnapshots {
		_ = os.Remove(filepath.Join(p.snapshotDir(), files[0]))
		files = files[1:]
	}
}

// writeSnapshotLocked persists a snapshot of p.State. Caller must hold p.mu.
func (p *Panel) writeSnapshotLocked(reason string) (string, error) {
	if p.State == nil {
		return "", errors.New("no state")
	}
	dir := p.snapshotDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	now := time.Now()
	id := fmt.Sprintf("snap-%d-%s", now.UnixMilli(), randomHex(3))
	reason = sanitizeSnapshotReason(reason, "手动快照")
	snap := ConfigSnapshot{ID: id, CreatedAt: now.Unix(), Reason: reason, State: p.State}
	b, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return "", err
	}
	tmp := filepath.Join(dir, id+".tmp")
	dst := filepath.Join(dir, id+".json")
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	p.pruneSnapshotsLocked()
	return id, nil
}

// snapshotBefore is a best-effort helper used by mutating API handlers.
func (p *Panel) snapshotBefore(reason string) {
	if _, err := p.writeSnapshotLocked(reason); err != nil {
		log.Printf("config snapshot: %v", err)
	}
}

func (p *Panel) listSnapshots() []snapshotMeta {
	files, err := p.snapshotFiles()
	if err != nil {
		return []snapshotMeta{}
	}
	out := make([]snapshotMeta, 0, len(files))
	for _, name := range files {
		b, err := os.ReadFile(filepath.Join(p.snapshotDir(), name))
		if err != nil {
			continue
		}
		var snap ConfigSnapshot
		if err := json.Unmarshal(b, &snap); err != nil || snap.State == nil {
			continue
		}
		snap.ID = strings.TrimSuffix(name, ".json")
		out = append(out, snapshotMeta{
			ID: snap.ID, CreatedAt: snap.CreatedAt, Reason: snap.Reason, ClientCount: len(snap.State.Clients),
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt > out[j].CreatedAt
		}
		return out[i].ID > out[j].ID
	})
	return out
}

func (p *Panel) loadSnapshot(id string) (*ConfigSnapshot, error) {
	if !snapshotIDRe.MatchString(id) {
		return nil, errors.New("快照 ID 无效")
	}
	b, err := os.ReadFile(filepath.Join(p.snapshotDir(), id+".json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("快照不存在")
		}
		return nil, err
	}
	var snap ConfigSnapshot
	if err := json.Unmarshal(b, &snap); err != nil {
		return nil, fmt.Errorf("快照格式损坏: %w", err)
	}
	if snap.State == nil {
		return nil, errors.New("快照缺少状态数据")
	}
	snap.ID = id
	if snap.Reason == "" {
		snap.Reason = "配置快照"
	}
	return &snap, nil
}

// carryRuntimeSettings keeps process-bound and login settings from the running
// panel so restoring a backup/snapshot cannot change listeners, URL prefixes,
// Xray paths or lock the admin out.
func carryRuntimeSettings(dst, cur *Settings) {
	dst.AdminUser = cur.AdminUser
	dst.AdminPassHash = cur.AdminPassHash
	dst.SessionSecret = cur.SessionSecret
	dst.PanelListen = cur.PanelListen
	dst.PanelBasePath = cur.PanelBasePath
	dst.SubListen = cur.SubListen
	dst.SubPath = cur.SubPath
	dst.XrayBin = cur.XrayBin
	dst.XrayConfig = cur.XrayConfig
	dst.APIPort = cur.APIPort
}

func reservedPortsForSettings(s Settings) map[int]bool {
	reserved := map[int]bool{s.APIPort: true}
	for _, addr := range []string{s.PanelListen, s.SubListen} {
		if _, port, err := net.SplitHostPort(addr); err == nil {
			if n, err := strconv.Atoi(port); err == nil {
				reserved[n] = true
			}
		}
	}
	return reserved
}

// prepareRestoredState validates and normalizes a state loaded from a backup
// or snapshot before it is written to disk / applied to Xray.
func prepareRestoredState(st *State, cur Settings) error {
	if st == nil {
		return errors.New("缺少状态数据")
	}
	if st.Version == 0 {
		st.Version = 1
	}
	carryRuntimeSettings(&st.Settings, &cur)
	normalizeSettings(&st.Settings)
	if !validNodeHost(st.Settings.NodeHost) {
		return errors.New("备份中的线路地址无效")
	}
	st.Settings.DefaultGroupName = strings.TrimSpace(st.Settings.DefaultGroupName)
	if !validGroupName(st.Settings.DefaultGroupName) {
		return errors.New("备份中的默认分组名无效")
	}
	st.Settings.LineName = strings.TrimSpace(st.Settings.LineName)
	if !validGroupName(st.Settings.LineName) {
		return errors.New("备份中的线路名称无效")
	}
	st.Role = strings.ToLower(strings.TrimSpace(st.Role))
	if st.Role != "" && st.Role != RoleStandalone && st.Role != RoleNode {
		return errors.New("备份中的运行角色无效")
	}
	if v := strings.TrimRight(strings.TrimSpace(st.Settings.SubPublicBase), "/"); v != "" {
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("备份中的订阅地址前缀无效")
		}
		st.Settings.SubPublicBase = v
	} else {
		st.Settings.SubPublicBase = ""
	}
	if len(st.Inbounds) == 0 {
		return errors.New("备份中至少需要一个入站")
	}

	reserved := reservedPortsForSettings(st.Settings)
	seenInboundKey := map[string]bool{}
	seenPort := map[int]bool{}
	for i, in := range st.Inbounds {
		if in == nil {
			return fmt.Errorf("第 %d 个入站为空", i+1)
		}
		in.Key = strings.TrimSpace(in.Key)
		if !inboundKeyRe.MatchString(in.Key) {
			return fmt.Errorf("入站 %d 的 key 无效", i+1)
		}
		if seenInboundKey[in.Key] {
			return fmt.Errorf("入站 key 重复: %s", in.Key)
		}
		seenInboundKey[in.Key] = true
		if err := validateInboundNetwork(in); err != nil {
			return fmt.Errorf("入站 %s: %w", in.Key, err)
		}
		if in.Port < 1 || in.Port > 65535 {
			return fmt.Errorf("入站 %s 端口无效", in.Key)
		}
		if seenPort[in.Port] {
			return fmt.Errorf("入站端口重复: %d", in.Port)
		}
		if reserved[in.Port] {
			return fmt.Errorf("入站端口 %d 与面板/API 端口冲突", in.Port)
		}
		seenPort[in.Port] = true
		if in.Protocol != "vless" && in.Protocol != "vmess" {
			return fmt.Errorf("入站 %s 协议仅支持 vless / vmess", in.Key)
		}
		in.Name = strings.TrimSpace(in.Name)
		if in.Name == "" {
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

	seenID := map[string]bool{}
	seenName := map[string]bool{}
	seenToken := map[string]bool{}
	for i, c := range st.Clients {
		if c == nil {
			return fmt.Errorf("第 %d 个客户端为空", i+1)
		}
		c.Name = strings.TrimSpace(c.Name)
		if !validClientName(c.Name) {
			return fmt.Errorf("客户端名称无效: %q", c.Name)
		}
		if seenName[c.Name] {
			return fmt.Errorf("客户端名称重复: %s", c.Name)
		}
		seenName[c.Name] = true
		if c.ID == "" || strings.ContainsAny(c.ID, " \t\r\n") {
			return fmt.Errorf("客户端 %s 的 UUID 无效", c.Name)
		}
		if seenID[c.ID] {
			return fmt.Errorf("客户端 UUID 重复: %s", c.Name)
		}
		seenID[c.ID] = true
		if c.Token == "" || strings.ContainsAny(c.Token, " \t\r\n/") {
			return fmt.Errorf("客户端 %s 的订阅 token 无效", c.Name)
		}
		if seenToken[c.Token] {
			return fmt.Errorf("客户端订阅 token 重复: %s", c.Name)
		}
		seenToken[c.Token] = true
		if !seenInboundKey[c.Inbound] {
			return fmt.Errorf("客户端 %s 绑定的入站不存在: %s", c.Name, c.Inbound)
		}
		if c.ExpireAt < 0 || c.QuotaBytes < 0 || c.UsedUp < 0 || c.UsedDown < 0 || c.RawUp < 0 || c.RawDown < 0 {
			return fmt.Errorf("客户端 %s 的到期/流量数据无效", c.Name)
		}
		if !validResetPeriod(c.ResetPeriod) {
			return fmt.Errorf("客户端 %s 的流量重置周期无效", c.Name)
		}
		if !validGroupName(c.GroupName) {
			return fmt.Errorf("客户端 %s 的分组名无效", c.Name)
		}
		if !validGroupName(c.Alias) {
			return fmt.Errorf("客户端 %s 的线路别名无效", c.Name)
		}
		normalizeClientReset(c)
	}
	normalizeClientOrder(st.Clients)
	normalizeFederation(st)
	if st.Federation != nil {
		seenNodeID := map[string]bool{}
		seenNodeName := map[string]bool{}
		for _, n := range st.Federation.Nodes {
			if n == nil {
				continue
			}
			if n.ID == "" || !validGroupName(n.Name) {
				return errors.New("备份中的从端节点配置无效")
			}
			if seenNodeID[n.ID] {
				return errors.New("备份中的从端节点 ID 重复")
			}
			if seenNodeName[n.Name] {
				return errors.New("备份中的从端线路名称重复")
			}
			seenNodeID[n.ID] = true
			seenNodeName[n.Name] = true
			if (n.JoinedAt != 0 || n.KnownHash != "") && n.SecretHash == "" {
				return fmt.Errorf("备份中的从端线路「%s」缺少认证凭据", n.Name)
			}
			// Restoring a backup starts a fresh control session with each node.
			// Stale in-flight commands and live conflict snapshots must not be
			// replayed against the running node.
			n.InflightCommandID = ""
			n.InflightSince = 0
			n.LiveReport = nil
			n.Conflict = false
			n.LastSeen = 0
			n.Notify = nil
		}
		seenSubID := map[string]bool{}
		seenSubName := map[string]bool{}
		seenSubToken := map[string]bool{}
		for _, sub := range st.Federation.Subscriptions {
			if sub == nil {
				continue
			}
			if !validSubscriptionName(sub.Name) || sub.Token == "" || sub.ID == "" {
				return errors.New("备份中的订阅配置无效")
			}
			if seenSubID[sub.ID] || seenSubName[sub.Name] || seenSubToken[sub.Token] {
				return errors.New("备份中的订阅 ID、名称或 token 重复")
			}
			seenSubID[sub.ID] = true
			seenSubName[sub.Name] = true
			seenSubToken[sub.Token] = true
		}
		// Never replay commands captured in an older backup after restore.
		st.Federation.Commands = nil
	}

	if _, err := buildXrayConfig(st); err != nil {
		return fmt.Errorf("Xray 配置校验失败: %w", err)
	}
	return nil
}

// reconcileLocalSubscriptionBindingsLocked keeps master-side subscription
// records consistent with the local client list after a restore. Remote lines
// are left untouched; a local binding is rebound by name when the UUID changed
// or dropped if the client no longer exists.
func (p *Panel) reconcileLocalSubscriptionBindingsLocked() {
	if p.State == nil || p.State.Federation == nil {
		return
	}
	bound := map[string]string{}
	for _, sub := range p.State.Federation.Subscriptions {
		if sub == nil {
			continue
		}
		group := subscriptionEffectiveGroup(sub)
		kept := make([]*SubscriptionLine, 0, len(sub.Lines))
		for _, ln := range sub.Lines {
			if ln == nil {
				continue
			}
			if ln.LineID != LocalLineID {
				kept = append(kept, ln)
				continue
			}
			c := p.findClientLocked(ln.ClientID)
			if c == nil && ln.ClientName != "" {
				c = findClientByName(p.State.Clients, ln.ClientName)
			}
			if c == nil {
				continue
			}
			ln.ClientID = c.ID
			ln.ClientName = c.Name
			c.SubscriptionName = sub.Name
			c.GroupName = group
			bound[c.ID] = sub.Name
			kept = append(kept, ln)
		}
		sub.Lines = kept
	}
	for _, c := range p.State.Clients {
		if c != nil && c.SubscriptionName != "" && bound[c.ID] == "" {
			c.SubscriptionName = ""
		}
	}
}

// carryRuntimeIdentity keeps the running process role and node credentials
// across backup/snapshot restores so a master never turns into a node (or a
// node silently drops its master credentials) because of a restore.
func carryRuntimeIdentity(dst, live *State) {
	if dst == nil || live == nil {
		return
	}
	dst.Role = live.Role
	if live.Node == nil {
		dst.Node = nil
		return
	}
	cp := *live.Node
	if live.Node.CompletedCommands != nil {
		cp.CompletedCommands = make(map[string]int64, len(live.Node.CompletedCommands))
		for k, v := range live.Node.CompletedCommands {
			cp.CompletedCommands[k] = v
		}
	}
	dst.Node = &cp
}

// mergeLiveUsage keeps current quota counters when rolling back a config
// snapshot, so old snapshots do not rewind traffic accounting.
func mergeLiveUsage(dst, live *State) {
	if dst == nil || live == nil {
		return
	}
	byID := make(map[string]*Client, len(live.Clients))
	for _, c := range live.Clients {
		if c != nil {
			byID[c.ID] = c
		}
	}
	for _, c := range dst.Clients {
		if c == nil {
			continue
		}
		cur := byID[c.ID]
		if cur == nil {
			continue
		}
		c.UsedUp, c.UsedDown = cur.UsedUp, cur.UsedDown
		c.RawUp, c.RawDown = cur.RawUp, cur.RawDown
		c.LastResetAt = cur.LastResetAt
	}
}

func (p *Panel) handleBackup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p.mu.Lock()
	bundle := BackupBundle{
		App:           "xray-lite-panel",
		FormatVersion: backupFormatVersion,
		ExportedAt:    time.Now().Unix(),
		State:         p.State,
	}
	if p.traffic != nil {
		t := p.traffic.Snapshot()
		bundle.Traffic = &t
	}
	b, err := json.MarshalIndent(bundle, "", "  ")
	p.mu.Unlock()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "生成备份失败: "+err.Error())
		return
	}
	b = append(b, '\n')
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="xray-lite-panel-backup-`+time.Now().Format("20060102-150405")+`.json"`)
	_, _ = w.Write(b)
}

func (p *Panel) handleBackupRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var bundle BackupBundle
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<20))
	if err := dec.Decode(&bundle); err != nil {
		writeErr(w, http.StatusBadRequest, "备份文件解析失败: "+err.Error())
		return
	}
	if bundle.FormatVersion != backupFormatVersion {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("不支持的备份格式版本: %d", bundle.FormatVersion))
		return
	}
	if bundle.State == nil {
		writeErr(w, http.StatusBadRequest, "备份文件缺少状态数据")
		return
	}
	var newTraffic *trafficFile
	if bundle.Traffic != nil {
		t := cloneTrafficFile(*bundle.Traffic)
		newTraffic = &t
	}

	p.mu.Lock()
	cur := p.State.Settings
	next := bundle.State
	if err := prepareRestoredState(next, cur); err != nil {
		p.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "备份校验失败: "+err.Error())
		return
	}
	carryRuntimeIdentity(next, p.State)
	p.snapshotBefore("导入备份前")
	old := p.State
	var oldTraffic trafficFile
	hasTraffic := newTraffic != nil && p.traffic != nil
	if hasTraffic {
		oldTraffic = p.traffic.Snapshot()
	}
	p.State = next
	p.reconcileLocalSubscriptionBindingsLocked()
	if err := p.saveLocked(); err != nil {
		p.State = old
		p.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "保存备份状态失败: "+err.Error())
		return
	}
	p.mu.Unlock()

	rollback := func() {
		p.mu.Lock()
		p.State = old
		_ = p.saveLocked()
		p.mu.Unlock()
		if hasTraffic {
			_ = p.traffic.Replace(oldTraffic)
		}
	}

	if hasTraffic {
		if err := p.traffic.Replace(*newTraffic); err != nil {
			rollback()
			writeErr(w, http.StatusInternalServerError, "恢复流量历史失败: "+err.Error())
			return
		}
	}
	if err := p.reload("restore backup"); err != nil {
		rollback()
		writeErr(w, http.StatusBadRequest, "应用备份失败（已回滚）: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "snapshots": p.listSnapshots()})
}

func (p *Panel) handleSnapshots(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"snapshots": p.listSnapshots()})
	case http.MethodPost:
		var req struct {
			Reason string `json:"reason"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, "请求格式错误")
			return
		}
		reason := sanitizeSnapshotReason(req.Reason, "手动快照")
		p.mu.Lock()
		id, err := p.writeSnapshotLocked(reason)
		p.mu.Unlock()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "创建快照失败: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id, "snapshots": p.listSnapshots()})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (p *Panel) handleSnapshotItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/snapshots/")
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) != 2 || (parts[1] != "restore" && parts[1] != "delete") {
		writeErr(w, http.StatusNotFound, "unknown action")
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id := parts[0]
	if parts[1] == "delete" {
		if !snapshotIDRe.MatchString(id) {
			writeErr(w, http.StatusBadRequest, "快照 ID 无效")
			return
		}
		if err := os.Remove(filepath.Join(p.snapshotDir(), id+".json")); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				writeErr(w, http.StatusNotFound, "快照不存在")
				return
			}
			writeErr(w, http.StatusInternalServerError, "删除快照失败: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "snapshots": p.listSnapshots()})
		return
	}
	snap, err := p.loadSnapshot(id)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	p.mu.Lock()
	cur := p.State.Settings
	next := snap.State
	mergeLiveUsage(next, p.State)
	if err := prepareRestoredState(next, cur); err != nil {
		p.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "快照校验失败: "+err.Error())
		return
	}
	carryRuntimeIdentity(next, p.State)
	// Snapshots only cover local Xray client/inbound config; keep the live
	// master federation (nodes, subscriptions, command queue) intact.
	next.Federation = p.State.Federation
	p.snapshotBefore("回滚前自动快照")
	old := p.State
	p.State = next
	p.reconcileLocalSubscriptionBindingsLocked()
	if err := p.saveLocked(); err != nil {
		p.State = old
		p.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "保存快照状态失败: "+err.Error())
		return
	}
	p.mu.Unlock()

	if err := p.reload("restore snapshot " + id); err != nil {
		p.mu.Lock()
		p.State = old
		_ = p.saveLocked()
		p.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "回滚失败（已恢复当前配置）: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "snapshots": p.listSnapshots()})
}
