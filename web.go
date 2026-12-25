package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

const (
	sessionCookie = "xlp_session"
	sessionTTL    = 7 * 24 * time.Hour
	oneGB         = int64(1024 * 1024 * 1024)
)

var nodeHostRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$`)

// validClientName allows short human-friendly names, including Chinese.
// The name is also used as Xray's email/stats key, so punctuation other than
// underscore, dot and hyphen is rejected (in particular ">" would corrupt the
// user>>>email>>>traffic stats key).
func validClientName(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	runes := []rune(s)
	if len(runes) < 1 || len(runes) > 32 {
		return false
	}
	for _, r := range runes {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '.' || r == '-' {
			continue
		}
		return false
	}
	return true
}

// validGroupName allows short human-friendly names (including Chinese).
func validGroupName(s string) bool {
	if s == "" {
		return true
	}
	if utf8.RuneCountInString(s) > 40 {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// validNodeHost accepts a bare hostname / IPv4 (no scheme, port or path).
func validNodeHost(s string) bool {
	if s == "" {
		return true
	}
	if len(s) > 253 || strings.Contains(s, "..") || !nodeHostRe.MatchString(s) {
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func cookiePathForBase(base string) string {
	base = strings.TrimRight(base, "/")
	if base == "" {
		return "/"
	}
	return base + "/"
}

func (p *Panel) cookiePath() string {
	p.mu.Lock()
	base := p.State.Settings.PanelBasePath
	p.mu.Unlock()
	return cookiePathForBase(base)
}

func (p *Panel) signSession(user string, exp int64) string {
	p.mu.Lock()
	secret := p.State.Settings.SessionSecret
	p.mu.Unlock()
	payload := fmt.Sprintf("%s|%d", user, exp)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (p *Panel) verifySession(v string) bool {
	p.mu.Lock()
	secret, user := p.State.Settings.SessionSecret, p.State.Settings.AdminUser
	p.mu.Unlock()

	parts := strings.SplitN(v, ".", 2)
	if len(parts) != 2 {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return false
	}
	ps := strings.SplitN(string(payload), "|", 2)
	if len(ps) != 2 || ps[0] != user {
		return false
	}
	exp, err := strconv.ParseInt(ps[1], 10, 64)
	if err != nil {
		return false
	}
	return time.Now().Unix() < exp
}

func (p *Panel) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil || !p.verifySession(c.Value) {
			writeErr(w, http.StatusUnauthorized, "未登录或会话已过期")
			return
		}
		next(w, r)
	}
}

func (p *Panel) originCheck(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if origin := r.Header.Get("Origin"); origin != "" {
				u, err := url.Parse(origin)
				if err != nil || !strings.EqualFold(u.Host, r.Host) {
					writeErr(w, http.StatusForbidden, "bad origin")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// webHandler builds the panel HTTP handler. Routes are registered without the
// base path; basePathMiddleware resolves the current PanelBasePath per request
// so changing the security code in the UI takes effect immediately without a
// restart.
func (p *Panel) webHandler() http.Handler {
	mux := http.NewServeMux()
	h := func(path string, f http.HandlerFunc) { mux.HandleFunc(path, f) }

	h("/", p.handleIndex)
	h("/api/login", p.handleLogin)
	h("/api/logout", p.handleLogout)
	h("/api/overview", p.auth(p.handleOverview))
	h("/api/clients", p.auth(p.handleClientsCreate))
	h("/api/clients/reorder", p.auth(p.handleClientsReorder))
	h("/api/clients/", p.auth(p.handleClientItem))
	h("/api/xray/restart", p.auth(p.handleXrayRestart))
	h("/api/password", p.auth(p.handlePassword))
	h("/api/config", p.auth(p.handleConfig))
	h("/api/settings", p.auth(p.handleSettings))
	h("/api/global-config", p.auth(p.handleGlobalConfig))
	h("/api/inbounds", p.auth(p.handleInbounds))
	h("/api/traffic", p.auth(p.handleTraffic))
	h("/api/backup", p.auth(p.handleBackup))
	h("/api/backup/restore", p.auth(p.handleBackupRestore))
	h("/api/snapshots", p.auth(p.handleSnapshots))
	h("/api/snapshots/", p.auth(p.handleSnapshotItem))
	h("/api/nodes", p.auth(p.handleNodes))
	h("/api/nodes/reorder", p.auth(p.handleNodesReorder))
	h("/api/nodes/", p.auth(p.handleNodeItem))
	h("/api/subscriptions", p.auth(p.handleSubscriptions))
	h("/api/subscriptions/reorder", p.auth(p.handleSubscriptionsReorder))
	h("/api/subscriptions/", p.auth(p.handleSubscriptionItem))
	h("/qrcode.js", p.handleQRCodeJS)
	panel := p.originCheck(p.basePathMiddleware(mux))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, NodeAPIPrefix+"/") {
			p.handleNodeAPI(w, r)
			return
		}
		panel.ServeHTTP(w, r)
	})
}

// basePathMiddleware serves the panel only under the current security code.
// Requests under an old code (or at /) get a 404; the inner mux always sees
// paths relative to the base, e.g. /api/settings or /.
func (p *Panel) basePathMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		base := strings.TrimRight(p.State.Settings.PanelBasePath, "/")
		p.mu.Unlock()
		if base == "" {
			next.ServeHTTP(w, r)
			return
		}
		path := r.URL.Path
		if path == base {
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				target := base + "/"
				if r.URL.RawQuery != "" {
					target += "?" + r.URL.RawQuery
				}
				http.Redirect(w, r, target, http.StatusFound)
				return
			}
			http.NotFound(w, r)
			return
		}
		if !strings.HasPrefix(path, base+"/") {
			http.NotFound(w, r)
			return
		}
		u := *r.URL
		u.Path = strings.TrimPrefix(path, base)
		u.RawPath = ""
		r2 := r.Clone(r.Context())
		r2.URL = &u
		next.ServeHTTP(w, r2)
	})
}

func (p *Panel) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(indexHTML)
}

// ---- login rate limiting ----

func (p *Panel) loginBlocked(ip string) bool {
	p.loginMu.Lock()
	defer p.loginMu.Unlock()
	if p.loginFails == nil {
		p.loginFails = map[string][]time.Time{}
	}
	cut := time.Now().Add(-10 * time.Minute)
	keep := p.loginFails[ip][:0:0]
	for _, t := range p.loginFails[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	if len(keep) == 0 {
		delete(p.loginFails, ip)
	} else {
		p.loginFails[ip] = keep
	}
	return len(keep) >= 5
}

func (p *Panel) recordLoginFail(ip string) {
	p.loginMu.Lock()
	defer p.loginMu.Unlock()
	if p.loginFails == nil {
		p.loginFails = map[string][]time.Time{}
	}
	p.loginFails[ip] = append(p.loginFails[ip], time.Now())
}

func (p *Panel) clearLoginFails(ip string) {
	p.loginMu.Lock()
	defer p.loginMu.Unlock()
	delete(p.loginFails, ip)
}

// ---- handlers ----

func (p *Panel) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ip := clientIP(r)
	if p.loginBlocked(ip) {
		writeErr(w, http.StatusTooManyRequests, "尝试次数过多，请 10 分钟后再试")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	p.mu.Lock()
	user, hash := p.State.Settings.AdminUser, p.State.Settings.AdminPassHash
	p.mu.Unlock()

	userOK := subtle.ConstantTimeCompare([]byte(req.Username), []byte(user)) == 1
	passOK := hash != "" && bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)) == nil
	if !userOK || !passOK {
		p.recordLoginFail(ip)
		time.Sleep(300 * time.Millisecond)
		writeErr(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}
	p.clearLoginFails(ip)
	exp := time.Now().Add(sessionTTL).Unix()
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    p.signSession(user, exp),
		Path:     p.cookiePath(),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *Panel) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     p.cookiePath(),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *Panel) handleOverview(w http.ResponseWriter, r *http.Request) {
	now := time.Now().Unix()
	xs := p.xray.Status()

	p.mu.Lock()
	s := p.State.Settings
	inbounds := make([]map[string]any, 0, len(p.State.Inbounds))
	for _, in := range p.State.Inbounds {
		inbounds = append(inbounds, map[string]any{
			"key": in.Key, "name": in.Name, "protocol": in.Protocol, "port": in.Port,
			"listen": in.effectiveListen(), "public_port": in.effectivePublicPort(), "enable": in.Enable,
		})
	}
	subBase := subBaseForSettings(s)
	ordered := orderedClients(p.State.Clients)
	views := make([]map[string]any, 0, len(ordered))
	for _, c := range ordered {
		inName := ""
		if in := p.findInboundLocked(c.Inbound); in != nil {
			inName = in.Name
		}
		subURL := subLinkForClient(s, c)
		subName := strings.TrimSpace(c.SubscriptionName)
		groupEffective := effectiveGroupName(c, s.DefaultGroupName)
		if sub := p.findSubscriptionByClientLocked(LocalLineID, c.ID); sub != nil {
			subName = sub.Name
			groupEffective = subscriptionEffectiveGroup(sub)
		}
		lineName := p.effectiveLineNameLocked()
		views = append(views, map[string]any{
			"id": c.ID, "name": c.Name, "inbound": c.Inbound, "inbound_name": inName,
			"enable": c.Enable, "status": c.Status(now),
			"expire_at": c.ExpireAt, "quota_bytes": c.QuotaBytes,
			"used_up": c.UsedUp, "used_down": c.UsedDown, "used_total": c.UsedUp + c.UsedDown,
			"group_name": c.GroupName, "group_effective": groupEffective,
			"alias": "", "alias_effective": lineName,
			"sub_url":       subURL,
			"sub_url_clash": appendQuery(subURL, "format=clash"),
			"sub_url_json":  appendQuery(subURL, "format=json"),
			"note":          c.Note, "created_at": c.CreatedAt,
			"pinned": c.Pinned, "sort_order": c.SortOrder,
			"reset_period": c.ResetPeriod, "last_reset_at": c.LastResetAt,
			"next_reset_at":     nextResetAt(c, now),
			"subscription_name": subName,
		})
	}
	nodes := make([]map[string]any, 0)
	if p.State.Federation != nil {
		for _, n := range p.State.Federation.Nodes {
			if n == nil {
				continue
			}
			nodeLineName := strings.TrimSpace(n.Name)
			if nodeLineName == "" {
				nodeLineName = n.ID
			}
			nodeInNames := map[string]string{}
			for _, in := range n.Inbounds {
				if in != nil {
					nodeInNames[in.Key] = in.Name
				}
			}
			ncViews := make([]map[string]any, 0, len(n.Clients))
			for _, c := range orderedClients(n.Clients) {
				subName := strings.TrimSpace(c.SubscriptionName)
				groupEffective := strings.TrimSpace(c.GroupName)
				if sub := p.findSubscriptionByClientLocked(n.ID, c.ID); sub != nil {
					subName = sub.Name
					groupEffective = subscriptionEffectiveGroup(sub)
				}
				ncViews = append(ncViews, map[string]any{
					"id": c.ID, "name": c.Name, "inbound": c.Inbound,
					"inbound_name": nodeInNames[c.Inbound],
					"enable":       c.Enable, "status": c.Status(now),
					"expire_at": c.ExpireAt, "quota_bytes": c.QuotaBytes,
					"used_up": c.UsedUp, "used_down": c.UsedDown, "used_total": c.UsedUp + c.UsedDown,
					"group_name": c.GroupName, "group_effective": groupEffective,
					"alias_effective": nodeLineName, "subscription_name": subName,
					"reset_period": c.ResetPeriod, "last_reset_at": c.LastResetAt,
					"pinned": c.Pinned, "sort_order": c.SortOrder,
					"line_id": n.ID, "line_name": nodeLineName,
				})
			}
			nodes = append(nodes, map[string]any{
				"id": n.ID, "name": nodeLineName,
				"node_host": nodeHostForNode(n),
				"online":    nodeOnline(n, now), "conflict": n.Conflict,
				"xray": n.Xray, "last_seen": n.LastSeen,
				"hostname": n.Hostname, "agent_version": n.AgentVersion,
				"line_id": n.ID, "line_name": nodeLineName,
				"clients": ncViews,
			})
		}
	}
	role := p.State.Role
	if role == "" {
		role = RoleStandalone
	}
	settings := map[string]any{
		"base_path": s.PanelBasePath, "security_code": securityCodeFromBasePath(s.PanelBasePath),
		"admin_user": s.AdminUser, "public_host": s.PublicHost, "sub_base": subBase,
		"sub_public_base": s.SubPublicBase, "sub_path": s.SubPath,
		"node_host": s.NodeHost, "node_host_effective": nodeHostForSettings(s),
		"default_group_name": s.DefaultGroupName, "line_name": p.effectiveLineNameLocked(),
		"role":         role,
		"panel_listen": s.PanelListen, "sub_listen": s.SubListen,
	}
	speed := map[string]any{
		"up": p.speedUp, "down": p.speedDown, "updated_at": p.speedAt,
	}
	p.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"xray": map[string]any{
			"running": xs.Running, "version": xs.Version, "started_at": xs.StartedAt,
			"pid": xs.PID, "logs": p.xray.LogsTail(500),
		},
		"settings":    settings,
		"inbounds":    inbounds,
		"clients":     views,
		"nodes":       nodes,
		"speed":       speed,
		"server_time": now,
	})
}

type createClientReq struct {
	Name        string  `json:"name"`
	Inbound     string  `json:"inbound"`
	ExpireDays  float64 `json:"expire_days"`
	QuotaGB     float64 `json:"quota_gb"`
	ResetPeriod string  `json:"reset_period"`
	GroupName   string  `json:"group_name"`
	Alias       string  `json:"alias"`
	Note        string  `json:"note"`
}

func (p *Panel) handleClientsCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req createClientReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	name := strings.TrimSpace(req.Name)
	if !validClientName(name) {
		writeErr(w, http.StatusBadRequest, "名称只能包含中英文、数字、下划线、点、连字符，最长 32 个字符")
		return
	}
	if req.ExpireDays < 0 || req.QuotaGB < 0 || req.ExpireDays > 36500 || req.QuotaGB > 1e7 {
		writeErr(w, http.StatusBadRequest, "有效期或流量上限无效")
		return
	}
	resetPeriod := strings.TrimSpace(req.ResetPeriod)
	if !validResetPeriod(resetPeriod) {
		writeErr(w, http.StatusBadRequest, "流量重置周期无效")
		return
	}
	groupName := strings.TrimSpace(req.GroupName)
	if !validGroupName(groupName) {
		writeErr(w, http.StatusBadRequest, "分组名最长 40 个字符，不能包含控制字符")
		return
	}
	alias := strings.TrimSpace(req.Alias)
	if !validGroupName(alias) {
		writeErr(w, http.StatusBadRequest, "线路别名最长 40 个字符，不能包含控制字符")
		return
	}
	now := time.Now().Unix()

	p.mu.Lock()
	if p.State.Federation != nil {
		for _, sub := range p.State.Federation.Subscriptions {
			if sub != nil && sub.Name == name {
				p.mu.Unlock()
				writeErr(w, http.StatusBadRequest, "名称已被订阅使用，请换一个名称或直接在订阅中管理")
				return
			}
		}
	}
	if p.clientNameTakenLocked(name, "") {
		p.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "名称已存在")
		return
	}
	def := p.findInboundLocked(req.Inbound)
	if def == nil {
		p.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "入站不存在")
		return
	}
	if def.Protocol != "vless" && def.Protocol != "vmess" {
		p.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "不支持的入站协议")
		return
	}
	c := &Client{
		ID:          newUUID(),
		Name:        name,
		Inbound:     def.Key,
		Token:       newSubToken(),
		Enable:      true,
		ResetPeriod: resetPeriod,
		GroupName:   groupName,
		Alias:       alias,
		Note:        strings.TrimSpace(req.Note),
		SortOrder:   p.nextClientOrderLocked(),
		CreatedAt:   now,
	}
	if resetPeriod != ResetPeriodNone {
		c.LastResetAt = now
	}
	if req.ExpireDays > 0 {
		c.ExpireAt = now + int64(req.ExpireDays*86400)
	}
	if req.QuotaGB > 0 {
		c.QuotaBytes = int64(req.QuotaGB * float64(oneGB))
	}
	p.snapshotBefore("添加客户端 " + name)
	p.State.Clients = append(p.State.Clients, c)
	_ = p.saveLocked()
	id := c.ID
	p.mu.Unlock()

	if err := p.reload("add client " + name); err != nil {
		p.mu.Lock()
		for i, cc := range p.State.Clients {
			if cc.ID == id {
				p.State.Clients = append(p.State.Clients[:i], p.State.Clients[i+1:]...)
				break
			}
		}
		_ = p.saveLocked()
		p.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "生成 Xray 配置失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

type reorderClientsReq struct {
	IDs    []string        `json:"ids"`
	Pinned map[string]bool `json:"pinned,omitempty"`
}

type reorderIDsReq struct {
	IDs []string `json:"ids"`
}

// validateClientOrderRequest checks that ids covers the full client list with
// no duplicates and that every pin override references an existing client.
func validateClientOrderRequest(clients []*Client, req reorderClientsReq) error {
	if len(req.IDs) != len(clients) {
		return errors.New("排序列表与当前客户端不一致，请刷新后重试")
	}
	byID := make(map[string]*Client, len(clients))
	for _, c := range clients {
		if c != nil {
			byID[c.ID] = c
		}
	}
	seen := make(map[string]bool, len(req.IDs))
	for _, id := range req.IDs {
		if seen[id] || byID[id] == nil {
			return errors.New("排序列表与当前客户端不一致，请刷新后重试")
		}
		seen[id] = true
	}
	for id := range req.Pinned {
		if byID[id] == nil {
			return errors.New("客户端不存在")
		}
	}
	return nil
}

// handleClientsReorder persists manual ordering and optional pin changes.
// Ordering is presentation metadata only, so it does not trigger an Xray reload.
func (p *Panel) handleClientsReorder(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req reorderClientsReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}

	p.mu.Lock()
	if len(req.IDs) != len(p.State.Clients) {
		p.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "排序列表与当前客户端不一致，请刷新后重试")
		return
	}
	byID := make(map[string]*Client, len(p.State.Clients))
	for _, c := range p.State.Clients {
		byID[c.ID] = c
	}
	seen := make(map[string]bool, len(req.IDs))
	for _, id := range req.IDs {
		if seen[id] || byID[id] == nil {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "排序列表与当前客户端不一致，请刷新后重试")
			return
		}
		seen[id] = true
	}
	for id := range req.Pinned {
		if byID[id] == nil {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "客户端不存在")
			return
		}
	}

	type snapshot struct {
		order  int64
		pinned bool
	}
	prev := make(map[string]snapshot, len(p.State.Clients))
	for _, c := range p.State.Clients {
		prev[c.ID] = snapshot{order: c.SortOrder, pinned: c.Pinned}
	}
	for id, val := range req.Pinned {
		byID[id].Pinned = val
	}
	for i, id := range req.IDs {
		byID[id].SortOrder = int64(i + 1)
	}
	if err := p.saveLocked(); err != nil {
		for id, s := range prev {
			if c := byID[id]; c != nil {
				c.SortOrder = s.order
				c.Pinned = s.pinned
			}
		}
		p.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "保存排序失败")
		return
	}
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *Panel) handleClientItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/clients/")
	parts := strings.SplitN(rest, "/", 2)
	id := parts[0]
	action := ""
	if len(parts) == 2 {
		action = parts[1]
	}
	switch action {
	case "update":
		p.handleClientUpdate(w, r, id)
	case "reset-usage":
		p.handleClientResetUsage(w, r, id)
	case "renew":
		p.handleClientRenew(w, r, id)
	case "rotate":
		p.handleClientRotate(w, r, id)
	case "qr":
		p.handleClientQRShare(w, r, id)
	case "delete":
		p.handleClientDelete(w, r, id)
	default:
		writeErr(w, http.StatusNotFound, "unknown action")
	}
}

type updateClientReq struct {
	Name        *string  `json:"name"`
	Inbound     *string  `json:"inbound"`
	Enable      *bool    `json:"enable"`
	ExpireDays  *float64 `json:"expire_days"`
	QuotaGB     *float64 `json:"quota_gb"`
	ResetPeriod *string  `json:"reset_period"`
	GroupName   *string  `json:"group_name"`
	Alias       *string  `json:"alias"`
	Note        *string  `json:"note"`
}

func (p *Panel) handleClientUpdate(w http.ResponseWriter, r *http.Request, id string) {
	var req updateClientReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	now := time.Now().Unix()

	p.mu.Lock()
	c := p.findClientLocked(id)
	if c == nil {
		p.mu.Unlock()
		writeErr(w, http.StatusNotFound, "客户端不存在")
		return
	}
	boundSub := p.findSubscriptionByClientLocked(LocalLineID, id)
	if boundSub != nil {
		if req.Name != nil && strings.TrimSpace(*req.Name) != c.Name {
			p.mu.Unlock()
			writeErr(w, http.StatusConflict, "客户端已关联订阅「"+boundSub.Name+"」，不能在客户端侧改名")
			return
		}
		if req.Inbound != nil && strings.TrimSpace(*req.Inbound) != c.Inbound {
			p.mu.Unlock()
			writeErr(w, http.StatusConflict, "客户端已关联订阅「"+boundSub.Name+"」，不能切换入站")
			return
		}
		if req.GroupName != nil && strings.TrimSpace(*req.GroupName) != subscriptionEffectiveGroup(boundSub) {
			p.mu.Unlock()
			writeErr(w, http.StatusConflict, "客户端已关联订阅「"+boundSub.Name+"」，分组名由订阅统一管理")
			return
		}
	}
	old := *c
	next := *c
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if !validClientName(name) {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "名称只能包含中英文、数字、下划线、点、连字符，最长 32 个字符")
			return
		}
		if p.clientNameTakenLocked(name, id) {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "名称已存在")
			return
		}
		next.Name = name
	}
	if req.Inbound != nil {
		inKey := strings.TrimSpace(*req.Inbound)
		def := p.findInboundLocked(inKey)
		if def == nil {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "入站不存在")
			return
		}
		if def.Protocol != "vless" && def.Protocol != "vmess" {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "不支持的入站协议")
			return
		}
		next.Inbound = inKey
	}
	if req.Enable != nil {
		next.Enable = *req.Enable
	}
	if req.ExpireDays != nil {
		d := *req.ExpireDays
		if d < 0 || d > 36500 {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "有效期无效")
			return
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
			writeErr(w, http.StatusBadRequest, "流量上限无效")
			return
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
			writeErr(w, http.StatusBadRequest, "流量重置周期无效")
			return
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
			writeErr(w, http.StatusBadRequest, "分组名最长 40 个字符，不能包含控制字符")
			return
		}
		next.GroupName = g
	}
	if req.Alias != nil {
		a := strings.TrimSpace(*req.Alias)
		if !validGroupName(a) {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "线路别名最长 40 个字符，不能包含控制字符")
			return
		}
		next.Alias = a
	}
	if req.Note != nil {
		next.Note = strings.TrimSpace(*req.Note)
	}
	if next == old {
		p.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	p.snapshotBefore("修改客户端 " + old.Name)
	*c = next
	needReload := old.Name != c.Name || old.Inbound != c.Inbound || old.Enable != c.Enable || old.ExpireAt != c.ExpireAt || old.QuotaBytes != c.QuotaBytes
	_ = p.saveLocked()
	p.mu.Unlock()

	if !needReload {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}

	if err := p.reload("update client " + old.Name); err != nil {
		p.mu.Lock()
		if cur := p.findClientLocked(id); cur != nil {
			*cur = old
		}
		_ = p.saveLocked()
		p.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "生成 Xray 配置失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *Panel) handleClientDelete(w http.ResponseWriter, r *http.Request, id string) {
	p.mu.Lock()
	var removed *Client
	idx := -1
	for i, c := range p.State.Clients {
		if c.ID == id {
			removed = c
			idx = i
			break
		}
	}
	if removed == nil {
		p.mu.Unlock()
		writeErr(w, http.StatusNotFound, "客户端不存在")
		return
	}
	if sub := p.findSubscriptionByClientLocked(LocalLineID, id); sub != nil {
		p.mu.Unlock()
		writeErr(w, http.StatusConflict, "客户端已关联订阅「"+sub.Name+"」，请通过删除订阅或从订阅移除线路来清理")
		return
	}
	p.snapshotBefore("删除客户端 " + removed.Name)
	p.State.Clients = append(p.State.Clients[:idx], p.State.Clients[idx+1:]...)
	_ = p.saveLocked()
	p.mu.Unlock()

	if err := p.reload("delete client " + removed.Name); err != nil {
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
		writeErr(w, http.StatusInternalServerError, "生成 Xray 配置失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *Panel) handleXrayRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := p.xray.Restart("manual"); err != nil {
		writeErr(w, http.StatusInternalServerError, "重启失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *Panel) handlePassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Old string `json:"old"`
		New string `json:"new"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if len(req.New) < 8 || len(req.New) > 128 {
		writeErr(w, http.StatusBadRequest, "新密码长度需为 8-128 位")
		return
	}
	p.mu.Lock()
	if bcrypt.CompareHashAndPassword([]byte(p.State.Settings.AdminPassHash), []byte(req.Old)) != nil {
		p.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "原密码错误")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.New), bcrypt.DefaultCost)
	if err != nil {
		p.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "生成密码失败")
		return
	}
	p.State.Settings.AdminPassHash = string(hash)
	p.State.Settings.SessionSecret = randomHex(32)
	_ = p.saveLocked()
	user := p.State.Settings.AdminUser
	p.mu.Unlock()

	exp := time.Now().Add(sessionTTL).Unix()
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    p.signSession(user, exp),
		Path:     p.cookiePath(),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *Panel) handleConfig(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	cfg, err := buildXrayConfig(p.State)
	p.mu.Unlock()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (p *Panel) handleQRCodeJS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(qrcodeJS)
}

// handleSettings lets the admin change panel settings: the subscription
// public URL base, node host and (when posted) the panel security code.
// Changing the security code also rotates SessionSecret and re-issues the
// current browser's session cookie for the new path.
func (p *Panel) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		p.mu.Lock()
		s := p.State.Settings
		p.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"sub_public_base":     s.SubPublicBase,
			"sub_base":            subBaseForSettings(s),
			"node_host":           s.NodeHost,
			"node_host_effective": nodeHostForSettings(s),
			"default_group_name":  s.DefaultGroupName,
			"line_name":           p.effectiveLineNameLocked(),
			"security_code":       securityCodeFromBasePath(s.PanelBasePath),
			"base_path":           s.PanelBasePath,
		})
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		SubPublicBase    *string `json:"sub_public_base"`
		NodeHost         *string `json:"node_host"`
		DefaultGroupName *string `json:"default_group_name"`
		LineName         *string `json:"line_name"`
		SecurityCode     *string `json:"security_code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}

	p.mu.Lock()
	oldSettings := p.State.Settings
	next := oldSettings
	if req.SubPublicBase != nil {
		v := strings.TrimRight(strings.TrimSpace(*req.SubPublicBase), "/")
		if v != "" {
			u, err := url.Parse(v)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
				p.mu.Unlock()
				writeErr(w, http.StatusBadRequest, "订阅地址前缀需为 http(s)://host[:port] 形式（不要带 /sub/ 和参数）")
				return
			}
		}
		next.SubPublicBase = v
	}
	if req.NodeHost != nil {
		v := strings.TrimSpace(*req.NodeHost)
		if !validNodeHost(v) {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "线路地址需为纯域名或 IP（不要带 http://、端口、路径）")
			return
		}
		next.NodeHost = v
	}
	if req.DefaultGroupName != nil {
		v := strings.TrimSpace(*req.DefaultGroupName)
		if !validGroupName(v) {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "默认分组名最长 40 个字符，不能包含控制字符")
			return
		}
		next.DefaultGroupName = v
	}
	if req.LineName != nil {
		v := strings.TrimSpace(*req.LineName)
		if !validGroupName(v) {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "线路名称最长 40 个字符，不能包含控制字符")
			return
		}
		next.LineName = v
	}
	newCode := ""
	if req.SecurityCode != nil {
		raw := securityCodeFromBasePath(*req.SecurityCode)
		if !securityCodeRe.MatchString(raw) {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "安全码需为 6-64 位字母、数字、下划线或连字符")
			return
		}
		if raw == securityCodeFromBasePath(oldSettings.PanelBasePath) {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "新安全码不能与当前安全码相同")
			return
		}
		newCode = raw
		next.PanelBasePath = "/" + raw
		next.SessionSecret = randomHex(32)
	}
	p.State.Settings = next
	if err := p.saveLocked(); err != nil {
		p.State.Settings = oldSettings
		p.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "保存设置失败")
		return
	}
	base := subBaseForSettings(p.State.Settings)
	nodeHost := nodeHostForSettings(p.State.Settings)
	nodeHostRaw := p.State.Settings.NodeHost
	defaultGroup := p.State.Settings.DefaultGroupName
	lineName := p.effectiveLineNameLocked()
	panelBase := p.State.Settings.PanelBasePath
	user := p.State.Settings.AdminUser
	p.mu.Unlock()

	if newCode != "" {
		exp := time.Now().Add(sessionTTL).Unix()
		http.SetCookie(w, &http.Cookie{
			Name:     sessionCookie,
			Value:    p.signSession(user, exp),
			Path:     cookiePathForBase(panelBase),
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   int(sessionTTL.Seconds()),
		})
		log.Printf("面板安全码已更新: %s/", panelBase)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "sub_base": base, "node_host": nodeHostRaw, "node_host_effective": nodeHost,
		"default_group_name": defaultGroup, "line_name": lineName,
		"security_code": securityCodeFromBasePath(panelBase), "base_path": panelBase,
	})
}

// handleGlobalConfig edits raw top-level Xray config sections
// (log / dns / routing / outbounds). GET returns the effective sections;
// POST {log,dns,routing,outbounds} stores them as overrides, {reset:true}
// restores panel defaults.
func (p *Panel) handleGlobalConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		p.mu.Lock()
		cfg, err := buildXrayConfig(p.State)
		over := map[string]bool{}
		if p.State.Advanced != nil {
			over["log"] = len(p.State.Advanced.Log) > 0
			over["dns"] = len(p.State.Advanced.DNS) > 0
			over["routing"] = len(p.State.Advanced.Routing) > 0
			over["outbounds"] = len(p.State.Advanced.Outbounds) > 0
		}
		p.mu.Unlock()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"config": map[string]any{
				"log": cfg["log"], "dns": cfg["dns"], "routing": cfg["routing"], "outbounds": cfg["outbounds"],
			},
			"overridden": over,
		})
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Reset     bool            `json:"reset"`
		Log       json.RawMessage `json:"log"`
		DNS       json.RawMessage `json:"dns"`
		Routing   json.RawMessage `json:"routing"`
		Outbounds json.RawMessage `json:"outbounds"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512*1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "JSON 格式错误: "+err.Error())
		return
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
	p.snapshotBefore("修改全局配置")
	old := p.State.Advanced
	p.State.Advanced = next
	_ = p.saveLocked()
	p.mu.Unlock()

	if err := p.reload("update global config"); err != nil {
		p.mu.Lock()
		p.State.Advanced = old
		_ = p.saveLocked()
		p.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "应用失败（已回滚）: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

var inboundKeyRe = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)

// handleInbounds reads / replaces the inbound definitions (Reality params,
// sockopt, sniffing, share info, ports...). Clients stay panel-managed.
func (p *Panel) handleInbounds(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		p.mu.Lock()
		b, err := json.Marshal(p.State.Inbounds)
		p.mu.Unlock()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(b)
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var list []*InboundDef
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512*1024)).Decode(&list); err != nil {
		writeErr(w, http.StatusBadRequest, "JSON 格式错误: "+err.Error())
		return
	}
	if len(list) == 0 {
		writeErr(w, http.StatusBadRequest, "至少保留一个入站")
		return
	}

	p.mu.Lock()
	reserved := map[int]bool{p.State.Settings.APIPort: true}
	for _, addr := range []string{p.State.Settings.PanelListen, p.State.Settings.SubListen} {
		if _, port, err := net.SplitHostPort(addr); err == nil {
			if n, err := strconv.Atoi(port); err == nil {
				reserved[n] = true
			}
		}
	}
	seenKey := map[string]bool{}
	seenPort := map[int]bool{}
	for i, in := range list {
		if in == nil {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("第 %d 个入站为空", i+1))
			return
		}
		in.Key = strings.TrimSpace(in.Key)
		if !inboundKeyRe.MatchString(in.Key) {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("第 %d 个入站的 key 无效（仅小写字母/数字/_/-）", i+1))
			return
		}
		if seenKey[in.Key] {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "入站 key 重复: "+in.Key)
			return
		}
		seenKey[in.Key] = true
		if err := validateInboundNetwork(in); err != nil {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("入站 %s: %v", in.Key, err))
			return
		}
		if in.Port < 1 || in.Port > 65535 {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("入站 %s 端口无效", in.Key))
			return
		}
		if seenPort[in.Port] {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("入站端口重复: %d", in.Port))
			return
		}
		if reserved[in.Port] {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("端口 %d 被面板/API 占用，不能给入站使用", in.Port))
			return
		}
		seenPort[in.Port] = true
		if in.Protocol != "vless" && in.Protocol != "vmess" {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("入站 %s 协议仅支持 vless / vmess", in.Key))
			return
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
		if !seenKey[c.Inbound] {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("客户端 %s 绑定的入站 %s 不能删除", c.Name, c.Inbound))
			return
		}
	}
	p.snapshotBefore("修改入站配置")
	old := p.State.Inbounds
	p.State.Inbounds = list
	_ = p.saveLocked()
	p.mu.Unlock()

	if err := p.reload("update inbounds"); err != nil {
		p.mu.Lock()
		p.State.Inbounds = old
		_ = p.saveLocked()
		p.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "应用失败（已回滚）: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
