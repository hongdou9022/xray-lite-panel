package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	sessionCookie = "xlp_session"
	sessionTTL    = 7 * 24 * time.Hour
	oneGB         = int64(1024 * 1024 * 1024)
)

var clientNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)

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

func (p *Panel) cookiePath() string {
	base := strings.TrimRight(p.State.Settings.PanelBasePath, "/")
	if base == "" {
		return "/"
	}
	return base + "/"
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

// webHandler builds the panel HTTP handler (mounted under PanelBasePath).
func (p *Panel) webHandler() http.Handler {
	base := p.State.Settings.PanelBasePath
	mux := http.NewServeMux()
	h := func(path string, f http.HandlerFunc) { mux.HandleFunc(base+path, f) }

	h("/", p.handleIndex)
	h("/api/login", p.handleLogin)
	h("/api/logout", p.handleLogout)
	h("/api/overview", p.auth(p.handleOverview))
	h("/api/clients", p.auth(p.handleClientsCreate))
	h("/api/clients/", p.auth(p.handleClientItem))
	h("/api/xray/restart", p.auth(p.handleXrayRestart))
	h("/api/password", p.auth(p.handlePassword))
	h("/api/config", p.auth(p.handleConfig))
	return p.originCheck(mux)
}

func (p *Panel) handleIndex(w http.ResponseWriter, r *http.Request) {
	base := p.State.Settings.PanelBasePath
	if r.URL.Path != base+"/" && r.URL.Path != base {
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
			"key": in.Key, "name": in.Name, "protocol": in.Protocol, "port": in.Port, "enable": in.Enable,
		})
	}
	subPort := "2096"
	if _, port, err := net.SplitHostPort(s.SubListen); err == nil {
		subPort = port
	}
	subBase := fmt.Sprintf("http://%s:%s%s", s.PublicHost, subPort, s.SubPath)
	views := make([]map[string]any, 0, len(p.State.Clients))
	for _, c := range p.State.Clients {
		inName := ""
		if in := p.findInboundLocked(c.Inbound); in != nil {
			inName = in.Name
		}
		views = append(views, map[string]any{
			"id": c.ID, "name": c.Name, "inbound": c.Inbound, "inbound_name": inName,
			"enable": c.Enable, "status": c.Status(now),
			"expire_at": c.ExpireAt, "quota_bytes": c.QuotaBytes,
			"used_up": c.UsedUp, "used_down": c.UsedDown, "used_total": c.UsedUp + c.UsedDown,
			"sub_url": subBase + c.Token, "note": c.Note, "created_at": c.CreatedAt,
		})
	}
	settings := map[string]any{
		"base_path": s.PanelBasePath, "public_host": s.PublicHost, "sub_base": subBase,
		"panel_listen": s.PanelListen, "sub_listen": s.SubListen,
	}
	p.mu.Unlock()

	sort.Slice(views, func(i, j int) bool { return views[i]["created_at"].(int64) < views[j]["created_at"].(int64) })
	writeJSON(w, http.StatusOK, map[string]any{
		"xray": map[string]any{
			"running": xs.Running, "version": xs.Version, "started_at": xs.StartedAt,
			"pid": xs.PID, "logs": p.xray.Logs(),
		},
		"settings":    settings,
		"inbounds":    inbounds,
		"clients":     views,
		"server_time": now,
	})
}

type createClientReq struct {
	Name       string  `json:"name"`
	Inbound    string  `json:"inbound"`
	ExpireDays float64 `json:"expire_days"`
	QuotaGB    float64 `json:"quota_gb"`
	Note       string  `json:"note"`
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
	if !clientNameRe.MatchString(name) {
		writeErr(w, http.StatusBadRequest, "名称只能包含字母、数字、下划线、点、连字符，最长 32 字符")
		return
	}
	if req.ExpireDays < 0 || req.QuotaGB < 0 || req.ExpireDays > 36500 || req.QuotaGB > 1e7 {
		writeErr(w, http.StatusBadRequest, "有效期或流量上限无效")
		return
	}
	now := time.Now().Unix()

	p.mu.Lock()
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
		ID:        newUUID(),
		Name:      name,
		Inbound:   def.Key,
		Token:     newSubToken(),
		Enable:    true,
		Note:      strings.TrimSpace(req.Note),
		CreatedAt: now,
	}
	if req.ExpireDays > 0 {
		c.ExpireAt = now + int64(req.ExpireDays*86400)
	}
	if req.QuotaGB > 0 {
		c.QuotaBytes = int64(req.QuotaGB * float64(oneGB))
	}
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

func (p *Panel) handleClientItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, p.State.Settings.PanelBasePath+"/api/clients/")
	parts := strings.SplitN(rest, "/", 2)
	id := parts[0]
	action := ""
	if len(parts) == 2 {
		action = parts[1]
	}
	switch action {
	case "update":
		p.handleClientUpdate(w, r, id)
	case "delete":
		p.handleClientDelete(w, r, id)
	default:
		writeErr(w, http.StatusNotFound, "unknown action")
	}
}

type updateClientReq struct {
	Name       *string  `json:"name"`
	Enable     *bool    `json:"enable"`
	ExpireDays *float64 `json:"expire_days"`
	QuotaGB    *float64 `json:"quota_gb"`
	Note       *string  `json:"note"`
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
	old := *c
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if !clientNameRe.MatchString(name) {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "名称格式无效")
			return
		}
		if p.clientNameTakenLocked(name, id) {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "名称已存在")
			return
		}
		c.Name = name
	}
	if req.Enable != nil {
		c.Enable = *req.Enable
	}
	if req.ExpireDays != nil {
		d := *req.ExpireDays
		if d < 0 || d > 36500 {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "有效期无效")
			return
		}
		if d == 0 {
			c.ExpireAt = 0
		} else {
			c.ExpireAt = now + int64(d*86400)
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
			c.QuotaBytes = 0
		} else {
			c.QuotaBytes = int64(q * float64(oneGB))
		}
	}
	if req.Note != nil {
		c.Note = strings.TrimSpace(*req.Note)
	}
	_ = p.saveLocked()
	p.mu.Unlock()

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
			p.State.Clients = append(p.State.Clients[:i], p.State.Clients[i+1:]...)
			break
		}
	}
	if removed == nil {
		p.mu.Unlock()
		writeErr(w, http.StatusNotFound, "客户端不存在")
		return
	}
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
	cfg := buildXrayConfig(p.State)
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, cfg)
}
