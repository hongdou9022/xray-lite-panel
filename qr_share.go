package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	qrShareDefaultTTL = 60
	qrShareMinTTL     = 10
	qrShareMaxTTL     = 3600
)

type qrShareReq struct {
	TTL int `json:"ttl"`
}

func clientStatusLabel(st string) string {
	switch st {
	case "active":
		return "正常"
	case "disabled":
		return "已停用"
	case "expired":
		return "已到期"
	case "quota":
		return "流量已用尽"
	default:
		return st
	}
}

// signQRShare creates a stateless, time-limited token bound to one client ID.
// It is signed with the panel's persistent session secret so links survive a
// panel restart but cannot be forged or extended by the visitor.
func (p *Panel) signQRShare(clientID string, exp int64) string {
	p.mu.Lock()
	secret := p.State.Settings.SessionSecret
	p.mu.Unlock()

	payload := fmt.Sprintf("qr|%s|%d", clientID, exp)
	mac := hmac.New(sha256.New, []byte(secret+"|qr-share"))
	mac.Write([]byte(payload))
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(fmt.Sprintf("%s|%d", clientID, exp))) + "." + enc.EncodeToString(mac.Sum(nil))
}

// verifyQRShare returns the client ID and whether the signature and expiry are
// valid. The caller distinguishes invalid tokens (404) from expired ones (410).
func (p *Panel) verifyQRShare(token string, now int64) (clientID string, expired bool, ok bool) {
	parts := strings.SplitN(token, ".", 2)
	if len(parts) != 2 {
		return "", false, false
	}
	enc := base64.RawURLEncoding
	payload, err := enc.DecodeString(parts[0])
	if err != nil {
		return "", false, false
	}
	sig, err := enc.DecodeString(parts[1])
	if err != nil {
		return "", false, false
	}
	p.mu.Lock()
	secret := p.State.Settings.SessionSecret
	p.mu.Unlock()
	mac := hmac.New(sha256.New, []byte(secret+"|qr-share"))
	mac.Write([]byte("qr|" + string(payload)))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return "", false, false
	}
	ps := strings.Split(string(payload), "|")
	if len(ps) != 2 || ps[0] == "" {
		return "", false, false
	}
	exp, err := strconv.ParseInt(ps[1], 10, 64)
	if err != nil {
		return "", false, false
	}
	if now >= exp {
		return ps[0], true, true
	}
	return ps[0], false, true
}

// qrShareURL builds the public short-lived URL encoded in the QR image. It
// lives under the subscription listener (same origin as the permanent sub URL)
// so Caddy needs no extra route. The #fragment lets v2rayNG name the imported
// subscription group correctly when the QR is scanned.
func (p *Panel) qrShareURL(s Settings, clientID, group string, exp int64) string {
	return subBaseForSettings(s) + "q/" + p.signQRShare(clientID, exp) + subGroupFragment(group)
}

// handleClientQRShare issues a temporary QR URL for one active client.
// POST /api/clients/<id>/qr  {"ttl": 60}  (ttl in seconds, 10..3600)
func (p *Panel) handleClientQRShare(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	req := qrShareReq{TTL: qrShareDefaultTTL}
	if r.Body != nil {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil && err != io.EOF {
			writeErr(w, http.StatusBadRequest, "请求格式错误")
			return
		}
	}
	ttl := req.TTL
	if ttl == 0 {
		ttl = qrShareDefaultTTL
	}
	if ttl < qrShareMinTTL || ttl > qrShareMaxTTL {
		writeErr(w, http.StatusBadRequest, "二维码有效期需在 10-3600 秒之间")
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
	if st := c.Status(now); st != "active" {
		p.mu.Unlock()
		writeErr(w, http.StatusConflict, "客户端当前状态为 "+clientStatusLabel(st)+"，无法生成分享二维码")
		return
	}
	def := p.findInboundLocked(c.Inbound)
	if def == nil || !def.Enable {
		p.mu.Unlock()
		writeErr(w, http.StatusConflict, "客户端绑定的入站已禁用")
		return
	}
	exp := now + int64(ttl)
	settings := p.State.Settings
	clientID := c.ID
	group := effectiveGroupName(c, settings.DefaultGroupName)
	p.mu.Unlock()
	url := p.qrShareURL(settings, clientID, group, exp)

	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "url": url, "ttl": ttl, "expires_at": exp, "server_time": now,
	})
}

// handleQRShareRedirect resolves a temporary QR code under the subscription
// listener. Within its lifetime it redirects to the normal per-client
// subscription URL (preserving query parameters such as ?format=clash); after
// expiry it returns 410 Gone so re-scanning the old QR image stops working.
func (p *Panel) handleQRShareRedirect(w http.ResponseWriter, r *http.Request, code string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	now := time.Now().Unix()
	clientID, expired, ok := p.verifyQRShare(code, now)
	if !ok {
		http.Error(w, "分享链接无效", http.StatusNotFound)
		return
	}
	if expired {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "分享二维码已过期，请重新生成", http.StatusGone)
		return
	}

	p.mu.Lock()
	c := p.findClientLocked(clientID)
	if c == nil {
		p.mu.Unlock()
		http.Error(w, "分享链接已失效", http.StatusNotFound)
		return
	}
	status := c.Status(now)
	def := p.findInboundLocked(c.Inbound)
	if status != "active" {
		p.mu.Unlock()
		http.Error(w, "subscription "+status, http.StatusForbidden)
		return
	}
	if def == nil || !def.Enable {
		p.mu.Unlock()
		http.Error(w, "inbound disabled", http.StatusForbidden)
		return
	}
	target := subLinkForClient(p.State.Settings, c)
	p.mu.Unlock()

	if r.URL.RawQuery != "" {
		target = appendQuery(target, r.URL.RawQuery)
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusFound)
}
