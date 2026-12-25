package main

import (
	"encoding/json"
	"net/http"
	"time"
)

// handleClientResetUsage clears the client's current quota-cycle counters
// (UsedUp/UsedDown). RawUp/RawDown are preserved so Xray stats accounting
// continues from the current raw counters, and traffic history is untouched.
func (p *Panel) handleClientResetUsage(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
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
	oldStatus := c.Status(now)
	p.snapshotBefore("重置客户端流量 " + old.Name)
	c.UsedUp = 0
	c.UsedDown = 0
	c.LastResetAt = now
	newStatus := c.Status(now)
	_ = p.saveLocked()
	p.mu.Unlock()

	if oldStatus != newStatus {
		if err := p.reload("reset usage " + old.Name); err != nil {
			p.mu.Lock()
			if cur := p.findClientLocked(id); cur != nil {
				*cur = old
			}
			_ = p.saveLocked()
			p.mu.Unlock()
			writeErr(w, http.StatusInternalServerError, "重置流量后应用失败: "+err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleClientRenew extends a finite expiry by N days. Active clients extend
// from their current expiry; expired clients restart from now. Indefinite
// clients (expire_at=0) are rejected because there is nothing to extend.
func (p *Panel) handleClientRenew(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Days int `json:"days"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if req.Days < 1 || req.Days > 3650 {
		writeErr(w, http.StatusBadRequest, "续期天数需在 1-3650 之间")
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
	if c.ExpireAt == 0 {
		p.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "永久有效客户端无需续期，可在编辑中改为有限天数")
		return
	}
	old := *c
	oldStatus := c.Status(now)
	p.snapshotBefore("续期客户端 " + old.Name)
	base := old.ExpireAt
	if base < now {
		base = now
	}
	c.ExpireAt = base + int64(req.Days)*86400
	newStatus := c.Status(now)
	expireAt := c.ExpireAt
	_ = p.saveLocked()
	p.mu.Unlock()

	oldActive := oldStatus == "active"
	newActive := newStatus == "active"
	if oldActive != newActive {
		if err := p.reload("renew client " + old.Name); err != nil {
			p.mu.Lock()
			if cur := p.findClientLocked(id); cur != nil {
				*cur = old
			}
			_ = p.saveLocked()
			p.mu.Unlock()
			writeErr(w, http.StatusInternalServerError, "续期后应用失败: "+err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "expire_at": expireAt})
}

// handleClientRotate regenerates both the UUID and subscription token. This
// invalidates already-imported configs as well as the old subscription URL.
// Active clients trigger an Xray reload because the UUID inside the running
// config must change; inactive clients take effect on their next activation.
func (p *Panel) handleClientRotate(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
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
	if sub := p.findSubscriptionByClientLocked(LocalLineID, id); sub != nil {
		p.mu.Unlock()
		writeErr(w, http.StatusConflict, "客户端已关联订阅「"+sub.Name+"」，不能单独重置凭据，请在订阅中管理")
		return
	}
	old := *c
	p.snapshotBefore("重置客户端凭据 " + old.Name)
	c.ID = newUUID()
	c.Token = newSubToken()
	newID := c.ID
	active := c.Status(now) == "active"
	subURL := subLinkForClient(p.State.Settings, c)
	_ = p.saveLocked()
	p.mu.Unlock()

	if active {
		if err := p.reload("rotate credentials " + old.Name); err != nil {
			p.mu.Lock()
			if cur := p.findClientLocked(newID); cur != nil {
				*cur = old
			}
			_ = p.saveLocked()
			p.mu.Unlock()
			writeErr(w, http.StatusInternalServerError, "重置凭据后应用失败: "+err.Error())
			return
		}
	}
	if p.traffic != nil {
		p.traffic.RenameClient(old.ID, newID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": newID, "sub_url": subURL})
}
