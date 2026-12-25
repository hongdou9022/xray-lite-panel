package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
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

type createSubscriptionReq struct {
	Name        string   `json:"name"`
	GroupName   string   `json:"group_name"`
	Note        string   `json:"note"`
	Lines       []string `json:"lines"`
	ExpireDays  float64  `json:"expire_days"`
	QuotaGB     float64  `json:"quota_gb"`
	ResetPeriod string   `json:"reset_period"`
}

type updateSubscriptionReq struct {
	GroupName   *string   `json:"group_name"`
	Note        *string   `json:"note"`
	Lines       *[]string `json:"lines"`
	ExpireDays  *float64  `json:"expire_days"`
	QuotaGB     *float64  `json:"quota_gb"`
	ResetPeriod *string   `json:"reset_period"`
	ApplyLimits bool      `json:"apply_limits"`
}

// subscriptionLimits describes a batch update of the expiry / quota / reset
// settings shared by all line clients of a subscription.
type subscriptionLimits struct {
	SetExpire   bool
	ExpireDays  float64
	SetQuota    bool
	QuotaGB     float64
	SetReset    bool
	ResetPeriod string
}

func (l subscriptionLimits) any() bool { return l.SetExpire || l.SetQuota || l.SetReset }

func (l subscriptionLimits) updateReq() updateClientReq {
	var req updateClientReq
	if l.SetExpire {
		v := l.ExpireDays
		req.ExpireDays = &v
	}
	if l.SetQuota {
		v := l.QuotaGB
		req.QuotaGB = &v
	}
	if l.SetReset {
		v := strings.TrimSpace(l.ResetPeriod)
		req.ResetPeriod = &v
	}
	return req
}

// desiredLimitClient returns a copy of c with the requested limits applied and
// reports whether anything changed.
func desiredLimitClient(c *Client, lim subscriptionLimits, now int64) (*Client, bool) {
	if c == nil {
		return nil, false
	}
	next := *c
	changed := false
	if lim.SetExpire {
		exp := int64(0)
		if lim.ExpireDays > 0 {
			exp = now + int64(lim.ExpireDays*86400)
		}
		if next.ExpireAt != exp {
			next.ExpireAt = exp
			changed = true
		}
	}
	if lim.SetQuota {
		quota := int64(0)
		if lim.QuotaGB > 0 {
			quota = int64(lim.QuotaGB * float64(oneGB))
		}
		if next.QuotaBytes != quota {
			next.QuotaBytes = quota
			changed = true
		}
	}
	if lim.SetReset {
		rp := strings.TrimSpace(lim.ResetPeriod)
		if next.ResetPeriod != rp {
			next.ResetPeriod = rp
			if rp == ResetPeriodNone {
				next.LastResetAt = 0
			} else {
				next.LastResetAt = now
			}
			changed = true
		}
	}
	return &next, changed
}

// clientMatchesLimits is a read-only comparison used before sending a remote
// update command. Expiry comparisons allow a few seconds of clock/round-trip
// skew so a just-created client is not updated again immediately.
func clientMatchesLimits(c *Client, lim subscriptionLimits, now int64) bool {
	if c == nil {
		return false
	}
	if lim.SetExpire {
		if lim.ExpireDays <= 0 {
			if c.ExpireAt != 0 {
				return false
			}
		} else {
			if c.ExpireAt == 0 {
				return false
			}
			want := now + int64(lim.ExpireDays*86400)
			d := c.ExpireAt - want
			if d < 0 {
				d = -d
			}
			if d > 5 {
				return false
			}
		}
	}
	if lim.SetQuota {
		quota := int64(0)
		if lim.QuotaGB > 0 {
			quota = int64(lim.QuotaGB * float64(oneGB))
		}
		if c.QuotaBytes != quota {
			return false
		}
	}
	if lim.SetReset && c.ResetPeriod != strings.TrimSpace(lim.ResetPeriod) {
		return false
	}
	return true
}

// applySubscriptionLimits applies expiry / quota / reset settings to every
// client bound to the subscription. Local clients are updated and reloaded
// atomically; remote lines must be online when their values actually change
// and receive an update_client command.
func (p *Panel) applySubscriptionLimits(subID string, lim subscriptionLimits, now int64) error {
	if !lim.any() {
		return nil
	}
	type localChange struct {
		c    *Client
		old  Client
		next Client
	}
	type remoteTarget struct {
		lineID     string
		lineName   string
		clientID   string
		clientName string
	}
	var localChanges []localChange
	var remoteTargets []remoteTarget

	p.mu.Lock()
	sub := p.findSubscriptionLocked(subID)
	if sub == nil {
		p.mu.Unlock()
		return errors.New("订阅不存在")
	}
	group := subscriptionEffectiveGroup(sub)
	for _, ln := range sub.Lines {
		if ln == nil {
			continue
		}
		if ln.LineID == LocalLineID {
			c := p.findClientLocked(ln.ClientID)
			if c == nil {
				c = findClientByName(p.State.Clients, ln.ClientName)
			}
			if c == nil {
				continue
			}
			ln.ClientID = c.ID
			ln.ClientName = c.Name
			next, changed := desiredLimitClient(c, lim, now)
			next.SubscriptionName = sub.Name
			next.GroupName = group
			if changed || c.SubscriptionName != next.SubscriptionName || c.GroupName != next.GroupName {
				localChanges = append(localChanges, localChange{c: c, old: *c, next: *next})
			}
			continue
		}
		n := p.findNodeLocked(ln.LineID)
		if n == nil {
			p.mu.Unlock()
			return fmt.Errorf("订阅关联的线路「%s」已不存在", ln.LineID)
		}
		c := findClientByID(n.Clients, ln.ClientID)
		if c == nil {
			c = findClientByName(n.Clients, ln.ClientName)
		}
		if c == nil {
			continue
		}
		ln.ClientID = c.ID
		ln.ClientName = c.Name
		if clientMatchesLimits(c, lim, now) {
			continue
		}
		if n.Conflict {
			p.mu.Unlock()
			return fmt.Errorf("线路「%s」存在状态冲突，请先处理冲突后再修改订阅限额", n.Name)
		}
		if !nodeOnline(n, now) {
			p.mu.Unlock()
			return fmt.Errorf("线路「%s」当前离线，无法应用订阅限额，请上线后再试", n.Name)
		}
		remoteTargets = append(remoteTargets, remoteTarget{
			lineID: n.ID, lineName: n.Name, clientID: c.ID, clientName: c.Name,
		})
	}
	if len(localChanges) > 0 {
		p.snapshotBefore("修改订阅限额 " + sub.Name)
		for _, lc := range localChanges {
			*lc.c = lc.next
		}
		if err := p.saveLocked(); err != nil {
			for _, lc := range localChanges {
				*lc.c = lc.old
			}
			p.mu.Unlock()
			return errors.New("保存订阅限额失败")
		}
	}
	p.mu.Unlock()

	if len(localChanges) > 0 {
		if err := p.reload("update subscription limits " + sub.Name); err != nil {
			p.mu.Lock()
			for _, lc := range localChanges {
				*lc.c = lc.old
			}
			_ = p.saveLocked()
			p.mu.Unlock()
			return fmt.Errorf("应用本地客户端限额失败（已回滚）: %w", err)
		}
	}
	var errs []string
	payload := lim.updateReq()
	for _, rt := range remoteTargets {
		res, timedOut, err := p.runNodeCommand(rt.lineID, cmdUpdateClient, clientUpdatePayload{
			ClientID: rt.clientID, Update: payload,
		}, 8*time.Second)
		if err != nil {
			errs = append(errs, rt.lineName+"："+err.Error())
			continue
		}
		if timedOut {
			// The command stays queued and will run when the node polls.
			continue
		}
		if !res.OK {
			errs = append(errs, rt.lineName+"："+res.Error)
		}
	}
	if len(errs) > 0 {
		return errors.New("部分线路更新订阅限额失败：" + strings.Join(errs, "；"))
	}
	return nil
}

func validSubscriptionName(s string) bool {
	return validClientName(s)
}

func (p *Panel) firstEnabledInboundLocked(inbounds []*InboundDef) *InboundDef {
	for _, in := range inbounds {
		if in != nil && in.Enable && (in.Protocol == "vless" || in.Protocol == "vmess") {
			return in
		}
	}
	return nil
}

func (p *Panel) localSubscriptionForClient(c *Client) *Subscription {
	if p == nil || c == nil || p.State == nil || p.State.Federation == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.findSubscriptionByClientLocked(LocalLineID, c.ID)
}

// validateSubscriptionLinesLocked checks all selected lines without mutating
// state. It returns an error suitable for showing to the administrator.
func (p *Panel) validateSubscriptionLinesLocked(subName string, lineIDs []string, now int64) error {
	for _, lineID := range lineIDs {
		if lineID == LocalLineID {
			if c := findClientByName(p.State.Clients, subName); c != nil {
				if other := p.findSubscriptionByClientLocked(LocalLineID, c.ID); other != nil {
					return fmt.Errorf("本机线路已存在同名客户端 %s，且已关联订阅「%s」", subName, other.Name)
				}
			} else if p.firstEnabledInboundLocked(p.State.Inbounds) == nil {
				return errors.New("本机线路没有可用的启用入站")
			}
			continue
		}
		n := p.findNodeLocked(lineID)
		if n == nil {
			return errors.New("所选线路不存在")
		}
		if n.Conflict {
			return fmt.Errorf("线路「%s」存在状态冲突，请先处理冲突", n.Name)
		}
		if !nodeOnline(n, now) {
			return fmt.Errorf("线路「%s」当前离线，请等待上线后再操作", n.Name)
		}
		if c := findClientByName(n.Clients, subName); c != nil {
			if other := p.findSubscriptionByClientLocked(n.ID, c.ID); other != nil {
				return fmt.Errorf("线路「%s」已存在同名客户端 %s，且已关联订阅「%s」", n.Name, subName, other.Name)
			}
		} else if p.firstEnabledInboundLocked(n.Inbounds) == nil {
			return fmt.Errorf("线路「%s」没有可用的启用入站", n.Name)
		}
	}
	return nil
}

func normalizeLineIDs(lines []string) ([]string, error) {
	seen := map[string]bool{}
	out := make([]string, 0, len(lines))
	for _, raw := range lines {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	if len(out) == 0 {
		return nil, errors.New("至少选择一条线路")
	}
	return out, nil
}

// addLineToSubscriptionLocked binds an existing same-name client or creates one.
// It is called without holding p.mu. resp describes the new client if created.
func (p *Panel) addLineToSubscription(subID, lineID string, expireDays, quotaGB float64, resetPeriod string, now int64) (*Client, error) {
	p.mu.Lock()
	sub := p.findSubscriptionLocked(subID)
	if sub == nil {
		p.mu.Unlock()
		return nil, errors.New("订阅不存在")
	}
	if subscriptionLineForClient(sub, lineID, "") != nil {
		p.mu.Unlock()
		return nil, errors.New("线路已在订阅中")
	}
	// Already bound this exact line?
	for _, ln := range sub.Lines {
		if ln != nil && ln.LineID == lineID {
			p.mu.Unlock()
			return nil, errors.New("线路已在订阅中")
		}
	}
	subName := sub.Name
	groupName := subscriptionEffectiveGroup(sub)

	if lineID == LocalLineID {
		if existing := findClientByName(p.State.Clients, subName); existing != nil {
			if other := p.findSubscriptionByClientLocked(LocalLineID, existing.ID); other != nil && other.ID != sub.ID {
				p.mu.Unlock()
				return nil, fmt.Errorf("本机已存在同名客户端且关联订阅「%s」", other.Name)
			}
			existing.SubscriptionName = subName
			existing.GroupName = groupName
			sub.Lines = append(sub.Lines, &SubscriptionLine{LineID: LocalLineID, ClientID: existing.ID, ClientName: existing.Name})
			sub.UpdatedAt = now
			_ = p.saveLocked()
			cp := cloneClient(existing)
			p.mu.Unlock()
			return cp, nil
		}
		def := p.firstEnabledInboundLocked(p.State.Inbounds)
		if def == nil {
			p.mu.Unlock()
			return nil, errors.New("本机没有可用的启用入站")
		}
		c := &Client{
			ID: newUUID(), Name: subName, Inbound: def.Key, Token: newSubToken(), Enable: true,
			ResetPeriod: resetPeriod, GroupName: groupName, SubscriptionName: subName,
			SortOrder: p.nextClientOrderLocked(), CreatedAt: now,
		}
		if resetPeriod != ResetPeriodNone {
			c.LastResetAt = now
		}
		if expireDays > 0 {
			c.ExpireAt = now + int64(expireDays*86400)
		}
		if quotaGB > 0 {
			c.QuotaBytes = int64(quotaGB * float64(oneGB))
		}
		p.snapshotBefore("创建订阅 " + subName)
		p.State.Clients = append(p.State.Clients, c)
		sub.Lines = append(sub.Lines, &SubscriptionLine{LineID: LocalLineID, ClientID: c.ID, ClientName: c.Name})
		sub.UpdatedAt = now
		if err := p.saveLocked(); err != nil {
			p.State.Clients = p.State.Clients[:len(p.State.Clients)-1]
			sub.Lines = sub.Lines[:len(sub.Lines)-1]
			p.mu.Unlock()
			return nil, err
		}
		cp := cloneClient(c)
		p.mu.Unlock()
		if err := p.reload("create subscription client " + subName); err != nil {
			p.mu.Lock()
			p.removeLocalClientByIDLocked(c.ID)
			if cur := p.findSubscriptionLocked(subID); cur != nil {
				cur.Lines = removeLineFromList(cur.Lines, lineID)
			}
			_ = p.saveLocked()
			p.mu.Unlock()
			return nil, fmt.Errorf("生成 Xray 配置失败: %w", err)
		}
		return cp, nil
	}

	n := p.findNodeLocked(lineID)
	if n == nil {
		p.mu.Unlock()
		return nil, errors.New("线路不存在")
	}
	if n.Conflict || !nodeOnline(n, now) {
		p.mu.Unlock()
		return nil, fmt.Errorf("线路「%s」当前离线或存在冲突", n.Name)
	}
	if existing := findClientByName(n.Clients, subName); existing != nil {
		if other := p.findSubscriptionByClientLocked(n.ID, existing.ID); other != nil && other.ID != sub.ID {
			p.mu.Unlock()
			return nil, fmt.Errorf("线路「%s」的同名客户端已关联订阅「%s」", n.Name, other.Name)
		}
		existing.SubscriptionName = subName
		existing.GroupName = groupName
		sub.Lines = append(sub.Lines, &SubscriptionLine{LineID: n.ID, ClientID: existing.ID, ClientName: existing.Name})
		sub.UpdatedAt = now
		if _, err := p.enqueueCommandLocked(n, cmdSetClientSubscription, clientSubscriptionPayload{ClientID: existing.ID, SubscriptionName: subName, GroupName: groupName}); err != nil {
			p.mu.Unlock()
			return nil, err
		}
		_ = p.saveLocked()
		cp := cloneClient(existing)
		p.mu.Unlock()
		return cp, nil
	}
	def := p.firstEnabledInboundLocked(n.Inbounds)
	if def == nil {
		p.mu.Unlock()
		return nil, fmt.Errorf("线路「%s」没有可用的启用入站", n.Name)
	}
	nID := n.ID
	p.mu.Unlock()

	res, timedOut, err := p.runNodeCommand(nID, cmdCreateClient, clientCreatePayload{
		Name: subName, Inbound: def.Key, ExpireDays: expireDays, QuotaGB: quotaGB,
		ResetPeriod: resetPeriod, GroupName: groupName, SubscriptionName: subName,
	}, 10*time.Second)
	if err != nil {
		return nil, err
	}
	if timedOut {
		return nil, fmt.Errorf("线路「%s」响应超时，客户端创建命令已排队", def.Name)
	}
	if !res.OK {
		return nil, fmt.Errorf("线路「%s」创建客户端失败: %s", def.Name, res.Error)
	}
	p.mu.Lock()
	sub = p.findSubscriptionLocked(subID)
	if sub == nil {
		p.mu.Unlock()
		return nil, errors.New("订阅已被删除")
	}
	n = p.findNodeLocked(nID)
	if n == nil {
		p.mu.Unlock()
		return nil, errors.New("节点已被删除")
	}
	created := findClientByName(n.Clients, subName)
	if created == nil {
		p.mu.Unlock()
		return nil, errors.New("从端已执行但主控未收到新客户端状态，请刷新后重试")
	}
	for _, ln := range sub.Lines {
		if ln != nil && ln.LineID == nID {
			created.SubscriptionName = subName
			created.GroupName = groupName
			cp := cloneClient(created)
			p.mu.Unlock()
			return cp, nil
		}
	}
	created.SubscriptionName = subName
	created.GroupName = groupName
	sub.Lines = append(sub.Lines, &SubscriptionLine{LineID: nID, ClientID: created.ID, ClientName: created.Name})
	sub.UpdatedAt = now
	_ = p.saveLocked()
	cp := cloneClient(created)
	p.mu.Unlock()
	return cp, nil
}

func removeLineFromList(lines []*SubscriptionLine, lineID string) []*SubscriptionLine {
	out := make([]*SubscriptionLine, 0, len(lines))
	for _, ln := range lines {
		if ln != nil && ln.LineID != lineID {
			out = append(out, ln)
		}
	}
	return out
}

func (p *Panel) removeLocalClientByIDLocked(id string) *Client {
	for i, c := range p.State.Clients {
		if c != nil && c.ID == id {
			p.State.Clients = append(p.State.Clients[:i], p.State.Clients[i+1:]...)
			return c
		}
	}
	return nil
}

// removeLineFromSubscription deletes the line binding and its associated client
// on that line. For remote nodes that are offline, cleanup is queued in
// PendingDeletes and retried when the node reconnects.
func (p *Panel) removeLineFromSubscription(subID, lineID string, now int64) (localRemoved bool, err error) {
	p.mu.Lock()
	sub := p.findSubscriptionLocked(subID)
	if sub == nil {
		p.mu.Unlock()
		return false, errors.New("订阅不存在")
	}
	var target *SubscriptionLine
	for _, ln := range sub.Lines {
		if ln != nil && ln.LineID == lineID {
			target = ln
			break
		}
	}
	if target == nil {
		p.mu.Unlock()
		return false, errors.New("线路不在订阅中")
	}
	sub.Lines = removeLineFromList(sub.Lines, lineID)
	sub.UpdatedAt = now
	if lineID == LocalLineID {
		c := p.findClientLocked(target.ClientID)
		if c == nil {
			c = findClientByName(p.State.Clients, target.ClientName)
		}
		if c != nil {
			p.snapshotBefore("从订阅移除线路客户端 " + c.Name)
			p.removeLocalClientByIDLocked(c.ID)
			localRemoved = true
		}
		_ = p.saveLocked()
		p.mu.Unlock()
		return localRemoved, nil
	}
	n := p.findNodeLocked(lineID)
	if n != nil {
		// Clear display metadata on cached client; it will be deleted shortly.
		if c := findClientByID(n.Clients, target.ClientID); c != nil {
			c.SubscriptionName = ""
		} else if c := findClientByName(n.Clients, target.ClientName); c != nil {
			c.SubscriptionName = ""
		}
		payload := clientDeletePayload{ClientID: target.ClientID, ClientName: target.ClientName}
		if p.firstEnabledInboundLocked(n.Inbounds) != nil && nodeOnline(n, now) && !n.Conflict && !p.hasPendingDeleteCommandLocked(n.ID, target.ClientID, target.ClientName) {
			if _, err := p.enqueueCommandLocked(n, cmdDeleteClient, payload); err != nil {
				p.mu.Unlock()
				return false, err
			}
		} else {
			p.addPendingDeleteLocked(n, target.ClientID, target.ClientName, now)
		}
		_ = p.saveLocked()
	}
	p.mu.Unlock()
	return false, nil
}

func (p *Panel) addPendingDeleteLocked(n *Node, clientID, clientName string, now int64) {
	if n == nil {
		return
	}
	for _, pd := range n.PendingDeletes {
		if pd == nil {
			continue
		}
		if (clientID != "" && pd.ClientID == clientID) || (clientName != "" && pd.ClientName == clientName) {
			return
		}
	}
	n.PendingDeletes = append(n.PendingDeletes, &PendingClientDelete{ClientID: clientID, ClientName: clientName, CreatedAt: now})
}

func (p *Panel) rollbackSubscription(subID string, now int64) {
	p.mu.Lock()
	sub := p.findSubscriptionLocked(subID)
	if sub == nil {
		p.mu.Unlock()
		return
	}
	lineIDs := make([]string, 0, len(sub.Lines))
	for _, ln := range sub.Lines {
		if ln != nil {
			lineIDs = append(lineIDs, ln.LineID)
		}
	}
	p.mu.Unlock()
	localRemoved := false
	for _, lineID := range lineIDs {
		removed, err := p.removeLineFromSubscription(subID, lineID, now)
		if err == nil && removed {
			localRemoved = true
		}
	}
	p.mu.Lock()
	f := ensureFederation(p.State)
	for i, s := range f.Subscriptions {
		if s != nil && s.ID == subID {
			f.Subscriptions = append(f.Subscriptions[:i], f.Subscriptions[i+1:]...)
			break
		}
	}
	_ = p.saveLocked()
	p.mu.Unlock()
	if localRemoved {
		_ = p.reload("rollback subscription")
	}
}

func (p *Panel) nextSubscriptionOrderLocked() int64 {
	var max int64
	if p.State.Federation != nil {
		for _, sub := range p.State.Federation.Subscriptions {
			if sub != nil && sub.SortOrder > max {
				max = sub.SortOrder
			}
		}
	}
	return max + 1
}

func (p *Panel) handleSubscriptions(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		now := p.now().Unix()
		p.mu.Lock()
		var subs []*Subscription
		if p.State.Federation != nil {
			for _, sub := range p.State.Federation.Subscriptions {
				if sub != nil {
					subs = append(subs, sub)
				}
			}
		}
		sort.SliceStable(subs, func(i, j int) bool {
			if subs[i].SortOrder != subs[j].SortOrder {
				return subs[i].SortOrder < subs[j].SortOrder
			}
			return subs[i].CreatedAt < subs[j].CreatedAt
		})
		views := make([]map[string]any, 0, len(subs))
		for _, sub := range subs {
			views = append(views, p.subscriptionViewLocked(sub, now))
		}
		p.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"subscriptions": views, "server_time": now})
	case http.MethodPost:
		p.handleSubscriptionCreate(w, r)
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (p *Panel) handleSubscriptionsReorder(w http.ResponseWriter, r *http.Request) {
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
		writeErr(w, http.StatusBadRequest, "当前没有可排序的订阅")
		return
	}
	subsByID := map[string]*Subscription{}
	subCount := 0
	for _, sub := range f.Subscriptions {
		if sub != nil {
			subsByID[sub.ID] = sub
			subCount++
		}
	}
	if len(req.IDs) != subCount {
		p.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "排序列表与当前订阅不一致，请刷新后重试")
		return
	}
	seen := map[string]bool{}
	for _, id := range req.IDs {
		if seen[id] || subsByID[id] == nil {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "排序列表与当前订阅不一致，请刷新后重试")
			return
		}
		seen[id] = true
	}
	prev := make(map[string]int64, len(subsByID))
	for id, sub := range subsByID {
		prev[id] = sub.SortOrder
	}
	for i, id := range req.IDs {
		subsByID[id].SortOrder = int64(i + 1)
	}
	if err := p.saveLocked(); err != nil {
		for id, order := range prev {
			if sub := subsByID[id]; sub != nil {
				sub.SortOrder = order
			}
		}
		p.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "保存订阅排序失败")
		return
	}
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *Panel) handleSubscriptionCreate(w http.ResponseWriter, r *http.Request) {
	var req createSubscriptionReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	name := strings.TrimSpace(req.Name)
	if !validSubscriptionName(name) {
		writeErr(w, http.StatusBadRequest, "订阅名称只能包含中英文、数字、下划线、点、连字符，最长 32 个字符")
		return
	}
	group := strings.TrimSpace(req.GroupName)
	if !validGroupName(group) {
		writeErr(w, http.StatusBadRequest, "分组名最长 40 字符，不能包含控制字符")
		return
	}
	note := strings.TrimSpace(req.Note)
	if len(note) > 200 {
		writeErr(w, http.StatusBadRequest, "备注最长 200 字符")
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
	lineIDs, err := normalizeLineIDs(req.Lines)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	p.fedOpMu.Lock()
	defer p.fedOpMu.Unlock()
	now := p.now().Unix()

	p.mu.Lock()
	if p.State.Federation != nil {
		for _, s := range p.State.Federation.Subscriptions {
			if s != nil && s.Name == name {
				p.mu.Unlock()
				writeErr(w, http.StatusBadRequest, "订阅名称已存在")
				return
			}
		}
	}
	if err := p.validateSubscriptionLinesLocked(name, lineIDs, now); err != nil {
		p.mu.Unlock()
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	f := ensureFederation(p.State)
	sub := &Subscription{
		ID: "sub-" + randomHex(6), Name: name, Token: newSubToken(),
		GroupName: group, Note: note, CreatedAt: now, UpdatedAt: now,
		SortOrder: p.nextSubscriptionOrderLocked(),
	}
	f.Subscriptions = append(f.Subscriptions, sub)
	if err := p.saveLocked(); err != nil {
		f.Subscriptions = f.Subscriptions[:len(f.Subscriptions)-1]
		p.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "保存订阅失败")
		return
	}
	subID := sub.ID
	p.mu.Unlock()

	for _, lineID := range lineIDs {
		if _, err := p.addLineToSubscription(subID, lineID, req.ExpireDays, req.QuotaGB, resetPeriod, now); err != nil {
			p.rollbackSubscription(subID, now)
			writeErr(w, http.StatusBadGateway, "添加线路失败: "+err.Error())
			return
		}
	}
	// Newly created clients already carry these values; existing same-name
	// clients that were bound also get the subscription's uniform limits.
	if err := p.applySubscriptionLimits(subID, subscriptionLimits{
		SetExpire: true, ExpireDays: req.ExpireDays,
		SetQuota: true, QuotaGB: req.QuotaGB,
		SetReset: true, ResetPeriod: resetPeriod,
	}, p.now().Unix()); err != nil {
		p.rollbackSubscription(subID, now)
		writeErr(w, http.StatusBadGateway, "应用订阅限额失败: "+err.Error())
		return
	}
	now = p.now().Unix()
	p.mu.Lock()
	sub = p.findSubscriptionLocked(subID)
	var view map[string]any
	if sub != nil {
		view = p.subscriptionViewLocked(sub, now)
	}
	p.mu.Unlock()
	if view == nil {
		writeErr(w, http.StatusInternalServerError, "订阅创建后丢失")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "subscription": view})
}

func (p *Panel) handleSubscriptionItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/subscriptions/")
	parts := strings.SplitN(rest, "/", 2)
	id := parts[0]
	action := ""
	if len(parts) == 2 {
		action = parts[1]
	}
	switch action {
	case "update":
		p.handleSubscriptionUpdate(w, r, id)
	case "delete":
		p.handleSubscriptionDelete(w, r, id)
	case "qr":
		p.handleSubscriptionQRShare(w, r, id)
	case "rotate":
		p.handleSubscriptionRotate(w, r, id)
	default:
		writeErr(w, http.StatusNotFound, "unknown action")
	}
}

func (p *Panel) handleSubscriptionUpdate(w http.ResponseWriter, r *http.Request, id string) {
	var req updateSubscriptionReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if req.ExpireDays != nil && (*req.ExpireDays < 0 || *req.ExpireDays > 36500) {
		writeErr(w, http.StatusBadRequest, "有效期天数无效")
		return
	}
	if req.QuotaGB != nil && (*req.QuotaGB < 0 || *req.QuotaGB > 1e7) {
		writeErr(w, http.StatusBadRequest, "流量上限无效")
		return
	}
	resetPeriod := ""
	if req.ResetPeriod != nil {
		resetPeriod = strings.TrimSpace(*req.ResetPeriod)
		if !validResetPeriod(resetPeriod) {
			writeErr(w, http.StatusBadRequest, "流量重置周期无效")
			return
		}
	}
	addExpireDays := 0.0
	if req.ExpireDays != nil {
		addExpireDays = *req.ExpireDays
	}
	addQuotaGB := 0.0
	if req.QuotaGB != nil {
		addQuotaGB = *req.QuotaGB
	}

	p.fedOpMu.Lock()
	defer p.fedOpMu.Unlock()
	now := p.now().Unix()

	p.mu.Lock()
	sub := p.findSubscriptionLocked(id)
	if sub == nil {
		p.mu.Unlock()
		writeErr(w, http.StatusNotFound, "订阅不存在")
		return
	}
	if req.GroupName != nil {
		g := strings.TrimSpace(*req.GroupName)
		if !validGroupName(g) {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "分组名无效")
			return
		}
	}
	if req.Note != nil && len(strings.TrimSpace(*req.Note)) > 200 {
		p.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "备注最长 200 字符")
		return
	}
	oldLineIDs := map[string]bool{}
	for _, ln := range sub.Lines {
		if ln != nil {
			oldLineIDs[ln.LineID] = true
		}
	}
	var newLineIDs []string
	if req.Lines != nil {
		ids, err := normalizeLineIDs(*req.Lines)
		if err != nil {
			p.mu.Unlock()
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		newLineIDs = ids
		newSet := map[string]bool{}
		for _, lid := range ids {
			newSet[lid] = true
			if !oldLineIDs[lid] {
				// Preflight only newly added lines against their target line.
				if err := p.validateSubscriptionLinesLocked(sub.Name, []string{lid}, now); err != nil {
					p.mu.Unlock()
					writeErr(w, http.StatusConflict, err.Error())
					return
				}
			}
		}
		for _, lid := range newLineIDs {
			_ = lid
		}
		// ensure old lines other than removed still exist? removal handles.
		_ = newSet
	}
	p.mu.Unlock()

	// Apply removals first.
	if req.Lines != nil {
		want := map[string]bool{}
		for _, lid := range newLineIDs {
			want[lid] = true
		}
		removeIDs := make([]string, 0)
		for lid := range oldLineIDs {
			if !want[lid] {
				removeIDs = append(removeIDs, lid)
			}
		}
		localRemoved := false
		for _, lid := range removeIDs {
			removed, err := p.removeLineFromSubscription(id, lid, now)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			if removed {
				localRemoved = true
			}
		}
		if localRemoved {
			_ = p.reload("update subscription")
		}
		// Add new lines.
		for _, lid := range newLineIDs {
			if oldLineIDs[lid] {
				continue
			}
			if _, err := p.addLineToSubscription(id, lid, addExpireDays, addQuotaGB, resetPeriod, p.now().Unix()); err != nil {
				// Remove any lines newly added in this request, keep previous ones.
				for _, added := range newLineIDs {
					if !oldLineIDs[added] {
						_, _ = p.removeLineFromSubscription(id, added, p.now().Unix())
					}
				}
				_ = p.reload("rollback subscription update")
				writeErr(w, http.StatusBadGateway, "添加线路失败: "+err.Error())
				return
			}
		}
	}

	if req.ApplyLimits {
		lim := subscriptionLimits{
			SetExpire: req.ExpireDays != nil, ExpireDays: addExpireDays,
			SetQuota: req.QuotaGB != nil, QuotaGB: addQuotaGB,
			SetReset: req.ResetPeriod != nil, ResetPeriod: resetPeriod,
		}
		if err := p.applySubscriptionLimits(id, lim, p.now().Unix()); err != nil {
			writeErr(w, http.StatusBadGateway, "应用订阅限额失败: "+err.Error())
			return
		}
	}

	p.mu.Lock()
	sub = p.findSubscriptionLocked(id)
	if sub != nil {
		if req.GroupName != nil {
			sub.GroupName = strings.TrimSpace(*req.GroupName)
		}
		if req.Note != nil {
			sub.Note = strings.TrimSpace(*req.Note)
		}
		sub.UpdatedAt = p.now().Unix()
		if req.GroupName != nil {
			p.syncSubscriptionGroupLocked(sub)
		}
		_ = p.saveLocked()
	}
	now = p.now().Unix()
	var view map[string]any
	if sub != nil {
		view = p.subscriptionViewLocked(sub, now)
	}
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "subscription": view})
}

// handleSubscriptionRotate replaces the aggregate subscription token and
// regenerates the UUID + token of every bound client on every line. Old
// subscription links and all imported client configs stop working. Remote
// lines must be online (and not in conflict) so the UUID change is applied
// immediately; offline preflight fails before any token is rotated.
func (p *Panel) handleSubscriptionRotate(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p.fedOpMu.Lock()
	defer p.fedOpMu.Unlock()
	now := p.now().Unix()

	type remoteTarget struct {
		lineID     string
		lineName   string
		clientID   string
		clientName string
	}
	var remote []remoteTarget
	var localOld *Client
	var localLine *SubscriptionLine
	localNewID := ""

	p.mu.Lock()
	sub := p.findSubscriptionLocked(id)
	if sub == nil {
		p.mu.Unlock()
		writeErr(w, http.StatusNotFound, "订阅不存在")
		return
	}
	for _, ln := range sub.Lines {
		if ln == nil {
			continue
		}
		if ln.LineID == LocalLineID {
			c := p.findClientLocked(ln.ClientID)
			if c == nil {
				c = findClientByName(p.State.Clients, ln.ClientName)
			}
			if c == nil {
				p.mu.Unlock()
				writeErr(w, http.StatusConflict, "本机线路的关联客户端已不存在，无法重置")
				return
			}
			localLine = ln
			continue
		}
		n := p.findNodeLocked(ln.LineID)
		if n == nil {
			p.mu.Unlock()
			writeErr(w, http.StatusConflict, "订阅关联的线路「"+ln.LineID+"」已不存在")
			return
		}
		if n.Conflict {
			p.mu.Unlock()
			writeErr(w, http.StatusConflict, "线路「"+n.Name+"」存在状态冲突，请先处理冲突后再重置")
			return
		}
		if !nodeOnline(n, now) {
			p.mu.Unlock()
			writeErr(w, http.StatusConflict, "线路「"+n.Name+"」当前离线，无法立即重置其客户端 UUID，请等待上线后再试")
			return
		}
		c := findClientByID(n.Clients, ln.ClientID)
		if c == nil {
			c = findClientByName(n.Clients, ln.ClientName)
		}
		if c == nil {
			p.mu.Unlock()
			writeErr(w, http.StatusConflict, "线路「"+n.Name+"」的关联客户端已不存在，无法重置")
			return
		}
		remote = append(remote, remoteTarget{lineID: n.ID, lineName: n.Name, clientID: c.ID, clientName: c.Name})
	}

	oldToken := sub.Token
	p.snapshotBefore("重置订阅凭据 " + sub.Name)
	sub.Token = newSubToken()
	sub.UpdatedAt = now
	localActive := false
	if localLine != nil {
		c := p.findClientLocked(localLine.ClientID)
		if c == nil {
			c = findClientByName(p.State.Clients, localLine.ClientName)
		}
		old := *c
		localOld = &old
		c.ID = newUUID()
		c.Token = newSubToken()
		localNewID = c.ID
		localActive = c.Status(now) == "active"
		localLine.ClientID = c.ID
		localLine.ClientName = c.Name
	}
	if err := p.saveLocked(); err != nil {
		if localOld != nil {
			if cur := p.findClientLocked(localNewID); cur != nil {
				*cur = *localOld
			}
			localLine.ClientID = localOld.ID
			localLine.ClientName = localOld.Name
		}
		sub.Token = oldToken
		p.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "保存重置结果失败")
		return
	}
	p.mu.Unlock()

	if localOld != nil && localActive {
		if err := p.reload("rotate subscription credentials " + localOld.Name); err != nil {
			p.mu.Lock()
			if cur := p.findClientLocked(localNewID); cur != nil {
				*cur = *localOld
			}
			if cur := p.findSubscriptionLocked(id); cur != nil {
				cur.Token = oldToken
				if localLine != nil {
					localLine.ClientID = localOld.ID
					localLine.ClientName = localOld.Name
				}
			}
			_ = p.saveLocked()
			p.mu.Unlock()
			writeErr(w, http.StatusInternalServerError, "重置后应用 Xray 配置失败: "+err.Error())
			return
		}
	}
	if localOld != nil && p.traffic != nil {
		p.traffic.RenameClient(localOld.ID, localNewID)
	}

	var errs []string
	pending := false
	for _, rt := range remote {
		res, timedOut, err := p.runNodeCommand(rt.lineID, "client_action", map[string]any{
			"client_id": rt.clientID, "action": "rotate",
		}, 12*time.Second)
		if err != nil {
			errs = append(errs, rt.lineName+"："+err.Error())
			continue
		}
		if timedOut {
			pending = true
			continue
		}
		if !res.OK {
			errs = append(errs, rt.lineName+"："+res.Error)
		}
	}

	now = p.now().Unix()
	p.mu.Lock()
	sub = p.findSubscriptionLocked(id)
	var view map[string]any
	if sub != nil {
		view = p.subscriptionViewLocked(sub, now)
	}
	p.mu.Unlock()
	if len(errs) > 0 {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error": "部分线路重置失败：" + strings.Join(errs, "；"), "subscription": view,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "subscription": view, "pending": pending})
}

func (p *Panel) handleSubscriptionDelete(w http.ResponseWriter, r *http.Request, id string) {
	p.fedOpMu.Lock()
	defer p.fedOpMu.Unlock()
	now := p.now().Unix()

	p.mu.Lock()
	f := ensureFederation(p.State)
	var sub *Subscription
	for _, s := range f.Subscriptions {
		if s != nil && s.ID == id {
			sub = s
			break
		}
	}
	if sub == nil {
		p.mu.Unlock()
		writeErr(w, http.StatusNotFound, "订阅不存在")
		return
	}
	// Remove the subscription immediately so its URL stops working even if a
	// remote cleanup has to wait for an offline node.
	lineIDs := make([]string, 0, len(sub.Lines))
	for _, ln := range sub.Lines {
		if ln != nil {
			lineIDs = append(lineIDs, ln.LineID)
		}
	}
	subName := sub.Name
	p.mu.Unlock()

	// Remove each line's client while the subscription record still exists so
	// removeLineFromSubscription can resolve the binding. Remote deletes are
	// queued or recorded as pending cleanup for offline nodes.
	localRemoved := false
	for _, lineID := range lineIDs {
		removed, err := p.removeLineFromSubscription(id, lineID, now)
		if err == nil && removed {
			localRemoved = true
		}
	}
	if localRemoved {
		_ = p.reload("delete subscription")
	}
	// Remove the subscription record last so its URL stops working as soon as
	// this request completes.
	p.mu.Lock()
	f = ensureFederation(p.State)
	for i, s := range f.Subscriptions {
		if s != nil && s.ID == id {
			f.Subscriptions = append(f.Subscriptions[:i], f.Subscriptions[i+1:]...)
			break
		}
	}
	for _, n := range f.Nodes {
		if n == nil {
			continue
		}
		for _, c := range n.Clients {
			if c != nil && c.SubscriptionName == subName {
				if p.findSubscriptionByClientLocked(n.ID, c.ID) == nil {
					c.SubscriptionName = ""
				}
			}
		}
	}
	_ = p.saveLocked()
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- subscription view / links / aggregation ------------------------------

func subscriptionEffectiveGroup(sub *Subscription) string {
	if sub == nil {
		return ""
	}
	if g := strings.TrimSpace(sub.GroupName); g != "" {
		return g
	}
	return sub.Name
}

// syncSubscriptionGroupLocked makes every bound client inherit the
// subscription's effective group name. Local clients are updated immediately;
// remote clients get a persistent command so the node's Xray-side state hash
// stays in sync with the master.
func (p *Panel) syncSubscriptionGroupLocked(sub *Subscription) {
	if sub == nil {
		return
	}
	group := subscriptionEffectiveGroup(sub)
	for _, ln := range sub.Lines {
		if ln == nil {
			continue
		}
		if ln.LineID == LocalLineID {
			c := p.findClientLocked(ln.ClientID)
			if c == nil {
				c = findClientByName(p.State.Clients, ln.ClientName)
			}
			if c != nil {
				c.SubscriptionName = sub.Name
				c.GroupName = group
			}
			continue
		}
		n := p.findNodeLocked(ln.LineID)
		if n == nil {
			continue
		}
		c := findClientByID(n.Clients, ln.ClientID)
		if c == nil {
			c = findClientByName(n.Clients, ln.ClientName)
		}
		if c == nil {
			continue
		}
		c.SubscriptionName = sub.Name
		c.GroupName = group
		_, _ = p.enqueueCommandLocked(n, cmdSetClientSubscription, clientSubscriptionPayload{
			ClientID: c.ID, SubscriptionName: sub.Name, GroupName: group,
		})
	}
}

func subscriptionLink(s Settings, sub *Subscription, suffix string) string {
	u := subBaseForSettings(s) + "s/" + sub.Token
	if suffix != "" {
		u += suffix
	}
	if frag := subGroupFragment(subscriptionEffectiveGroup(sub)); frag != "" {
		u = appendQuery(u, "remarks="+strings.TrimPrefix(frag, "#")) + frag
	}
	return u
}

func (p *Panel) subscriptionViewLocked(sub *Subscription, now int64) map[string]any {
	lines := make([]map[string]any, 0, len(sub.Lines))
	active := 0
	for _, ln := range sub.Lines {
		if ln == nil {
			continue
		}
		row := map[string]any{
			"line_id": ln.LineID, "client_id": ln.ClientID, "client_name": ln.ClientName,
		}
		if ln.LineID == LocalLineID {
			row["line_name"] = p.effectiveLineNameLocked()
			row["line_type"] = "local"
			row["node_host"] = nodeHostForSettings(p.State.Settings)
			c := p.findClientLocked(ln.ClientID)
			if c == nil {
				c = findClientByName(p.State.Clients, ln.ClientName)
			}
			if c == nil {
				row["missing"] = true
			} else {
				row["client_id"] = c.ID
				row["client_name"] = c.Name
				row["status"] = c.Status(now)
				row["enable"] = c.Enable
				row["expire_at"] = c.ExpireAt
				row["quota_bytes"] = c.QuotaBytes
				row["used_up"] = c.UsedUp
				row["used_down"] = c.UsedDown
				row["alias"] = row["line_name"]
				row["reset_period"] = c.ResetPeriod
				if c.Status(now) == "active" && func() bool {
					in := p.findInboundLocked(c.Inbound)
					return in != nil && in.Enable
				}() {
					active++
				}
			}
			lines = append(lines, row)
			continue
		}
		n := p.findNodeLocked(ln.LineID)
		if n == nil {
			row["line_name"] = "已删除节点"
			row["line_type"] = "node"
			row["missing"] = true
			lines = append(lines, row)
			continue
		}
		row["line_name"] = n.Name
		row["line_type"] = "node"
		row["node_host"] = n.NodeHostEffective
		if row["node_host"] == "" {
			row["node_host"] = n.NodeHost
		}
		row["node_status"] = nodeStatusLabel(n, now)
		c := findClientByID(n.Clients, ln.ClientID)
		if c == nil {
			c = findClientByName(n.Clients, ln.ClientName)
		}
		if c == nil {
			row["missing"] = true
		} else {
			row["client_id"] = c.ID
			row["client_name"] = c.Name
			row["status"] = c.Status(now)
			row["enable"] = c.Enable
			row["expire_at"] = c.ExpireAt
			row["quota_bytes"] = c.QuotaBytes
			row["used_up"] = c.UsedUp
			row["used_down"] = c.UsedDown
			row["alias"] = row["line_name"]
			row["reset_period"] = c.ResetPeriod
			if c.Status(now) == "active" && func() bool {
				in := inboundByKeyIn(n.Inbounds, c.Inbound)
				return in != nil && in.Enable
			}() {
				active++
			}
		}
		lines = append(lines, row)
	}
	base := subscriptionLink(p.State.Settings, sub, "")
	return map[string]any{
		"id": sub.ID, "name": sub.Name, "token": sub.Token,
		"group_name": sub.GroupName, "group_effective": subscriptionEffectiveGroup(sub),
		"note": sub.Note, "created_at": sub.CreatedAt, "updated_at": sub.UpdatedAt,
		"sort_order": sub.SortOrder,
		"lines": lines, "active_count": active,
		"sub_url": base, "sub_url_clash": appendQuery(base, "format=clash"),
		"sub_url_json": appendQuery(base, "format=json"),
	}
}

type proxyNode struct {
	client  *Client
	inbound *InboundDef
	host    string
	line    string
}

// collectSubscriptionNodesLocked returns active nodes of a subscription in
// line order. Each node is displayed using its line name directly (the local
// line uses Settings.LineName, remote lines use their configured node name),
// so aliases stay unambiguous across VPS lines.
func (p *Panel) collectSubscriptionNodesLocked(sub *Subscription, now int64) []proxyNode {
	if sub == nil {
		return nil
	}
	var out []proxyNode
	for _, ln := range sub.Lines {
		if ln == nil {
			continue
		}
		if ln.LineID == LocalLineID {
			c := p.findClientLocked(ln.ClientID)
			if c == nil {
				c = findClientByName(p.State.Clients, ln.ClientName)
			}
			if c == nil || c.Status(now) != "active" {
				continue
			}
			def := p.findInboundLocked(c.Inbound)
			if def == nil || !def.Enable {
				continue
			}
			out = append(out, proxyNode{
				client: cloneClient(c), inbound: def,
				host: nodeHostForSettings(p.State.Settings), line: p.effectiveLineNameLocked(),
			})
			continue
		}
		n := p.findNodeLocked(ln.LineID)
		if n == nil {
			continue
		}
		c := findClientByID(n.Clients, ln.ClientID)
		if c == nil {
			c = findClientByName(n.Clients, ln.ClientName)
		}
		if c == nil || c.Status(now) != "active" {
			continue
		}
		def := inboundByKeyIn(n.Inbounds, c.Inbound)
		if def == nil || !def.Enable {
			continue
		}
		host := n.NodeHostEffective
		if host == "" {
			host = n.NodeHost
		}
		out = append(out, proxyNode{client: cloneClient(c), inbound: def, host: host, line: n.Name})
	}
	return out
}

func displayNodes(nodes []proxyNode) []proxyNode {
	seen := map[string]int{}
	out := make([]proxyNode, 0, len(nodes))
	for _, pn := range nodes {
		alias := strings.TrimSpace(pn.line)
		if alias == "" {
			alias = effectiveAlias(pn.client)
		}
		base := alias
		seen[base]++
		if seen[base] > 1 {
			alias = fmt.Sprintf("%s-%d", base, seen[base])
		}
		cp := *pn.client
		cp.Alias = alias
		pn.client = &cp
		out = append(out, pn)
	}
	return out
}

func buildAggregateBase64(nodes []proxyNode) string {
	links := make([]string, 0, len(nodes))
	for _, pn := range nodes {
		if link := buildShareLink(pn.client, pn.inbound, pn.host); link != "" {
			links = append(links, link)
		}
	}
	if len(links) == 0 {
		return ""
	}
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n") + "\n"))
}

func buildAggregateClash(nodes []proxyNode) string {
	var b strings.Builder
	b.WriteString("mode: rule\nproxies:\n")
	names := make([]string, 0, len(nodes))
	for _, pn := range nodes {
		appendClashProxy(&b, pn.client, pn.inbound, pn.host)
		names = append(names, effectiveAlias(pn.client))
	}
	appendClashProfileTail(&b, names)
	return b.String()
}

func buildAggregateJSON(nodes []proxyNode) map[string]any {
	proxies := make([]any, 0, len(nodes))
	for _, pn := range nodes {
		proxies = append(proxies, buildJSONProxy(pn.client, pn.inbound, pn.host))
	}
	return map[string]any{"proxies": proxies}
}

// serveSubscription writes one aggregate subscription response.
func (p *Panel) serveSubscription(w http.ResponseWriter, r *http.Request, token string) {
	now := p.now().Unix()
	p.mu.Lock()
	sub := p.findSubscriptionByTokenLocked(token)
	var nodes []proxyNode
	subName := ""
	if sub != nil {
		nodes = p.collectSubscriptionNodesLocked(sub, now)
		subName = strings.TrimSpace(sub.Name)
		if subName == "" {
			subName = subscriptionEffectiveGroup(sub)
		}
	}
	p.mu.Unlock()
	if sub == nil {
		http.NotFound(w, r)
		return
	}
	if len(nodes) == 0 {
		http.Error(w, "subscription has no active lines", http.StatusForbidden)
		return
	}
	nodes = displayNodes(nodes)
	var body, ctype string
	switch strings.ToLower(r.URL.Query().Get("format")) {
	case "clash", "meta", "clashmeta":
		body = buildAggregateClash(nodes)
		ctype = "text/yaml; charset=utf-8"
	case "json":
		b, err := json.MarshalIndent(buildAggregateJSON(nodes), "", "  ")
		if err != nil {
			http.Error(w, "marshal error", http.StatusInternalServerError)
			return
		}
		body = string(b) + "\n"
		ctype = "application/json; charset=utf-8"
	default:
		body = buildAggregateBase64(nodes)
		ctype = "text/plain; charset=utf-8"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Cache-Control", "no-store")
	// FlClash takes the profile label from Content-Disposition; without it
	// clients fall back to a generated numeric profile ID.
	setSubscriptionFilename(w, subName)
	_, _ = w.Write([]byte(body))
}

// ---- subscription QR share ------------------------------------------------

func (p *Panel) signSubQRShare(subID string, exp int64) string {
	p.mu.Lock()
	secret := p.State.Settings.SessionSecret
	p.mu.Unlock()
	payload := fmt.Sprintf("%s|%d", subID, exp)
	mac := hmac.New(sha256.New, []byte(secret+"|sub-qr-share"))
	mac.Write([]byte(payload))
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(payload)) + "." + enc.EncodeToString(mac.Sum(nil))
}

func (p *Panel) verifySubQRShare(token string, now int64) (subID string, expired, ok bool) {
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
	mac := hmac.New(sha256.New, []byte(secret+"|sub-qr-share"))
	mac.Write(payload)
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

func (p *Panel) subscriptionQRURL(s Settings, sub *Subscription, exp int64) string {
	code := p.signSubQRShare(sub.ID, exp)
	u := subBaseForSettings(s) + "s/q/" + code
	return u + subGroupFragment(subscriptionEffectiveGroup(sub))
}

func (p *Panel) handleSubscriptionQRShare(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	req := qrShareReq{TTL: qrShareDefaultTTL}
	if r.Body != nil {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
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
	now := p.now().Unix()
	p.mu.Lock()
	sub := p.findSubscriptionLocked(id)
	if sub == nil {
		p.mu.Unlock()
		writeErr(w, http.StatusNotFound, "订阅不存在")
		return
	}
	if len(p.collectSubscriptionNodesLocked(sub, now)) == 0 {
		p.mu.Unlock()
		writeErr(w, http.StatusConflict, "订阅没有可用线路，无法生成分享二维码")
		return
	}
	exp := now + int64(ttl)
	settings := p.State.Settings
	cp := *sub
	p.mu.Unlock()
	url := p.subscriptionQRURL(settings, &cp, exp)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "url": url, "ttl": ttl, "expires_at": exp, "server_time": now,
	})
}

func (p *Panel) handleSubQRRedirect(w http.ResponseWriter, r *http.Request, code string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	now := p.now().Unix()
	subID, expired, ok := p.verifySubQRShare(code, now)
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
	sub := p.findSubscriptionLocked(subID)
	if sub == nil {
		p.mu.Unlock()
		http.Error(w, "分享链接已失效", http.StatusNotFound)
		return
	}
	settings := p.State.Settings
	cp := *sub
	active := len(p.collectSubscriptionNodesLocked(sub, now))
	p.mu.Unlock()
	if active == 0 {
		http.Error(w, "subscription has no active lines", http.StatusForbidden)
		return
	}
	target := subscriptionLink(settings, &cp, "")
	if r.URL.RawQuery != "" {
		target = appendQuery(target, r.URL.RawQuery)
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusFound)
}
