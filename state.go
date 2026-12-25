package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Settings holds panel-wide configuration. It lives in the state file next to
// the generated Xray config, so everything survives container recreation.
type Settings struct {
	AdminUser     string `json:"admin_user"`
	AdminPassHash string `json:"admin_pass_hash"`
	SessionSecret string `json:"session_secret"`
	PanelListen   string `json:"panel_listen"`
	PanelBasePath string `json:"panel_base_path"`
	SubListen     string `json:"sub_listen"`
	SubPath       string `json:"sub_path"`
	PublicHost    string `json:"public_host"`
	// SubPublicBase overrides the scheme://host[:port] part used when building
	// subscription links, e.g. "https://xrsub.example.com:8443". Empty means
	// "http://<PublicHost>:<SubListen port>".
	SubPublicBase string `json:"sub_public_base,omitempty"`
	// NodeHost overrides the address placed inside subscription/share links
	// (e.g. "panel.example.com"). Empty means use PublicHost (usually the IP).
	NodeHost string `json:"node_host,omitempty"`
	// DefaultGroupName is the fallback subscription group name for clients that
	// don't set their own GroupName. Empty means fall back to the client name.
	DefaultGroupName string `json:"default_group_name,omitempty"`
	// LineName is the display name of the local line when this panel acts as
	// the master (e.g. "oc"). Empty means "本机".
	LineName string `json:"line_name,omitempty"`
	// LineSortOrder is the display order of the local line among all lines
	// (local + remote nodes). Remote nodes carry their own SortOrder.
	LineSortOrder int64 `json:"line_sort_order,omitempty"`
	XrayBin    string `json:"xray_bin"`
	XrayConfig string `json:"xray_config"`
	APIPort    int    `json:"api_port"`
}

// ShareInfo holds the client-side parameters used to build share links.
type ShareInfo struct {
	SNI         string `json:"sni,omitempty"`
	PublicKey   string `json:"public_key,omitempty"`
	ShortID     string `json:"short_id,omitempty"`
	SpiderX     string `json:"spider_x,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Flow        string `json:"flow,omitempty"`
	HeaderType  string `json:"header_type,omitempty"`
	Host        string `json:"host,omitempty"`
	Path        string `json:"path,omitempty"`
}

// InboundDef is a template for one Xray inbound. Clients are injected from
// State.Clients when the Xray config is generated.
type InboundDef struct {
	Key      string `json:"key"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	// Port is the port Xray actually listens on. When an SNI/TCP splitter
	// fronts Xray (e.g. HAProxy on 443), Port can be an internal port such as
	// 9443 while PublicPort keeps share/subscription links on 443.
	Port int `json:"port"`
	// Listen is the Xray listen address. Empty means "0.0.0.0".
	Listen string `json:"listen,omitempty"`
	// PublicPort is the port advertised in share/subscription links.
	// 0 means "use Port".
	PublicPort     int            `json:"public_port,omitempty"`
	Enable         bool           `json:"enable"`
	Settings       map[string]any `json:"settings"`
	StreamSettings map[string]any `json:"stream_settings"`
	Sniffing       map[string]any `json:"sniffing"`
	Share          ShareInfo      `json:"share"`
}

// effectiveListen returns the Xray listen address for this inbound.
func (in *InboundDef) effectiveListen() string {
	if in != nil {
		if s := strings.TrimSpace(in.Listen); s != "" {
			return s
		}
	}
	return "0.0.0.0"
}

// effectivePublicPort returns the port used in share/subscription links.
func (in *InboundDef) effectivePublicPort() int {
	if in != nil && in.PublicPort > 0 {
		return in.PublicPort
	}
	if in == nil {
		return 0
	}
	return in.Port
}

// validateInboundNetwork validates/normalizes the optional listen address and
// public port. Listen must be an IP literal (empty means 0.0.0.0); PublicPort
// must be 0 (fall back to Port) or a valid TCP port.
func validateInboundNetwork(in *InboundDef) error {
	if in == nil {
		return nil
	}
	in.Listen = strings.TrimSpace(in.Listen)
	if in.Listen != "" && net.ParseIP(in.Listen) == nil {
		return fmt.Errorf("监听地址无效: %q（需为 IP，如 0.0.0.0 / 127.0.0.1）", in.Listen)
	}
	if in.PublicPort != 0 && (in.PublicPort < 1 || in.PublicPort > 65535) {
		return fmt.Errorf("对外端口无效: %d", in.PublicPort)
	}
	return nil
}

// Client is one user assigned to one inbound.
type Client struct {
	ID         string `json:"id"`   // uuid, also Xray client id
	Name       string `json:"name"` // unique, also Xray email / stats key
	Inbound    string `json:"inbound"`
	Token      string `json:"token"` // subscription token
	Enable     bool   `json:"enable"`
	ExpireAt   int64  `json:"expire_at"`   // unix seconds, 0 = never
	QuotaBytes int64  `json:"quota_bytes"` // 0 = unlimited
	UsedUp     int64  `json:"used_up"`
	UsedDown   int64  `json:"used_down"`
	RawUp      int64  `json:"raw_up"`   // last raw counter read from Xray
	RawDown    int64  `json:"raw_down"` // last raw counter read from Xray
	// ResetPeriod controls automatic quota-cycle reset: "" (none), "month"
	// (calendar month) or "30d" (30 days from LastResetAt). Resetting only
	// clears UsedUp/UsedDown; RawUp/RawDown stay intact so accounting continues.
	ResetPeriod string `json:"reset_period,omitempty"`
	LastResetAt int64  `json:"last_reset_at,omitempty"`
	// GroupName is the subscription group name hint (URL ?remarks=). Empty
	// means "use the client name".
	GroupName string `json:"group_name,omitempty"`
	// Alias is the display name of the node/line in subscription links
	// (share link fragment, Clash/JSON proxy name). Empty means "use the
	// client name"; the client name itself stays as the Xray email/stat key.
	Alias  string `json:"alias,omitempty"`
	Note   string `json:"note,omitempty"`
	Pinned bool   `json:"pinned,omitempty"`
	// SortOrder controls manual display order (smaller first). Pinned clients
	// are always shown before unpinned ones; SortOrder orders within each group.
	SortOrder int64 `json:"sort_order,omitempty"`
	// SubscriptionName is display/management metadata on a node client showing
	// which master subscription owns it. The master is the source of truth for
	// bindings; node-local state only carries the label for emergency panels.
	SubscriptionName string `json:"subscription_name,omitempty"`
	CreatedAt        int64  `json:"created_at"`
}

// Status returns one of: active, disabled, expired, quota.
func (c *Client) Status(now int64) string {
	if !c.Enable {
		return "disabled"
	}
	if c.ExpireAt > 0 && now >= c.ExpireAt {
		return "expired"
	}
	if c.QuotaBytes > 0 && c.UsedUp+c.UsedDown >= c.QuotaBytes {
		return "quota"
	}
	return "active"
}

// AdvancedConfig holds raw JSON overrides for top-level Xray config sections.
// When a field is non-empty its raw JSON replaces the panel's default section.
type AdvancedConfig struct {
	Log       json.RawMessage `json:"log,omitempty"`
	DNS       json.RawMessage `json:"dns,omitempty"`
	Routing   json.RawMessage `json:"routing,omitempty"`
	Outbounds json.RawMessage `json:"outbounds,omitempty"`
}

type State struct {
	Version  int             `json:"version"`
	Settings Settings        `json:"settings"`
	Inbounds []*InboundDef   `json:"inbounds"`
	Clients  []*Client       `json:"clients"`
	Advanced *AdvancedConfig `json:"advanced,omitempty"`
	// Role is the persisted runtime role: ""/"standalone" (full panel) or
	// "node" (long-poll slave agent). Empty is treated as standalone.
	Role string `json:"role,omitempty"`
	// Node holds slave credentials when this instance is/was a managed node.
	Node *NodeConfig `json:"node,omitempty"`
	// Federation holds master-side remote nodes, subscriptions and command queue.
	Federation *Federation `json:"federation,omitempty"`
}

type Panel struct {
	mu         sync.Mutex
	reloadMu   sync.Mutex
	statePath  string
	State      *State
	xray       *Xray
	traffic    *TrafficStore
	activeSig  string
	loginMu    sync.Mutex
	loginFails map[string][]time.Time
	// Live traffic rate sampled from StatsService deltas (bytes/sec).
	speedUp   int64
	speedDown int64
	speedAt   int64 // unix time of last rate sample
	speedInit bool

	// Master/node coordination runtime state (not persisted).
	masterMu   sync.Mutex
	fedOpMu    sync.Mutex
	cmdWaiters map[string]chan NodeCommandResult
	cmdResults map[string]NodeCommandResult
	pollLocks  map[string]*sync.Mutex
	nowFunc    func() time.Time

	// Node runtime configuration (not persisted; secrets live in State.Node).
	nodeMasterURL string
	nodeJoinToken string
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func randomHex(n int) string { return hex.EncodeToString(randomBytes(n)) }

// newUUID returns a random RFC 4122 version 4 UUID.
func newUUID() string {
	b := randomBytes(16)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func newSubToken() string { return randomHex(16) }

func defaultSettings() Settings {
	return Settings{
		SessionSecret: randomHex(32),
		PanelListen:   ":2053",
		SubListen:     ":2096",
		SubPath:       "/sub/",
		XrayBin:       "/usr/bin/xray",
		XrayConfig:    "/etc/xray/config.json",
		APIPort:       62789,
	}
}

func normalizeSettings(s *Settings) {
	s.DefaultGroupName = strings.TrimSpace(s.DefaultGroupName)
	s.LineName = strings.TrimSpace(s.LineName)
	s.PanelBasePath = "/" + trimSlashes(s.PanelBasePath)
	if s.PanelBasePath == "/" {
		s.PanelBasePath = ""
	}
	if s.SubPath == "" {
		s.SubPath = "/sub/"
	}
	s.SubPath = "/" + trimSlashes(s.SubPath) + "/"
	if s.APIPort == 0 {
		s.APIPort = 62789
	}
	if s.XrayBin == "" {
		s.XrayBin = "/usr/bin/xray"
	}
	if s.XrayConfig == "" {
		s.XrayConfig = "/etc/xray/config.json"
	}
	if s.PanelListen == "" {
		s.PanelListen = ":2053"
	}
	if s.SubListen == "" {
		s.SubListen = ":2096"
	}
	if s.SessionSecret == "" {
		s.SessionSecret = randomHex(32)
	}
}

func loadState(path string) (*State, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	normalizeSettings(&st.Settings)
	for _, in := range st.Inbounds {
		if in != nil {
			in.Listen = strings.TrimSpace(in.Listen)
		}
	}
	normalizeClientOrder(st.Clients)
	for _, c := range st.Clients {
		normalizeClientReset(c)
		c.SubscriptionName = strings.TrimSpace(c.SubscriptionName)
	}
	normalizeFederation(&st)
	return &st, nil
}

// Reset period values for Client.ResetPeriod.
const (
	ResetPeriodNone  = ""
	ResetPeriodMonth = "month"
	ResetPeriod30d   = "30d"
)

func validResetPeriod(s string) bool {
	switch s {
	case ResetPeriodNone, ResetPeriodMonth, ResetPeriod30d:
		return true
	}
	return false
}

// normalizeClientReset keeps legacy / hand-edited state consistent.
func normalizeClientReset(c *Client) {
	if c == nil {
		return
	}
	if !validResetPeriod(c.ResetPeriod) {
		c.ResetPeriod = ResetPeriodNone
	}
	if c.ResetPeriod != ResetPeriodNone && c.LastResetAt == 0 {
		c.LastResetAt = c.CreatedAt
		if c.LastResetAt == 0 {
			c.LastResetAt = time.Now().Unix()
		}
	}
	if c.ResetPeriod == ResetPeriodNone {
		c.LastResetAt = 0
	}
}

func clientResetAnchor(c *Client) time.Time {
	ts := c.LastResetAt
	if ts == 0 {
		ts = c.CreatedAt
	}
	if ts == 0 {
		ts = time.Now().Unix()
	}
	return time.Unix(ts, 0).In(time.Local)
}

func firstOfNextMonth(t time.Time) time.Time {
	t = t.In(time.Local)
	return time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, time.Local)
}

// clientResetDue reports whether the client's quota cycle has rolled over.
func clientResetDue(c *Client, now int64) bool {
	if c == nil || c.ResetPeriod == ResetPeriodNone {
		return false
	}
	base := clientResetAnchor(c)
	switch c.ResetPeriod {
	case ResetPeriod30d:
		return now >= base.AddDate(0, 0, 30).Unix()
	case ResetPeriodMonth:
		return now >= firstOfNextMonth(base).Unix()
	}
	return false
}

// nextResetAt returns the next future cycle rollover unix time, or 0 when the
// client has no automatic reset period.
func nextResetAt(c *Client, now int64) int64 {
	if c == nil || c.ResetPeriod == ResetPeriodNone {
		return 0
	}
	base := clientResetAnchor(c)
	cur := time.Unix(now, 0).In(time.Local)
	switch c.ResetPeriod {
	case ResetPeriod30d:
		next := base.AddDate(0, 0, 30)
		for !next.After(cur) {
			next = next.AddDate(0, 0, 30)
		}
		return next.Unix()
	case ResetPeriodMonth:
		next := firstOfNextMonth(base)
		if !next.After(cur) {
			next = firstOfNextMonth(cur)
		}
		return next.Unix()
	}
	return 0
}

// applyDueResetsLocked clears UsedUp/UsedDown for clients whose quota cycle has
// rolled over. RawUp/RawDown are preserved so the next stats poll keeps counting
// from the current Xray counters instead of re-reading historical totals.
func (p *Panel) applyDueResetsLocked(now int64) bool {
	changed := false
	for _, c := range p.State.Clients {
		if c == nil || c.ResetPeriod == ResetPeriodNone {
			continue
		}
		if c.LastResetAt == 0 {
			c.LastResetAt = c.CreatedAt
			if c.LastResetAt == 0 {
				c.LastResetAt = now
			}
			changed = true
		}
		if clientResetDue(c, now) {
			c.UsedUp = 0
			c.UsedDown = 0
			c.LastResetAt = now
			changed = true
		}
	}
	return changed
}

// normalizeClientOrder assigns SortOrder to legacy clients that predate manual
// ordering, preserving their previous created_at display order.
func normalizeClientOrder(clients []*Client) {
	var maxOrder int64
	var missing []*Client
	for _, c := range clients {
		if c.SortOrder > maxOrder {
			maxOrder = c.SortOrder
		}
		if c.SortOrder == 0 {
			missing = append(missing, c)
		}
	}
	if len(missing) == 0 {
		return
	}
	sort.SliceStable(missing, func(i, j int) bool {
		if missing[i].CreatedAt != missing[j].CreatedAt {
			return missing[i].CreatedAt < missing[j].CreatedAt
		}
		return missing[i].ID < missing[j].ID
	})
	for _, c := range missing {
		maxOrder++
		c.SortOrder = maxOrder
	}
}

// orderedClients returns a display-ordered copy: pinned first, then SortOrder.
func orderedClients(clients []*Client) []*Client {
	out := make([]*Client, len(clients))
	copy(out, clients)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Pinned != b.Pinned {
			return a.Pinned
		}
		if a.SortOrder != b.SortOrder {
			return a.SortOrder < b.SortOrder
		}
		if a.CreatedAt != b.CreatedAt {
			return a.CreatedAt < b.CreatedAt
		}
		return a.ID < b.ID
	})
	return out
}

func saveState(path string, st *State) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (p *Panel) saveLocked() error {
	return saveState(p.statePath, p.State)
}

func (p *Panel) findClientLocked(id string) *Client {
	for _, c := range p.State.Clients {
		if c.ID == id {
			return c
		}
	}
	return nil
}

// nextClientOrderLocked returns an order value that appends a new client after
// all existing ones.
func (p *Panel) nextClientOrderLocked() int64 {
	var maxOrder int64
	for _, c := range p.State.Clients {
		if c.SortOrder > maxOrder {
			maxOrder = c.SortOrder
		}
	}
	return maxOrder + 1
}

func (p *Panel) findClientByTokenLocked(token string) *Client {
	for _, c := range p.State.Clients {
		if c.Token == token {
			return c
		}
	}
	return nil
}

func (p *Panel) findInboundLocked(key string) *InboundDef {
	for _, in := range p.State.Inbounds {
		if in.Key == key {
			return in
		}
	}
	return nil
}

func (p *Panel) clientNameTakenLocked(name, exceptID string) bool {
	for _, c := range p.State.Clients {
		if c.ID != exceptID && c.Name == name {
			return true
		}
	}
	return false
}
