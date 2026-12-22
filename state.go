package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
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
	// (e.g. "oc.862863.xyz"). Empty means use PublicHost (usually the IP).
	NodeHost   string `json:"node_host,omitempty"`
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
	Key            string         `json:"key"`
	Name           string         `json:"name"`
	Protocol       string         `json:"protocol"`
	Port           int            `json:"port"`
	Enable         bool           `json:"enable"`
	Settings       map[string]any `json:"settings"`
	StreamSettings map[string]any `json:"stream_settings"`
	Sniffing       map[string]any `json:"sniffing"`
	Share          ShareInfo      `json:"share"`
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
	// GroupName is the subscription group name hint (URL ?remarks=). Empty
	// means "use the client name".
	GroupName string `json:"group_name,omitempty"`
	// Alias is the display name of the node/line in subscription links
	// (share link fragment, Clash/JSON proxy name). Empty means "use the
	// client name"; the client name itself stays as the Xray email/stat key.
	Alias     string `json:"alias,omitempty"`
	Note      string `json:"note,omitempty"`
	Pinned    bool   `json:"pinned,omitempty"`
	// SortOrder controls manual display order (smaller first). Pinned clients
	// are always shown before unpinned ones; SortOrder orders within each group.
	SortOrder int64 `json:"sort_order,omitempty"`
	CreatedAt int64 `json:"created_at"`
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
	normalizeClientOrder(st.Clients)
	return &st, nil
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
