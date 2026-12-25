package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// subBaseForSettings returns the subscription URL prefix (up to and including
// sub_path). Settings.SubPublicBase (e.g. "https://xrsub.example.com")
// overrides the default "http://<PublicHost>:<sub port>".
func subBaseForSettings(s Settings) string {
	if b := strings.TrimSpace(s.SubPublicBase); b != "" {
		return strings.TrimRight(b, "/") + s.SubPath
	}
	subPort := "2096"
	if _, port, err := net.SplitHostPort(s.SubListen); err == nil {
		subPort = port
	}
	return fmt.Sprintf("http://%s:%s%s", s.PublicHost, subPort, s.SubPath)
}

// nodeHostForSettings returns the address written into share/subscription links.
// Settings.NodeHost (e.g. "panel.example.com") takes precedence over PublicHost so
// clients never have to connect to a bare IP.
func nodeHostForSettings(s Settings) string {
	if h := strings.TrimSpace(s.NodeHost); h != "" {
		return h
	}
	return s.PublicHost
}

// effectiveGroupName is the subscription group name hint for a client. A
// per-client GroupName overrides the panel-wide default; when both are empty
// the client name is used.
func effectiveGroupName(c *Client, defaultGroup string) string {
	if g := strings.TrimSpace(c.GroupName); g != "" {
		return g
	}
	if g := strings.TrimSpace(defaultGroup); g != "" {
		return g
	}
	return c.Name
}

// effectiveAlias is the display name of the node/line in share links.
// It does not affect the Xray email or traffic stats key (those use Name).
func effectiveAlias(c *Client) string {
	if a := strings.TrimSpace(c.Alias); a != "" {
		return a
	}
	return c.Name
}

// appendQuery appends raw query parameters to a URL that may already have "?"
// and/or a "#fragment". New parameters always go before the fragment.
func appendQuery(u, extra string) string {
	if extra == "" {
		return u
	}
	frag := ""
	if i := strings.IndexByte(u, '#'); i >= 0 {
		u, frag = u[:i], u[i:]
	}
	if strings.Contains(u, "?") {
		return u + "&" + extra + frag
	}
	return u + "?" + extra + frag
}

// subGroupFragment encodes a subscription group name for the URL fragment.
// v2rayNG uses the fragment text as the subscription/group remark when
// importing a URL from the clipboard or a QR code; URL fragments are never
// sent to the HTTP server so this does not affect subscription downloads.
func subGroupFragment(g string) string {
	g = strings.TrimSpace(g)
	if g == "" {
		return ""
	}
	enc := strings.ReplaceAll(url.QueryEscape(g), "+", "%20")
	return "#" + enc
}

// subLinkForClient builds the per-client subscription URL. The ?remarks= hint
// is understood by v2rayN, and the #fragment is used by v2rayNG as the group
// remark when importing from the clipboard or a QR code.
func subLinkForClient(s Settings, c *Client) string {
	u := subBaseForSettings(s) + c.Token
	if frag := subGroupFragment(effectiveGroupName(c, s.DefaultGroupName)); frag != "" {
		u = appendQuery(u, "remarks="+strings.TrimPrefix(frag, "#")) + frag
	}
	return u
}

// subHandler serves subscription links: GET <SubPath><token>[?format=base64|clash|json].
// Default output is base64-encoded share link(s) (v2rayN-compatible), or 403
// when the client is disabled / expired / over quota so clients stop refreshing.
func (p *Panel) subHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		sp := p.State.Settings.SubPath
		host := nodeHostForSettings(p.State.Settings)
		token := ""
		if strings.HasPrefix(r.URL.Path, sp) {
			rest := strings.Trim(strings.TrimPrefix(r.URL.Path, sp), "/")
			if rest == "" {
				p.mu.Unlock()
				http.NotFound(w, r)
				return
			}
			switch {
			case strings.HasPrefix(rest, "q/"):
				p.mu.Unlock()
				p.handleQRShareRedirect(w, r, strings.TrimPrefix(rest, "q/"))
				return
			case strings.HasPrefix(rest, "s/q/"):
				p.mu.Unlock()
				p.handleSubQRRedirect(w, r, strings.TrimPrefix(rest, "s/q/"))
				return
			case strings.HasPrefix(rest, "s/"):
				subToken := strings.TrimPrefix(rest, "s/")
				p.mu.Unlock()
				p.serveSubscription(w, r, subToken)
				return
			}
			token = rest
		}
		var client Client
		var def InboundDef
		found, defFound := false, false
		lineName := ""
		if token != "" {
			if c := p.findClientByTokenLocked(token); c != nil {
				client = *c
				found = true
				if in := p.findInboundLocked(client.Inbound); in != nil {
					def = *in
					defFound = true
				}
				lineName = p.effectiveLineNameLocked()
			}
		}
		p.mu.Unlock()

		if !found {
			http.NotFound(w, r)
			return
		}
		// Node display name always follows the local line name directly.
		client.Alias = lineName
		status := client.Status(time.Now().Unix())
		if status != "active" {
			http.Error(w, "subscription "+status, http.StatusForbidden)
			return
		}
		if !defFound || !def.Enable {
			http.Error(w, "inbound disabled", http.StatusForbidden)
			return
		}

		var body, ctype string
		switch strings.ToLower(r.URL.Query().Get("format")) {
		case "clash", "meta", "clashmeta":
			body = buildClashYAML(&client, &def, host)
			ctype = "text/yaml; charset=utf-8"
		case "json":
			b, err := json.MarshalIndent(buildJSONProxies(&client, &def, host), "", "  ")
			if err != nil {
				http.Error(w, "marshal error", http.StatusInternalServerError)
				return
			}
			body = string(b) + "\n"
			ctype = "application/json; charset=utf-8"
		default:
			link := buildShareLink(&client, &def, host)
			body = base64.StdEncoding.EncodeToString([]byte(link + "\n"))
			ctype = "text/plain; charset=utf-8"
		}

		parts := make([]string, 0, 4)
		if client.ExpireAt > 0 {
			parts = append(parts, fmt.Sprintf("expire=%d", client.ExpireAt))
		}
		if client.QuotaBytes > 0 {
			parts = append(parts, fmt.Sprintf("total=%d", client.QuotaBytes))
		}
		parts = append(parts, fmt.Sprintf("upload=%d", client.UsedUp), fmt.Sprintf("download=%d", client.UsedDown))

		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Cache-Control", "no-store")
		setSubscriptionFilename(w, effectiveAlias(&client))
		w.Header().Set("Subscription-Userinfo", strings.Join(parts, "; "))
		_, _ = w.Write([]byte(body))
	})
}

// buildShareLink renders a v2rayN-compatible share link for one client.
func buildShareLink(c *Client, def *InboundDef, host string) string {
	sh := def.Share
	alias := effectiveAlias(c)
	publicPort := def.effectivePublicPort()
	switch def.Protocol {
	case "vless":
		q := url.Values{}
		q.Set("encryption", "none")
		if sh.Flow != "" {
			q.Set("flow", sh.Flow)
		}
		q.Set("security", "reality")
		q.Set("sni", sh.SNI)
		q.Set("fp", sh.Fingerprint)
		q.Set("pbk", sh.PublicKey)
		q.Set("sid", sh.ShortID)
		if sh.SpiderX != "" {
			q.Set("spx", sh.SpiderX)
		}
		q.Set("type", "tcp")
		return fmt.Sprintf("vless://%s@%s:%d?%s#%s", c.ID, host, publicPort, q.Encode(), url.PathEscape(alias))
	case "vmess":
		m := map[string]string{
			"v":    "2",
			"ps":   alias,
			"add":  host,
			"port": strconv.Itoa(publicPort),
			"id":   c.ID,
			"aid":  "0",
			"scy":  "auto",
			"net":  "tcp",
			"type": sh.HeaderType,
			"host": sh.Host,
			"path": sh.Path,
			"tls":  "",
		}
		b, _ := json.Marshal(m)
		return "vmess://" + base64.StdEncoding.EncodeToString(b)
	}
	return ""
}

// appendClashProxy writes one Clash Meta proxy list item (with leading two
// spaces so callers can concatenate multiple items under "proxies:").
func appendClashProxy(b *strings.Builder, c *Client, def *InboundDef, host string) {
	sh := def.Share
	publicPort := def.effectivePublicPort()
	fmt.Fprintf(b, "  - name: %q\n", effectiveAlias(c))
	switch def.Protocol {
	case "vless":
		b.WriteString("    type: vless\n")
		fmt.Fprintf(b, "    server: %s\n", host)
		fmt.Fprintf(b, "    port: %d\n", publicPort)
		fmt.Fprintf(b, "    uuid: %s\n", c.ID)
		b.WriteString("    network: tcp\n    tls: true\n    udp: true\n")
		if sh.Flow != "" {
			fmt.Fprintf(b, "    flow: %s\n", sh.Flow)
		}
		if sh.SNI != "" {
			fmt.Fprintf(b, "    servername: %s\n", sh.SNI)
		}
		if sh.Fingerprint != "" {
			fmt.Fprintf(b, "    client-fingerprint: %s\n", sh.Fingerprint)
		}
		if sh.PublicKey != "" {
			b.WriteString("    reality-opts:\n")
			fmt.Fprintf(b, "      public-key: %s\n", sh.PublicKey)
			fmt.Fprintf(b, "      short-id: %q\n", sh.ShortID)
			// Xray 26.9.9+ requires the post-quantum X25519MLKEM768 key share
			// in REALITY ClientHello; Mihomo disables it by default.
			b.WriteString("      support-x25519mlkem768: true\n")
		}
	case "vmess":
		b.WriteString("    type: vmess\n")
		fmt.Fprintf(b, "    server: %s\n", host)
		fmt.Fprintf(b, "    port: %d\n", publicPort)
		fmt.Fprintf(b, "    uuid: %s\n", c.ID)
		b.WriteString("    alterId: 0\n    cipher: auto\n    tls: false\n    udp: true\n")
		if sh.HeaderType == "http" {
			b.WriteString("    network: http\n    http-opts:\n      method: GET\n      path:\n        - \"/\"\n")
			if sh.Host != "" {
				b.WriteString("      headers:\n        Host:\n")
				for _, h := range strings.Split(sh.Host, ",") {
					fmt.Fprintf(b, "          - %q\n", strings.TrimSpace(h))
				}
			}
		} else {
			b.WriteString("    network: tcp\n")
		}
	}
}

// setSubscriptionFilename tells Clash-family clients (e.g. FlClash) the
// subscription's display name through Content-Disposition. Both RFC 5987
// filename* (UTF-8, handles Chinese) and an ASCII filename fallback are sent.
func setSubscriptionFilename(w http.ResponseWriter, name string) {
	name = strings.TrimSpace(name)
	name = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, name)
	if name == "" {
		return
	}
	var fb strings.Builder
	hasLetter := false
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
			hasLetter = true
			fb.WriteRune(r)
		case r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			fb.WriteRune(r)
		default:
			fb.WriteByte('_')
		}
	}
	fallback := strings.Trim(fb.String(), "._-")
	if !hasLetter || fallback == "" {
		fallback = "subscription"
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q; filename*=UTF-8''%s", fallback, strings.ReplaceAll(url.QueryEscape(name), "+", "%20")))
}

// appendClashProfileTail appends the policy group and rule that make the
// proxies document a complete Clash/Mihomo profile. FlClash and some Android
// Clash clients ignore proxies when proxy-groups/rules are absent.
func appendClashProfileTail(b *strings.Builder, names []string) {
	b.WriteString("proxy-groups:\n")
	b.WriteString("  - name: \"节点选择\"\n    type: select\n    proxies:\n")
	for _, name := range names {
		fmt.Fprintf(b, "      - %q\n", name)
	}
	b.WriteString("rules:\n")
	b.WriteString("  - MATCH,节点选择\n")
}

// buildClashYAML renders a complete Clash Meta (mihomo) compatible profile.
func buildClashYAML(c *Client, def *InboundDef, host string) string {
	var b strings.Builder
	b.WriteString("mode: rule\nproxies:\n")
	appendClashProxy(&b, c, def, host)
	appendClashProfileTail(&b, []string{effectiveAlias(c)})
	return b.String()
}

// buildJSONProxy renders one structured JSON proxy object.
func buildJSONProxy(c *Client, def *InboundDef, host string) map[string]any {
	sh := def.Share
	p := map[string]any{
		"name":   effectiveAlias(c),
		"type":   def.Protocol,
		"server": host,
		"port":   def.effectivePublicPort(),
		"uuid":   c.ID,
	}
	switch def.Protocol {
	case "vless":
		p["network"] = "tcp"
		p["tls"] = true
		p["udp"] = true
		if sh.Flow != "" {
			p["flow"] = sh.Flow
		}
		if sh.SNI != "" {
			p["servername"] = sh.SNI
		}
		if sh.Fingerprint != "" {
			p["client-fingerprint"] = sh.Fingerprint
		}
		if sh.PublicKey != "" {
			p["reality-opts"] = map[string]any{"public-key": sh.PublicKey, "short-id": sh.ShortID}
		}
	case "vmess":
		p["alterId"] = 0
		p["cipher"] = "auto"
		p["tls"] = false
		p["udp"] = true
		if sh.HeaderType == "http" {
			p["network"] = "http"
			p["http-opts"] = map[string]any{
				"method":  "GET",
				"path":    []string{"/"},
				"headers": map[string]any{"Host": []string{sh.Host}},
			}
		} else {
			p["network"] = "tcp"
		}
	}
	return p
}

// buildJSONProxies renders a simple single-proxy structured JSON document.
func buildJSONProxies(c *Client, def *InboundDef, host string) map[string]any {
	return map[string]any{"proxies": []any{buildJSONProxy(c, def, host)}}
}
