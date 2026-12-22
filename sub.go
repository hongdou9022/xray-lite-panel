package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// subHandler serves subscription links: GET <SubPath><token>.
// Returns base64-encoded share link(s), or 403 when the client is disabled /
// expired / over quota so that clients stop refreshing the subscription.
func (p *Panel) subHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		sp := p.State.Settings.SubPath
		host := p.State.Settings.PublicHost
		token := ""
		if strings.HasPrefix(r.URL.Path, sp) {
			token = strings.Trim(strings.TrimPrefix(r.URL.Path, sp), "/")
		}
		var client Client
		var def InboundDef
		found, defFound := false, false
		if token != "" {
			if c := p.findClientByTokenLocked(token); c != nil {
				client = *c
				found = true
				if in := p.findInboundLocked(client.Inbound); in != nil {
					def = *in
					defFound = true
				}
			}
		}
		p.mu.Unlock()

		if !found {
			http.NotFound(w, r)
			return
		}
		status := client.Status(time.Now().Unix())
		if status != "active" {
			http.Error(w, "subscription "+status, http.StatusForbidden)
			return
		}
		if !defFound || !def.Enable {
			http.Error(w, "inbound disabled", http.StatusForbidden)
			return
		}

		link := buildShareLink(&client, &def, host)
		body := base64.StdEncoding.EncodeToString([]byte(link + "\n"))

		parts := make([]string, 0, 4)
		if client.ExpireAt > 0 {
			parts = append(parts, fmt.Sprintf("expire=%d", client.ExpireAt))
		}
		if client.QuotaBytes > 0 {
			parts = append(parts, fmt.Sprintf("total=%d", client.QuotaBytes))
		}
		parts = append(parts, fmt.Sprintf("upload=%d", client.UsedUp), fmt.Sprintf("download=%d", client.UsedDown))

		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Subscription-Userinfo", strings.Join(parts, "; "))
		_, _ = w.Write([]byte(body))
	})
}

// buildShareLink renders a v2rayN-compatible share link for one client.
func buildShareLink(c *Client, def *InboundDef, host string) string {
	sh := def.Share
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
		return fmt.Sprintf("vless://%s@%s:%d?%s#%s", c.ID, host, def.Port, q.Encode(), url.PathEscape(c.Name))
	case "vmess":
		m := map[string]string{
			"v":    "2",
			"ps":   c.Name,
			"add":  host,
			"port": strconv.Itoa(def.Port),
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
