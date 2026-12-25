package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBuildXrayConfigListenAndPublicPort(t *testing.T) {
	now := time.Now().Unix()
	st := testState(now, "/usr/bin/xray", "/tmp/config.json")
	st.Inbounds[0].Listen = "127.0.0.1"
	st.Inbounds[0].Port = 9443
	st.Inbounds[0].PublicPort = 443
	st.Inbounds = append(st.Inbounds, &InboundDef{
		Key: "vmess", Name: "VMess-9000", Protocol: "vmess", Port: 9000, Enable: true,
		Settings: map[string]any{}, StreamSettings: map[string]any{}, Sniffing: map[string]any{},
	})

	cfg, err := buildXrayConfig(st)
	if err != nil {
		t.Fatalf("buildXrayConfig: %v", err)
	}
	inbounds, _ := cfg["inbounds"].([]any)
	found := map[string]map[string]any{}
	for _, raw := range inbounds {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if tag, ok := m["tag"].(string); ok {
			found[tag] = m
		}
	}
	reality := found["in-9443-vless"]
	if reality == nil {
		t.Fatalf("missing reality inbound, got %v", found)
	}
	if reality["listen"] != "127.0.0.1" || reality["port"] != 9443 {
		t.Fatalf("reality listen/port wrong: listen=%v port=%v", reality["listen"], reality["port"])
	}
	vmess := found["in-9000-vmess"]
	if vmess == nil {
		t.Fatalf("missing vmess inbound, got %v", found)
	}
	if vmess["listen"] != "0.0.0.0" || vmess["port"] != 9000 {
		t.Fatalf("vmess defaults wrong: listen=%v port=%v", vmess["listen"], vmess["port"])
	}
}

func TestShareLinksUsePublicPort(t *testing.T) {
	c := &Client{ID: "11111111-1111-4111-8111-111111111111", Name: "dan", Inbound: "reality", Token: "tok", Enable: true, Alias: "春川"}
	def := &InboundDef{
		Key: "reality", Protocol: "vless", Port: 9443, Listen: "127.0.0.1", PublicPort: 443,
		Share: ShareInfo{SNI: "www.oracle.com", PublicKey: "pbk", ShortID: "sid", Fingerprint: "chrome", Flow: "xtls-rprx-vision"},
	}
	if link := buildShareLink(c, def, "oc.example.com"); !strings.Contains(link, "@oc.example.com:443?") {
		t.Fatalf("vless link should use public port 443: %s", link)
	}
	if yaml := buildClashYAML(c, def, "oc.example.com"); !strings.Contains(yaml, "port: 443") || !strings.Contains(yaml, "proxy-groups:") || !strings.Contains(yaml, "MATCH,节点选择") || !strings.Contains(yaml, `      - "春川"`) || !strings.Contains(yaml, "support-x25519mlkem768: true") {
		t.Fatalf("clash yaml should be a complete profile using public port 443: %s", yaml)
	}
	if got := buildJSONProxies(c, def, "oc.example.com")["proxies"].([]any)[0].(map[string]any)["port"]; got != 443 {
		t.Fatalf("json proxy port = %v, want 443", got)
	}

	// Without PublicPort, links keep using Port (legacy behavior).
	def.PublicPort = 0
	if link := buildShareLink(c, def, "oc.example.com"); !strings.Contains(link, "@oc.example.com:9443?") {
		t.Fatalf("legacy vless link should use port 9443: %s", link)
	}

	vmess := &InboundDef{Key: "vmess", Protocol: "vmess", Port: 9000, PublicPort: 443, Share: ShareInfo{HeaderType: "http", Host: "puui.qpic.cn", Path: "/"}}
	vlink := buildShareLink(c, vmess, "oc.example.com")
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(vlink, "vmess://"))
	if err != nil {
		t.Fatalf("decode vmess link: %v", err)
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal vmess link: %v", err)
	}
	if m["port"] != "443" {
		t.Fatalf("vmess link port = %s, want 443", m["port"])
	}
	if yaml := buildClashYAML(c, vmess, "oc.example.com"); !strings.Contains(yaml, "port: 443") {
		t.Fatalf("vmess clash should use public port 443: %s", yaml)
	}
}

func TestInboundListenValidation(t *testing.T) {
	p := makeTestPanel(t, time.Now().Unix())

	post := func(in *InboundDef) *httptest.ResponseRecorder {
		body, _ := json.Marshal([]*InboundDef{in})
		rr := httptest.NewRecorder()
		p.handleInbounds(rr, httptest.NewRequest("POST", "/api/inbounds", bytes.NewReader(body)))
		return rr
	}
	base := func() *InboundDef {
		return &InboundDef{
			Key: "reality", Name: "Reality", Protocol: "vless", Port: 9443, Enable: true,
			Settings: map[string]any{}, StreamSettings: map[string]any{}, Sniffing: map[string]any{},
		}
	}

	badListen := base()
	badListen.Listen = "not an ip"
	if rr := post(badListen); rr.Code != 400 {
		t.Fatalf("bad listen status = %d, want 400: %s", rr.Code, rr.Body.String())
	}
	badPort := base()
	badPort.PublicPort = 70000
	if rr := post(badPort); rr.Code != 400 {
		t.Fatalf("bad public_port status = %d, want 400: %s", rr.Code, rr.Body.String())
	}

	ok := base()
	ok.Listen = " 127.0.0.1 "
	ok.PublicPort = 443
	if rr := post(ok); rr.Code != 200 {
		t.Fatalf("valid inbound status = %d: %s", rr.Code, rr.Body.String())
	}
	if got := p.State.Inbounds[0]; got.Listen != "127.0.0.1" || got.Port != 9443 || got.PublicPort != 443 {
		t.Fatalf("persisted inbound wrong: %+v", got)
	}

	// Backup/snapshot restore must reject the same invalid values.
	st := testState(time.Now().Unix(), "/usr/bin/xray", "/tmp/config.json")
	st.Inbounds[0].Listen = "bad host"
	if err := prepareRestoredState(st, p.State.Settings); err == nil {
		t.Fatal("restore with invalid listen should fail")
	}
	st = testState(time.Now().Unix(), "/usr/bin/xray", "/tmp/config.json")
	st.Inbounds[0].PublicPort = -1
	if err := prepareRestoredState(st, p.State.Settings); err == nil {
		t.Fatal("restore with invalid public_port should fail")
	}
}
