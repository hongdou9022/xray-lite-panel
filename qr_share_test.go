package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestQRShareExpiry(t *testing.T) {
	now := time.Now().Unix()
	p := makeTestPanel(t, now)
	c := p.State.Clients[0] // active
	c.GroupName = "测试分组"

	req := httptest.NewRequest(http.MethodPost, "/api/clients/"+c.ID+"/qr", strings.NewReader(`{"ttl":60}`))
	w := httptest.NewRecorder()
	p.handleClientQRShare(w, req, c.ID)
	if w.Code != http.StatusOK {
		t.Fatalf("qr create code=%d body=%s", w.Code, w.Body.String())
	}
	var res struct {
		OK         bool   `json:"ok"`
		URL        string `json:"url"`
		TTL        int    `json:"ttl"`
		ExpiresAt  int64  `json:"expires_at"`
		ServerTime int64  `json:"server_time"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	prefix := "https://xrsub.example.com:8443/sub/q/"
	if !res.OK || !strings.HasPrefix(res.URL, prefix) || res.TTL != 60 || res.ExpiresAt-res.ServerTime != 60 {
		t.Fatalf("unexpected qr response: %+v", res)
	}
	qrURL, err := url.Parse(res.URL)
	if err != nil {
		t.Fatal(err)
	}
	if qrURL.Fragment != c.GroupName {
		t.Fatalf("qr fragment=%q, want group %q", qrURL.Fragment, c.GroupName)
	}
	code := strings.TrimPrefix(qrURL.Path, "/sub/q/")
	if code == "" || strings.ContainsAny(code, "/#?") {
		t.Fatalf("unexpected qr code path: %q", qrURL.Path)
	}

	// Scanning within the lifetime redirects to the permanent per-client
	// subscription URL, preserving format parameters before the #group fragment.
	sub := p.subHandler()
	w2 := httptest.NewRecorder()
	sub.ServeHTTP(w2, httptest.NewRequest(http.MethodGet, "/sub/q/"+code+"?format=clash", nil))
	if w2.Code != http.StatusFound {
		t.Fatalf("scan code=%d body=%s", w2.Code, w2.Body.String())
	}
	loc := w2.Header().Get("Location")
	wantLoc := appendQuery(subLinkForClient(p.State.Settings, c), "format=clash")
	if loc != wantLoc {
		t.Fatalf("redirect Location=%q, want %q", loc, wantLoc)
	}
	locURL, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	if locURL.Fragment != c.GroupName || locURL.Query().Get("format") != "clash" || locURL.Query().Get("remarks") != c.GroupName {
		t.Fatalf("redirect URL parts wrong: %s", loc)
	}
	if cc := w2.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("redirect Cache-Control=%q, want no-store", cc)
	}

	// Expired tokens return 410 Gone.
	expiredCode := p.signQRShare(c.ID, time.Now().Unix()-1)
	w3 := httptest.NewRecorder()
	sub.ServeHTTP(w3, httptest.NewRequest(http.MethodGet, "/sub/q/"+expiredCode, nil))
	if w3.Code != http.StatusGone {
		t.Fatalf("expired scan code=%d, want 410", w3.Code)
	}

	// Tampered payloads fail signature validation (404).
	tampered := code
	mid := len(tampered) - 10 // avoid the final base64 char whose low padding bits are ignored
	repl := byte('A')
	if tampered[mid] == 'A' {
		repl = 'B'
	}
	tampered = tampered[:mid] + string(repl) + tampered[mid+1:]
	w4 := httptest.NewRecorder()
	sub.ServeHTTP(w4, httptest.NewRequest(http.MethodGet, "/sub/q/"+tampered, nil))
	if w4.Code != http.StatusNotFound {
		t.Fatalf("tampered scan code=%d, want 404", w4.Code)
	}

	// Disabled clients cannot get a new QR, and an already-issued QR stops
	// redirecting once the client becomes inactive.
	disabled := p.State.Clients[1]
	req5 := httptest.NewRequest(http.MethodPost, "/api/clients/"+disabled.ID+"/qr", strings.NewReader(`{"ttl":60}`))
	w5 := httptest.NewRecorder()
	p.handleClientQRShare(w5, req5, disabled.ID)
	if w5.Code != http.StatusConflict {
		t.Fatalf("disabled client qr code=%d, want 409", w5.Code)
	}
	c.Enable = false
	w6 := httptest.NewRecorder()
	sub.ServeHTTP(w6, httptest.NewRequest(http.MethodGet, "/sub/q/"+code, nil))
	if w6.Code != http.StatusForbidden {
		t.Fatalf("inactive client scan code=%d, want 403", w6.Code)
	}
	c.Enable = true

	// Rotating credentials changes the client ID, invalidating old QR codes.
	c.ID = "33333333-3333-4333-8333-333333333333"
	w7 := httptest.NewRecorder()
	sub.ServeHTTP(w7, httptest.NewRequest(http.MethodGet, "/sub/q/"+code, nil))
	if w7.Code != http.StatusNotFound {
		t.Fatalf("rotated client scan code=%d, want 404", w7.Code)
	}
}

func TestQRShareTTLValidation(t *testing.T) {
	p := makeTestPanel(t, time.Now().Unix())
	c := p.State.Clients[0]
	for _, body := range []string{`{"ttl":5}`, `{"ttl":3601}`, `{"ttl":-1}`} {
		req := httptest.NewRequest(http.MethodPost, "/api/clients/"+c.ID+"/qr", strings.NewReader(body))
		w := httptest.NewRecorder()
		p.handleClientQRShare(w, req, c.ID)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("ttl %s code=%d, want 400", body, w.Code)
		}
	}
	// Empty body uses the 60-second default.
	req := httptest.NewRequest(http.MethodPost, "/api/clients/"+c.ID+"/qr", nil)
	w := httptest.NewRecorder()
	p.handleClientQRShare(w, req, c.ID)
	if w.Code != http.StatusOK {
		t.Fatalf("default ttl code=%d body=%s", w.Code, w.Body.String())
	}
}
