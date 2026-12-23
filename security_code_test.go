package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEnsureSecurityCodeGeneration(t *testing.T) {
	for _, base := range []string{"", "/"} {
		s := Settings{PanelBasePath: base}
		code, generated := ensureSecurityCode(&s)
		if !generated {
			t.Fatalf("base %q: expected generated code", base)
		}
		if len(code) != 16 || !securityCodeRe.MatchString(code) {
			t.Fatalf("base %q: invalid generated code %q", base, code)
		}
		if s.PanelBasePath != "/"+code {
			t.Fatalf("base %q: path = %q, want /%s", base, s.PanelBasePath, code)
		}
		again, generatedAgain := ensureSecurityCode(&s)
		if generatedAgain || again != code || s.PanelBasePath != "/"+code {
			t.Fatalf("existing generated code should be stable: code=%q generated=%v path=%q", again, generatedAgain, s.PanelBasePath)
		}
	}

	// Existing paths (including legacy custom paths) must survive upgrades.
	for _, base := range []string{"/KeepCode_123", "/myoldcode", "/MYOLDCODE"} {
		s := Settings{PanelBasePath: base}
		code, generated := ensureSecurityCode(&s)
		if generated || "/"+code != base || s.PanelBasePath != base {
			t.Fatalf("existing path %q must be preserved: code=%q generated=%v path=%q", base, code, generated, s.PanelBasePath)
		}
	}
}

func TestSecurityCodeChangeWebHandler(t *testing.T) {
	p := makeTestPanel(t, time.Now().Unix())
	p.State.Settings.PanelBasePath = "/oldcode01"
	if err := p.saveLocked(); err != nil {
		t.Fatal(err)
	}
	h := p.webHandler()

	do := func(method, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}
	oldCookie := &http.Cookie{Name: sessionCookie, Value: p.signSession("cloud", time.Now().Add(time.Hour).Unix()), Path: "/oldcode01/"}

	// Old path works before the change, and bare path redirects to trailing slash.
	if rr := do("GET", "/oldcode01/", "", nil); rr.Code != 200 {
		t.Fatalf("old index status = %d", rr.Code)
	}
	if rr := do("GET", "/oldcode01", "", nil); rr.Code != 302 || rr.Header().Get("Location") != "/oldcode01/" {
		t.Fatalf("bare path redirect: code=%d location=%q", rr.Code, rr.Header().Get("Location"))
	}
	if rr := do("GET", "/", "", nil); rr.Code != 404 {
		t.Fatalf("root before change status = %d, want 404", rr.Code)
	}
	rr := do("GET", "/oldcode01/api/settings", "", oldCookie)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"security_code":"oldcode01"`) {
		t.Fatalf("GET settings status=%d body=%s", rr.Code, rr.Body.String())
	}

	// Validation errors leave the current code untouched.
	for _, tc := range []struct{ body, want string }{
		{`{"security_code":"short"}`, "6-64"},
		{`{"security_code":"bad/code"}`, "6-64"},
		{`{"security_code":"oldcode01"}`, "不能与当前安全码相同"},
	} {
		rr := do("POST", "/oldcode01/api/settings", tc.body, oldCookie)
		if rr.Code != 400 || !strings.Contains(rr.Body.String(), tc.want) {
			t.Fatalf("body %s: status=%d resp=%s", tc.body, rr.Code, rr.Body.String())
		}
	}
	if got := securityCodeFromBasePath(p.State.Settings.PanelBasePath); got != "oldcode01" {
		t.Fatalf("invalid request changed security code to %q", got)
	}

	// Change the security code.
	rr = do("POST", "/oldcode01/api/settings", `{"security_code":"newcode_123"}`, oldCookie)
	if rr.Code != 200 {
		t.Fatalf("change code status=%d body=%s", rr.Code, rr.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["security_code"] != "newcode_123" || resp["base_path"] != "/newcode_123" {
		t.Fatalf("change response wrong: %v", resp)
	}
	var newCookie *http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.Name == sessionCookie {
			newCookie = c
		}
	}
	if newCookie == nil || newCookie.Path != "/newcode_123/" {
		t.Fatalf("new session cookie missing or wrong path: %+v", newCookie)
	}

	// Persisted state.
	st, err := loadState(p.statePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Settings.PanelBasePath != "/newcode_123" {
		t.Fatalf("persisted path = %q", st.Settings.PanelBasePath)
	}

	// Old path is gone; new path works; old cookie is invalid (secret rotated).
	if rr := do("GET", "/oldcode01/", "", nil); rr.Code != 404 {
		t.Fatalf("old path after change status = %d, want 404", rr.Code)
	}
	if rr := do("GET", "/oldcode01/api/settings", "", oldCookie); rr.Code != 404 {
		t.Fatalf("old API path after change status = %d, want 404", rr.Code)
	}
	if rr := do("GET", "/newcode_123/", "", nil); rr.Code != 200 {
		t.Fatalf("new index status = %d", rr.Code)
	}
	if rr := do("GET", "/newcode_123/api/settings", "", oldCookie); rr.Code != 401 {
		t.Fatalf("old session cookie on new path status = %d, want 401", rr.Code)
	}
	if rr := do("GET", "/newcode_123/api/settings", "", newCookie); rr.Code != 200 {
		t.Fatalf("new cookie on new path status=%d body=%s", rr.Code, rr.Body.String())
	}

	// Inner client/snapshot routes strip the dynamic base correctly.
	rr = do("POST", "/newcode_123/api/clients/not-found/unknown", `{}`, newCookie)
	if rr.Code != 404 || !strings.Contains(rr.Body.String(), "unknown action") {
		t.Fatalf("client item routing status=%d body=%s", rr.Code, rr.Body.String())
	}

	// Setting a custom legacy-style path explicitly is still allowed (never force-rotated).
	rr = do("POST", "/newcode_123/api/settings", `{"security_code":"myoldcode"}`, newCookie)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"base_path":"/myoldcode"`) {
		t.Fatalf("set legacy path status=%d body=%s", rr.Code, rr.Body.String())
	}
	if rr := do("GET", "/myoldcode/", "", nil); rr.Code != 200 {
		t.Fatalf("legacy path status after explicit set = %d", rr.Code)
	}
	if code, generated := ensureSecurityCode(&p.State.Settings); generated || code != "myoldcode" {
		t.Fatalf("ensureSecurityCode changed explicit legacy path: code=%q generated=%v", code, generated)
	}
}
