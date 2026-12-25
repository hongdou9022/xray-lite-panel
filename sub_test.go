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

func TestSubLinkGroupRemarksAndFragment(t *testing.T) {
	s := Settings{SubPublicBase: "https://xrsub.example.com:8443", SubPath: "/sub/"}
	c := &Client{Name: "dan", Token: "tok", GroupName: "测试 分组#1"}

	link := subLinkForClient(s, c)
	u, err := url.Parse(link)
	if err != nil {
		t.Fatalf("parse sub link: %v (%s)", err, link)
	}
	if u.Path != "/sub/tok" {
		t.Fatalf("path = %q, want /sub/tok", u.Path)
	}
	if got := u.Query().Get("remarks"); got != c.GroupName {
		t.Fatalf("remarks = %q, want %q", got, c.GroupName)
	}
	if u.Fragment != c.GroupName {
		t.Fatalf("fragment = %q, want %q", u.Fragment, c.GroupName)
	}
	if strings.Count(link, "#") != 1 || !strings.Contains(link, "%23") {
		t.Fatalf("group name should be URL-encoded with one #fragment delimiter: %s", link)
	}

	// Adding a query parameter must keep it before the #group fragment.
	clash := appendQuery(link, "format=clash")
	cu, err := url.Parse(clash)
	if err != nil {
		t.Fatalf("parse clash link: %v (%s)", err, clash)
	}
	if cu.Query().Get("remarks") != c.GroupName || cu.Query().Get("format") != "clash" || cu.Fragment != c.GroupName {
		t.Fatalf("clash link parts wrong: %s", clash)
	}
	if i, j := strings.Index(clash, "&format=clash"), strings.Index(clash, "#"); i < 0 || j < 0 || i > j {
		t.Fatalf("format query must be before fragment: %s", clash)
	}

	// Without an explicit group name, the panel default is used for both hints.
	sDefault := s
	sDefault.DefaultGroupName = "默认分组"
	uDefault, err := url.Parse(subLinkForClient(sDefault, &Client{Name: "dan", Token: "tok"}))
	if err != nil {
		t.Fatal(err)
	}
	if uDefault.Query().Get("remarks") != "默认分组" || uDefault.Fragment != "默认分组" {
		t.Fatalf("default group hints wrong: %s", subLinkForClient(sDefault, &Client{Name: "dan", Token: "tok"}))
	}

	// A per-client group name still overrides the panel default.
	uOverride, err := url.Parse(subLinkForClient(sDefault, c))
	if err != nil {
		t.Fatal(err)
	}
	if uOverride.Query().Get("remarks") != c.GroupName || uOverride.Fragment != c.GroupName {
		t.Fatalf("per-client group should override default: %s", subLinkForClient(sDefault, c))
	}

	// Without either group name, the client name is used for both hints.
	c2 := &Client{Name: "dan", Token: "tok"}
	u2, err := url.Parse(subLinkForClient(s, c2))
	if err != nil {
		t.Fatal(err)
	}
	if u2.Query().Get("remarks") != "dan" || u2.Fragment != "dan" {
		t.Fatalf("fallback group hints wrong: %s", subLinkForClient(s, c2))
	}
}

func TestSubscriptionFilenameHeader(t *testing.T) {
	rr := httptest.NewRecorder()
	setSubscriptionFilename(rr, "家庭 订阅#1")
	cd := rr.Header().Get("Content-Disposition")
	want := "filename*=UTF-8''%E5%AE%B6%E5%BA%AD%20%E8%AE%A2%E9%98%85%231"
	if !strings.Contains(cd, "attachment;") || !strings.Contains(cd, want) || !strings.Contains(cd, `filename="subscription"`) {
		t.Fatalf("unexpected Content-Disposition: %q", cd)
	}
	rr = httptest.NewRecorder()
	setSubscriptionFilename(rr, "dan\r\nX-Injected: 1")
	cd = rr.Header().Get("Content-Disposition")
	if strings.ContainsAny(cd, "\r\n") || !strings.Contains(cd, `filename="danX-Injected__1"`) || !strings.Contains(cd, "filename*=UTF-8''danX-Injected%3A%201") {
		t.Fatalf("header injection not sanitized: %q", cd)
	}
	rr = httptest.NewRecorder()
	setSubscriptionFilename(rr, "   ")
	if cd := rr.Header().Get("Content-Disposition"); cd != "" {
		t.Fatalf("blank name should not set header: %q", cd)
	}
}

func TestSettingsDefaultGroupName(t *testing.T) {
	p := makeTestPanel(t, time.Now().Unix())
	post := func(body string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		p.handleSettings(rr, httptest.NewRequest(http.MethodPost, "/api/settings", strings.NewReader(body)))
		return rr
	}

	rr := post(`{"default_group_name":"  默认分组  "}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("save default group status=%d body=%s", rr.Code, rr.Body.String())
	}
	if p.State.Settings.DefaultGroupName != "默认分组" {
		t.Fatalf("default group = %q, want 默认分组", p.State.Settings.DefaultGroupName)
	}

	// Overview should expose the default and reflect it in both group_effective
	// and each client's generated subscription URL.
	rr = httptest.NewRecorder()
	p.handleOverview(rr, httptest.NewRequest(http.MethodGet, "/api/overview", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("overview status=%d body=%s", rr.Code, rr.Body.String())
	}
	var overview struct {
		Settings struct {
			DefaultGroupName string `json:"default_group_name"`
		} `json:"settings"`
		Clients []struct {
			ID             string `json:"id"`
			GroupName      string `json:"group_name"`
			GroupEffective string `json:"group_effective"`
			SubURL         string `json:"sub_url"`
		} `json:"clients"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &overview); err != nil {
		t.Fatal(err)
	}
	if overview.Settings.DefaultGroupName != "默认分组" {
		t.Fatalf("overview default group = %q", overview.Settings.DefaultGroupName)
	}
	found := false
	for _, c := range overview.Clients {
		if c.ID != p.State.Clients[0].ID {
			continue
		}
		found = true
		if c.GroupName != "" || c.GroupEffective != "默认分组" {
			t.Fatalf("client group effective wrong: %+v", c)
		}
		u, err := url.Parse(c.SubURL)
		if err != nil || u.Query().Get("remarks") != "默认分组" || u.Fragment != "默认分组" {
			t.Fatalf("client sub_url does not use default group: %s", c.SubURL)
		}
	}
	if !found {
		t.Fatal("test client missing from overview")
	}

	// Invalid (too long) names are rejected without changing the setting.
	rr = post(`{"default_group_name":"` + strings.Repeat("x", 41) + `"}`)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("long default group status=%d, want 400", rr.Code)
	}
	if p.State.Settings.DefaultGroupName != "默认分组" {
		t.Fatalf("invalid save changed default group: %q", p.State.Settings.DefaultGroupName)
	}

	// Empty value clears the default and falls back to each client's name.
	rr = post(`{"default_group_name":""}`)
	if rr.Code != http.StatusOK || p.State.Settings.DefaultGroupName != "" {
		t.Fatalf("clear default group status=%d value=%q", rr.Code, p.State.Settings.DefaultGroupName)
	}
	if got := effectiveGroupName(p.State.Clients[0], p.State.Settings.DefaultGroupName); got != p.State.Clients[0].Name {
		t.Fatalf("fallback after clearing = %q, want client name", got)
	}
}
