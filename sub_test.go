package main

import (
	"net/url"
	"strings"
	"testing"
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

	// Without an explicit group name, the client name is used for both hints.
	c2 := &Client{Name: "dan", Token: "tok"}
	u2, err := url.Parse(subLinkForClient(s, c2))
	if err != nil {
		t.Fatal(err)
	}
	if u2.Query().Get("remarks") != "dan" || u2.Fragment != "dan" {
		t.Fatalf("fallback group hints wrong: %s", subLinkForClient(s, c2))
	}
}
