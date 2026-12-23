package main

import (
	"log"
	"regexp"
	"strings"
)

// legacyPanelSecurityCode was the old hard-coded panel URL prefix. Existing
// installations still using it are transparently migrated to a random code on
// startup; it is also rejected when the admin sets a new code in the UI.
const legacyPanelSecurityCode = "legacycode"

var securityCodeRe = regexp.MustCompile(`^[A-Za-z0-9_-]{6,64}$`)

func securityCodeFromBasePath(base string) string {
	return strings.Trim(strings.TrimSpace(base), "/")
}

func generateSecurityCode() string {
	return randomHex(8) // 16 lowercase hex chars, 64 bits of randomness
}

// ensureSecurityCode returns the active panel security code. Fresh installs
// (empty panel_base_path) and installations still on the legacy fixed path get
// a freshly generated random code. Existing custom codes are kept as-is.
func ensureSecurityCode(s *Settings) (code string, generated bool) {
	if s == nil {
		return "", false
	}
	code = securityCodeFromBasePath(s.PanelBasePath)
	if code == "" || strings.EqualFold(code, legacyPanelSecurityCode) {
		code = generateSecurityCode()
		generated = true
	}
	s.PanelBasePath = "/" + code
	return code, generated
}

// logPanelSecurityCode prints the entry code so `docker logs <container>` tells
// the operator where the panel lives right after the container is created.
func logPanelSecurityCode(base string, generated bool) {
	code := securityCodeFromBasePath(base)
	log.Printf("========================================================")
	if generated {
		log.Printf("已自动生成面板安全码: %s", code)
	} else {
		log.Printf("面板安全码: %s", code)
	}
	log.Printf("PANEL_SECURITY_CODE=%s", code)
	log.Printf("面板访问路径: /%s/", code)
	log.Printf("修改安全码: 登录面板 → 设置；忘记时可在容器日志查看")
	log.Printf("========================================================")
}
