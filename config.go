package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

func trimSlashes(s string) string { return strings.Trim(s, "/") }

func deepCopy(v any) any {
	switch t := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, vv := range t {
			m[k] = deepCopy(vv)
		}
		return m
	case []any:
		s := make([]any, len(t))
		for i, vv := range t {
			s[i] = deepCopy(vv)
		}
		return s
	default:
		return v
	}
}

// activeSignature is a stable summary of which clients should currently be
// present in the Xray config. When it changes, the config is rebuilt & reloaded.
func activeSignature(st *State, now int64) string {
	var b strings.Builder
	for _, c := range st.Clients {
		if c.Status(now) == "active" {
			b.WriteString(c.Name)
			b.WriteString("@")
			b.WriteString(c.Inbound)
			b.WriteString(";")
		}
	}
	return b.String()
}

// buildXrayConfig renders the full Xray config.json from the panel state.
func buildXrayConfig(st *State) (map[string]any, error) {
	now := time.Now().Unix()
	apiPort := st.Settings.APIPort

	// Local API inbound used for StatsService (traffic accounting).
	inbounds := []any{
		map[string]any{
			"tag":      "api",
			"listen":   "127.0.0.1",
			"port":     apiPort,
			"protocol": "tunnel",
			"settings": map[string]any{"rewriteAddress": "127.0.0.1"},
		},
	}

	for _, def := range st.Inbounds {
		if def == nil || !def.Enable {
			continue
		}
		clients := make([]any, 0, len(st.Clients))
		for _, c := range st.Clients {
			if c.Inbound != def.Key || c.Status(now) != "active" {
				continue
			}
			entry := map[string]any{"id": c.ID, "email": c.Name}
			switch def.Protocol {
			case "vless":
				if def.Share.Flow != "" {
					entry["flow"] = def.Share.Flow
				}
			case "vmess":
				entry["alterId"] = 0
			}
			clients = append(clients, entry)
		}

		settings, _ := deepCopy(def.Settings).(map[string]any)
		if settings == nil {
			settings = map[string]any{}
		}
		settings["clients"] = clients
		if def.Protocol == "vless" {
			settings["decryption"] = "none"
		}

		stream, _ := deepCopy(def.StreamSettings).(map[string]any)
		if stream == nil {
			stream = map[string]any{}
		}
		sniffing, _ := deepCopy(def.Sniffing).(map[string]any)
		if sniffing == nil {
			sniffing = map[string]any{}
		}

		inbounds = append(inbounds, map[string]any{
			"tag":            fmt.Sprintf("in-%d-%s", def.Port, def.Protocol),
			"listen":         def.effectiveListen(),
			"port":           def.Port,
			"protocol":       def.Protocol,
			"settings":       settings,
			"streamSettings": stream,
			"sniffing":       sniffing,
		})
	}

	cfg := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"api": map[string]any{
			"tag":      "api",
			"services": []string{"HandlerService", "LoggerService", "StatsService", "RoutingService"},
		},
		"stats": map[string]any{},
		"policy": map[string]any{
			"levels": map[string]any{
				"0": map[string]any{"statsUserUplink": true, "statsUserDownlink": true},
			},
			"system": map[string]any{"statsInboundUplink": true, "statsInboundDownlink": true},
		},
		"dns": map[string]any{
			"servers":       []string{"1.1.1.1", "8.8.8.8"},
			"queryStrategy": "UseIPv4",
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules": []any{
				map[string]any{"type": "field", "inboundTag": []string{"api"}, "outboundTag": "api"},
				map[string]any{"type": "field", "ip": []string{"geoip:private"}, "outboundTag": "block"},
				map[string]any{"type": "field", "protocol": []string{"bittorrent"}, "outboundTag": "block"},
			},
		},
		"inbounds": inbounds,
		"outbounds": []any{
			map[string]any{
				"protocol": "freedom",
				"tag":      "direct",
				"settings": map[string]any{
					"finalRules": []any{
						map[string]any{"action": "block", "ip": []string{"geoip:private"}},
						map[string]any{"action": "allow"},
					},
				},
				"streamSettings": map[string]any{
					"sockopt": map[string]any{"domainStrategy": "UseIPv4"},
				},
			},
			map[string]any{"protocol": "blackhole", "tag": "block"},
		},
	}
	if err := applyAdvanced(cfg, st.Advanced); err != nil {
		return nil, err
	}
	if err := validateRouting(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// applyAdvanced replaces top-level config sections with user-provided raw JSON.
// The panel-managed pieces (api/stats/policy/inbounds) are never overridable.
func applyAdvanced(cfg map[string]any, adv *AdvancedConfig) error {
	if adv == nil {
		return nil
	}
	if len(adv.Log) > 0 {
		var v any
		if err := json.Unmarshal(adv.Log, &v); err != nil {
			return fmt.Errorf("advanced.log: %w", err)
		}
		cfg["log"] = v
	}
	if len(adv.DNS) > 0 {
		var v any
		if err := json.Unmarshal(adv.DNS, &v); err != nil {
			return fmt.Errorf("advanced.dns: %w", err)
		}
		cfg["dns"] = v
	}
	if len(adv.Outbounds) > 0 {
		var v []any
		if err := json.Unmarshal(adv.Outbounds, &v); err != nil || len(v) == 0 {
			return fmt.Errorf("advanced.outbounds: must be a non-empty JSON array")
		}
		for i, o := range v {
			m, ok := o.(map[string]any)
			if !ok {
				return fmt.Errorf("advanced.outbounds[%d]: must be an object", i)
			}
			if _, ok := m["protocol"].(string); !ok {
				return fmt.Errorf("advanced.outbounds[%d]: missing protocol", i)
			}
		}
		cfg["outbounds"] = v
	}
	if len(adv.Routing) > 0 {
		var rt map[string]any
		if err := json.Unmarshal(adv.Routing, &rt); err != nil || rt == nil {
			return fmt.Errorf("advanced.routing: must be a JSON object")
		}
		rules, _ := rt["rules"].([]any)
		hasAPI := false
		for _, r := range rules {
			rm, ok := r.(map[string]any)
			if !ok {
				continue
			}
			if tags, ok := rm["inboundTag"].([]any); ok {
				for _, t := range tags {
					if s, ok := t.(string); ok && s == "api" {
						hasAPI = true
					}
				}
			}
		}
		if !hasAPI {
			// Keep the API rule first so StatsService stays reachable.
			apiRule := map[string]any{"type": "field", "inboundTag": []any{"api"}, "outboundTag": "api"}
			rules = append([]any{apiRule}, rules...)
		}
		rt["rules"] = rules
		cfg["routing"] = rt
	}
	return nil
}

// validateRouting ensures every outboundTag referenced by routing rules exists.
func validateRouting(cfg map[string]any) error {
	tags := map[string]bool{"api": true}
	if obs, ok := cfg["outbounds"].([]any); ok {
		for _, o := range obs {
			if m, ok := o.(map[string]any); ok {
				if tag, ok := m["tag"].(string); ok && tag != "" {
					tags[tag] = true
				}
			}
		}
	}
	rt, _ := cfg["routing"].(map[string]any)
	if rt == nil {
		return nil
	}
	rules, _ := rt["rules"].([]any)
	for i, r := range rules {
		rm, ok := r.(map[string]any)
		if !ok {
			return fmt.Errorf("routing.rules[%d]: must be an object", i)
		}
		if tag, ok := rm["outboundTag"].(string); ok && tag != "" && !tags[tag] {
			return fmt.Errorf("routing.rules[%d]: outboundTag %q not found in outbounds", i, tag)
		}
	}
	return nil
}

func apiAddr(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }
