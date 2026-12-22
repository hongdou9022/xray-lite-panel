package main

import (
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
func buildXrayConfig(st *State) map[string]any {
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
			"listen":         "0.0.0.0",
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
	return cfg
}

func apiAddr(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }
