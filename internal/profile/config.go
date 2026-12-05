package profile

import (
	"encoding/json"
	"errors"
)

var errInvalidConfig = errors.New("cannot build Xray configuration from profile")

// Config builds a minimal Xray configuration for the profile. The local mixed
// inbound binds only to loopback; TLS verification remains enabled by default.
func (p Profile) Config(port uint16) ([]byte, error) {
	if port == 0 {
		return nil, errInvalidConfig
	}
	return p.config(map[string]any{
		"tag": "mixed-in", "listen": "127.0.0.1", "port": port, "protocol": "mixed",
		"settings": map[string]any{"auth": "noauth", "udp": true, "ip": "127.0.0.1"},
	})
}

// TUNConfig adds no local proxy listener. Xray routes IP traffic through the
// same VLESS outbound as Config; the elevated supervisor supplies the names
// of the owned adapter and the verified physical egress interface.
func (p Profile) TUNConfig(adapter, physical string) ([]byte, error) {
	if adapter == "" || physical == "" || adapter == physical || physical == "auto" {
		return nil, errInvalidConfig
	}
	return p.config(map[string]any{
		"tag": "tun-in", "protocol": "tun", "port": 0,
		"settings": map[string]any{
			"name": adapter, "desc": "ZXray", "mtu": 1500,
			"gateway": []string{"198.18.0.1/30", "fd66:7a78:7261:79::1/126"},
			"dns":     []string{"1.1.1.1", "1.0.0.1"},
			// More specific than default routes without replacing them.
			"autoSystemRoutingTable": []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"},
			"autoOutboundsInterface": physical,
			"autoSystemWfpBlockLeak": []string{"allexceptlan"},
		},
	})
}

func (p Profile) config(inbound map[string]any) ([]byte, error) {
	parsed, _, err := parseURI(p.URI)
	if err != nil {
		return nil, errInvalidConfig
	}

	user := map[string]any{
		"id":         parsed.id,
		"encryption": parsed.encryption,
	}
	if parsed.flowSet {
		user["flow"] = parsed.flow
	}
	stream := map[string]any{
		"network":  parsed.network,
		"security": parsed.security,
	}
	switch parsed.network {
	case "tcp":
		if parsed.headerType == "http" {
			request := map[string]any{"path": []string{parsed.path}}
			if parsed.transportHostSet {
				request["headers"] = map[string][]string{"Host": []string{parsed.transportHost}}
			}
			stream["tcpSettings"] = map[string]any{
				"header": map[string]any{"type": "http", "request": request},
			}
		} else {
			stream["tcpSettings"] = map[string]any{}
		}
	case "websocket":
		ws := map[string]any{"path": parsed.path}
		if parsed.transportHostSet {
			ws["host"] = parsed.transportHost
		}
		stream["wsSettings"] = ws
	case "splithttp":
		xhttp := map[string]any{
			"path": parsed.path,
			"mode": parsed.mode,
		}
		if parsed.transportHostSet {
			xhttp["host"] = parsed.transportHost
		}
		if len(parsed.extra) != 0 {
			xhttp["extra"] = parsed.extra
		}
		stream["splithttpSettings"] = xhttp
	default:
		return nil, errInvalidConfig
	}

	if parsed.security == "tls" {
		tls := map[string]any{
			"serverName":  parsed.sni,
			"fingerprint": parsed.fp,
		}
		if parsed.values["alpn"] != "" {
			tls["alpn"] = splitALPN(parsed.alpn)
		}
		if parsed.present["ech"] {
			tls["echConfigList"] = parsed.ech
		}
		if parsed.present["pcs"] {
			tls["pinnedPeerCertSha256"] = parsed.pcs
		}
		if parsed.present["vcn"] {
			tls["verifyPeerCertByName"] = parsed.vcn
		}
		stream["tlsSettings"] = tls
	} else if parsed.security == "reality" {
		reality := map[string]any{
			"serverName":  parsed.sni,
			"fingerprint": parsed.fp,
			"password":    parsed.pbk,
			"shortId":     parsed.sid,
		}
		if parsed.present["pqv"] {
			reality["mldsa65Verify"] = parsed.pqv
		}
		if parsed.present["spx"] {
			reality["spiderX"] = parsed.spx
		}
		stream["realitySettings"] = reality
	}

	config := map[string]any{
		"log":      map[string]any{"loglevel": "warning"},
		"inbounds": []any{inbound},
		"outbounds": []any{
			map[string]any{
				"tag":      "proxy",
				"protocol": "vless",
				"settings": map[string]any{
					"vnext": []any{
						map[string]any{
							"address": parsed.host,
							"port":    parsed.port,
							"users":   []any{user},
						},
					},
				},
				"streamSettings": stream,
			},
		},
	}
	encoded, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return nil, errInvalidConfig
	}
	return append(encoded, '\n'), nil
}

func splitALPN(value string) []string {
	parts := make([]string, 0, 2)
	start := 0
	for i := 0; i <= len(value); i++ {
		if i == len(value) || value[i] == ',' {
			parts = append(parts, value[start:i])
			start = i + 1
		}
	}
	return parts
}
