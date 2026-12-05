package profile

import (
	"encoding/json"
	"strings"
)

var xhttpExtraKeys = keySet(
	"host", "path", "mode", "headers", "xPaddingBytes", "xPaddingObfsMode",
	"xPaddingKey", "xPaddingHeader", "xPaddingPlacement", "xPaddingMethod",
	"uplinkHTTPMethod", "sessionIDPlacement", "sessionIDKey", "sessionIDTable",
	"sessionIDLength", "seqPlacement", "seqKey", "uplinkDataPlacement",
	"uplinkDataKey", "uplinkChunkSize", "noGRPCHeader", "noSSEHeader",
	"scMaxEachPostBytes", "scMinPostsIntervalMs", "scMaxBufferedPosts",
	"scStreamUpServerSecs", "serverMaxHeaderBytes", "xmux", "downloadSettings",
	"h2Params",
)

func keySet(keys ...string) map[string]bool {
	set := make(map[string]bool, len(keys))
	for _, key := range keys {
		set[key] = true
	}
	return set
}

func validateXHTTPExtra(raw json.RawMessage, endpoint, security string, nested bool) error {
	object, err := decodeObject(raw)
	if err != nil {
		return errInvalidURI
	}
	for key := range object {
		if !xhttpExtraKeys[key] {
			return errInvalidURI
		}
	}
	for _, key := range []string{"host", "path", "mode"} {
		value, ok, err := objectString(raw, key)
		if err != nil || ok && key == "path" && value == "" {
			return errInvalidURI
		}
	}
	if err := validateHTTPHeaders(object["headers"]); err != nil {
		return err
	}
	if rawDownload, ok := object["downloadSettings"]; ok {
		if nested || security == "none" || validateDownloadSettings(rawDownload, endpoint, security) != nil {
			return errInvalidURI
		}
		mode, _, err := objectString(raw, "mode")
		if err != nil || mode == "stream-one" {
			return errInvalidURI
		}
	}
	return nil
}

func validateHTTPHeaders(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	var headers map[string]string
	if json.Unmarshal(raw, &headers) != nil || headers == nil {
		return errInvalidURI
	}
	for key, value := range headers {
		if key == "" || strings.EqualFold(key, "host") || !safeHeaderText(key) || !safeHeaderText(value) {
			return errInvalidURI
		}
		for _, r := range key {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", r)) {
				return errInvalidURI
			}
		}
	}
	return nil
}

func safeHeaderText(value string) bool {
	for _, r := range value {
		if r == '\r' || r == '\n' || r == 0 || r == 0x7f {
			return false
		}
	}
	return safeText(value)
}

var downloadStreamKeys = keySet(
	"address", "port", "network", "security", "tlsSettings", "realitySettings",
	"tcpSettings", "rawSettings", "wsSettings", "xhttpSettings", "splithttpSettings",
)

func validateDownloadSettings(raw json.RawMessage, endpoint, security string) error {
	object, err := decodeObject(raw)
	if err != nil {
		return errInvalidURI
	}
	for key := range object {
		if !downloadStreamKeys[key] {
			return errInvalidURI
		}
	}
	if value, ok := object["address"]; ok {
		var address string
		if json.Unmarshal(value, &address) != nil || !safeText(address) || !strings.EqualFold(address, endpoint) {
			return errInvalidURI
		}
	}
	if value, ok := object["port"]; ok {
		var port uint16
		if json.Unmarshal(value, &port) != nil || port == 0 {
			return errInvalidURI
		}
	}

	network := "tcp"
	if value, ok := object["network"]; ok {
		if json.Unmarshal(value, &network) != nil {
			return errInvalidURI
		}
	}
	transport := "tcp"
	switch network {
	case "tcp", "raw":
	case "ws", "websocket":
		transport = "ws"
	case "xhttp", "splithttp":
		transport = "xhttp"
	default:
		return errInvalidURI
	}

	configuredSecurity, ok := object["security"]
	var nestedSecurity string
	if !ok || json.Unmarshal(configuredSecurity, &nestedSecurity) != nil || nestedSecurity != security {
		return errInvalidURI
	}
	switch security {
	case "tls":
		if _, ok := object["realitySettings"]; ok {
			return errInvalidURI
		}
		if value, ok := object["tlsSettings"]; ok && validateTLSSettings(value) != nil {
			return errInvalidURI
		}
	case "reality":
		if _, ok := object["tlsSettings"]; ok {
			return errInvalidURI
		}
		if value, ok := object["realitySettings"]; !ok || validateRealitySettings(value) != nil {
			return errInvalidURI
		}
	case "none":
		if _, ok := object["tlsSettings"]; ok {
			return errInvalidURI
		}
		if _, ok := object["realitySettings"]; ok {
			return errInvalidURI
		}
	default:
		return errInvalidURI
	}
	if security == "reality" && transport == "ws" {
		return errInvalidURI
	}

	for _, key := range []string{"tcpSettings", "rawSettings"} {
		if value, ok := object[key]; ok && (transport != "tcp" || validateTCPSettings(value) != nil) {
			return errInvalidURI
		}
	}
	if value, ok := object["wsSettings"]; ok && (transport != "ws" || validateWSSettings(value) != nil) {
		return errInvalidURI
	}
	for _, key := range []string{"xhttpSettings", "splithttpSettings"} {
		if value, ok := object[key]; ok && (transport != "xhttp" || validateXHTTPExtra(value, endpoint, security, true) != nil) {
			return errInvalidURI
		}
	}
	if object["rawSettings"] != nil && object["tcpSettings"] != nil ||
		object["xhttpSettings"] != nil && object["splithttpSettings"] != nil {
		return errInvalidURI
	}
	return nil
}

func validateTLSSettings(raw json.RawMessage) error {
	object, err := decodeObject(raw)
	if err != nil {
		return errInvalidURI
	}
	allowed := keySet(
		"serverName", "alpn", "fingerprint", "minVersion", "maxVersion", "cipherSuites",
		"enableSessionResumption", "pinnedPeerCertSha256", "verifyPeerCertByName", "echConfigList",
	)
	for key, value := range object {
		if !allowed[key] {
			return errInvalidURI
		}
		if key == "alpn" {
			var alpn []string
			if json.Unmarshal(value, &alpn) != nil {
				return errInvalidURI
			}
			for _, protocol := range alpn {
				if !safeText(protocol) {
					return errInvalidURI
				}
			}
			continue
		}
		if key == "enableSessionResumption" {
			var enabled bool
			if json.Unmarshal(value, &enabled) != nil {
				return errInvalidURI
			}
			continue
		}
		var text string
		if json.Unmarshal(value, &text) != nil || !safeText(text) {
			return errInvalidURI
		}
		if key == "fingerprint" && (strings.EqualFold(text, "unsafe") || strings.EqualFold(text, "hellogolang")) {
			return errInvalidURI
		}
		if key == "minVersion" && text != "1.2" && text != "1.3" {
			return errInvalidURI
		}
	}
	return nil
}

func validateRealitySettings(raw json.RawMessage) error {
	object, err := decodeObject(raw)
	if err != nil {
		return errInvalidURI
	}
	allowed := keySet("fingerprint", "serverName", "password", "publicKey", "shortId", "mldsa65Verify", "spiderX")
	for key, value := range object {
		if !allowed[key] {
			return errInvalidURI
		}
		var text string
		if json.Unmarshal(value, &text) != nil || !safeText(text) {
			return errInvalidURI
		}
		if key == "fingerprint" && (strings.EqualFold(text, "unsafe") || strings.EqualFold(text, "hellogolang")) {
			return errInvalidURI
		}
	}
	if _, hasPassword := object["password"]; hasPassword && object["publicKey"] != nil {
		return errInvalidURI
	}
	return nil
}

func validateTCPSettings(raw json.RawMessage) error {
	object, err := decodeObject(raw)
	if err != nil {
		return errInvalidURI
	}
	for key, value := range object {
		switch key {
		case "acceptProxyProtocol":
			var enabled bool
			if json.Unmarshal(value, &enabled) != nil {
				return errInvalidURI
			}
		case "header":
			header, err := decodeObject(value)
			if err != nil {
				return errInvalidURI
			}
			for k := range header {
				if k != "type" && k != "request" && k != "response" {
					return errInvalidURI
				}
			}
			if validateHeaderBlock(header["request"]) != nil || validateHeaderBlock(header["response"]) != nil {
				return errInvalidURI
			}
		default:
			return errInvalidURI
		}
	}
	return nil
}

func validateHeaderBlock(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	object, err := decodeObject(raw)
	if err != nil {
		return errInvalidURI
	}
	for key, value := range object {
		switch key {
		case "version", "method", "path", "status", "reason":
			var text string
			if json.Unmarshal(value, &text) != nil || !safeHeaderText(text) {
				return errInvalidURI
			}
		case "headers":
			if validateHTTPHeaders(value) != nil {
				return errInvalidURI
			}
		default:
			return errInvalidURI
		}
	}
	return nil
}

func validateWSSettings(raw json.RawMessage) error {
	object, err := decodeObject(raw)
	if err != nil {
		return errInvalidURI
	}
	allowed := keySet("host", "path", "headers", "acceptProxyProtocol", "heartbeatPeriod")
	for key, value := range object {
		if !allowed[key] {
			return errInvalidURI
		}
		if key == "headers" {
			if validateHTTPHeaders(value) != nil {
				return errInvalidURI
			}
			continue
		}
		if key == "acceptProxyProtocol" {
			var enabled bool
			if json.Unmarshal(value, &enabled) != nil {
				return errInvalidURI
			}
			continue
		}
		if key == "heartbeatPeriod" {
			var period uint32
			if json.Unmarshal(value, &period) != nil {
				return errInvalidURI
			}
			continue
		}
		var text string
		if json.Unmarshal(value, &text) != nil || !safeHeaderText(text) {
			return errInvalidURI
		}
	}
	return nil
}
