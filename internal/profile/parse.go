package profile

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Profile stores the original VLESS share URI as its durable representation.
// Name is the percent-decoded URI fragment and may be edited independently by
// the UI without changing the connection settings.
type Profile struct {
	URI  string `json:"uri"`
	Name string `json:"name"`
}

type parsedURI struct {
	id         string
	host       string
	port       uint16
	network    string
	security   string
	encryption string
	flow       string
	flowSet    bool

	transportHost    string
	transportHostSet bool
	path             string
	pathSet          bool
	headerType       string
	mode             string
	modeSet          bool
	extra            json.RawMessage
	fp               string
	sni              string
	alpn             string
	ech              string
	pcs              string
	vcn              string
	pbk              string
	sid              string
	pqv              string
	spx              string
	values           map[string]string
	present          map[string]bool
}

var errInvalidURI = errors.New("invalid VLESS URI")

// Parse validates a VLESS sharing URI and returns it unchanged in Profile.URI.
// Core-specific encryption syntax is deliberately preserved verbatim for Xray
// to validate when it loads the generated configuration.
func Parse(raw string) (Profile, error) {
	_, name, err := parseURI(raw)
	if err != nil {
		return Profile{}, err
	}
	return Profile{URI: raw, Name: name}, nil
}

func parseURI(raw string) (parsedURI, string, error) {
	var out parsedURI
	if raw == "" || len(raw) > 1<<20 || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "\r\n\t ") {
		return out, "", errInvalidURI
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "vless" || u.Opaque != "" || u.User == nil {
		return out, "", errInvalidURI
	}
	if u.User.String() == "" {
		return out, "", errInvalidURI
	}
	if _, hasPassword := u.User.Password(); hasPassword {
		return out, "", errInvalidURI
	}
	id := u.User.Username()
	if !validUUID(id) || u.Path != "" || u.RawPath != "" {
		return out, "", errInvalidURI
	}
	host := u.Hostname()
	portText := u.Port()
	if host == "" || portText == "" || !validEndpointHost(host) {
		return out, "", errInvalidURI
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return out, "", errInvalidURI
	}

	params := make(map[string]string)
	present := make(map[string]bool)
	if u.RawQuery != "" {
		for _, part := range strings.Split(u.RawQuery, "&") {
			if part == "" {
				return out, "", errInvalidURI
			}
			keyRaw, valueRaw, hasValue := strings.Cut(part, "=")
			key, err := url.PathUnescape(keyRaw)
			if err != nil || key == "" {
				return out, "", errInvalidURI
			}
			value := ""
			if hasValue {
				value, err = url.PathUnescape(valueRaw)
				if err != nil {
					return out, "", errInvalidURI
				}
			}
			if present[key] {
				return out, "", errInvalidURI
			}
			present[key], params[key] = true, value
		}
	}
	for key := range params {
		if !supportedOption(key) {
			return out, "", errInvalidURI
		}
		if key != "extra" && !safeText(params[key]) {
			return out, "", errInvalidURI
		}
	}

	transport := "tcp"
	if present["type"] {
		transport = params["type"]
		if transport == "" {
			return out, "", errInvalidURI
		}
	}
	switch transport {
	case "tcp", "raw":
		out.network = "tcp"
	case "ws":
		out.network = "websocket"
	case "xhttp":
		out.network = "splithttp"
	default:
		return out, "", errInvalidURI
	}
	headerType := params["headerType"]
	if !present["headerType"] {
		headerType = "none"
	}
	if out.network == "tcp" {
		if headerType != "none" && headerType != "http" {
			return out, "", errInvalidURI
		}
		if headerType != "http" && (present["host"] || present["path"]) {
			return out, "", errInvalidURI
		}
	} else if present["headerType"] {
		return out, "", errInvalidURI
	}
	out.headerType = headerType

	security := "none"
	if present["security"] {
		security = params["security"]
	}
	if security == "" || security != "none" && security != "tls" && security != "reality" {
		return out, "", errInvalidURI
	}
	if present["encryption"] && params["encryption"] == "" {
		return out, "", errInvalidURI
	}
	if present["fp"] && params["fp"] == "" {
		return out, "", errInvalidURI
	}
	if present["sni"] && params["sni"] == "" {
		return out, "", errInvalidURI
	}
	if present["alpn"] && params["alpn"] == "" {
		return out, "", errInvalidURI
	}
	if present["path"] && params["path"] == "" {
		return out, "", errInvalidURI
	}

	if out.network == "tcp" && (present["mode"] || present["extra"]) ||
		out.network == "websocket" && (present["mode"] || present["extra"]) ||
		security == "reality" && out.network == "websocket" {
		return out, "", errInvalidURI
	}
	if security == "tls" && (present["pbk"] || present["sid"] || present["pqv"] || present["spx"]) ||
		security == "reality" && (present["alpn"] || present["ech"] || present["pcs"] || present["vcn"]) ||
		security == "none" && (present["fp"] || present["sni"] || present["alpn"] || present["ech"] ||
			present["pcs"] || present["vcn"] || present["pbk"] || present["sid"] || present["pqv"] || present["spx"]) {
		return out, "", errInvalidURI
	}
	if security == "reality" && (!present["fp"] || !present["pbk"] || params["pbk"] == "") {
		return out, "", errInvalidURI
	}
	if strings.EqualFold(params["fp"], "unsafe") || strings.EqualFold(params["fp"], "hellogolang") {
		return out, "", errInvalidURI
	}

	var name string
	if fragment := u.EscapedFragment(); fragment != "" {
		name, err = url.PathUnescape(fragment)
		if err != nil || !utf8.ValidString(name) {
			return out, "", errInvalidURI
		}
	}

	out.id = id
	out.host = host
	out.port = uint16(port)
	out.security = security
	out.encryption = "none"
	if present["encryption"] {
		out.encryption = params["encryption"]
	}
	out.flow, out.flowSet = params["flow"], present["flow"]
	out.transportHost, out.transportHostSet = params["host"], present["host"]
	out.path, out.pathSet = params["path"], present["path"]
	if (out.network == "websocket" || out.network == "splithttp" || out.headerType == "http") && !out.pathSet {
		out.path = "/"
	}
	out.mode, out.modeSet = params["mode"], present["mode"]
	if out.network == "splithttp" && !out.modeSet {
		out.mode = "auto"
	}
	out.fp = params["fp"]
	if !present["fp"] && security == "tls" {
		out.fp = "chrome"
	}
	out.sni = params["sni"]
	if out.sni == "" && security != "none" {
		out.sni = host
	}
	out.alpn = params["alpn"]
	out.ech, out.pcs, out.vcn = params["ech"], params["pcs"], params["vcn"]
	out.pbk, out.sid, out.pqv, out.spx = params["pbk"], params["sid"], params["pqv"], params["spx"]
	out.values, out.present = params, present
	if out.network == "splithttp" && present["extra"] {
		if len(params["extra"]) > 1<<20 || !safeText(params["extra"]) {
			return out, "", errInvalidURI
		}
		out.extra = json.RawMessage(params["extra"])
		if err := validateXHTTPExtra(out.extra, host, security, false); err != nil {
			return out, "", errInvalidURI
		}
		if !out.transportHostSet {
			if inner, ok, err := objectString(out.extra, "host"); err != nil {
				return out, "", errInvalidURI
			} else if ok {
				out.transportHost = inner
				out.transportHostSet = true
			}
		}
		if !out.pathSet {
			if inner, ok, err := objectString(out.extra, "path"); err != nil {
				return out, "", errInvalidURI
			} else if ok && inner != "" {
				out.path = inner
			}
		}
		if !out.modeSet {
			if inner, ok, err := objectString(out.extra, "mode"); err != nil {
				return out, "", errInvalidURI
			} else if ok && inner != "" {
				out.mode = inner
			}
		}
		if out.path == "" {
			out.path = "/"
		}
		if out.mode == "" {
			out.mode = "auto"
		}
		if out.mode == "stream-one" {
			if object, err := decodeObject(out.extra); err == nil {
				if _, hasDownload := object["downloadSettings"]; hasDownload {
					return out, "", errInvalidURI
				}
			}
		}
	}
	return out, name, nil
}

func supportedOption(key string) bool {
	switch key {
	case "type", "encryption", "flow", "security", "path", "host", "mode", "extra", "headerType",
		"fp", "sni", "alpn", "ech", "pcs", "vcn", "pbk", "sid", "pqv", "spx":
		return true
	default:
		return false
	}
}

func validUUID(id string) bool {
	if len(id) > 0 && len(id) <= 30 {
		return safeText(id)
	}
	if len(id) == 32 {
		for _, r := range id {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				return false
			}
		}
		return true
	}
	if len(id) != 36 {
		return false
	}
	for i, r := range id {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				return false
			}
		}
	}
	return true
}

func validEndpointHost(host string) bool {
	if !safeText(host) || strings.ContainsAny(host, "/\\%[]") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return true
	}
	if strings.Contains(host, ":") || len(host) > 253 || host[0] == '.' || host[len(host)-1] == '.' {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

func safeText(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return utf8.ValidString(s)
}

func objectString(raw json.RawMessage, key string) (string, bool, error) {
	object, err := decodeObject(raw)
	if err != nil {
		return "", false, err
	}
	value, ok := object[key]
	if !ok {
		return "", false, nil
	}
	var text string
	if err := json.Unmarshal(value, &text); err != nil || !safeText(text) {
		return "", false, errInvalidURI
	}
	return text, true, nil
}

func decodeObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	var object map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &object) != nil || object == nil {
		return nil, errInvalidURI
	}
	return object, nil
}
