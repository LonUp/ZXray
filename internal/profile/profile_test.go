package profile

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const testID = "685529f0-6235-4fad-86ce-4b2852f0cb55"

func TestParseConfigAndCatalogRoundTrip(t *testing.T) {
	raw := "vless://" + testID + "@node.example:443?type=ws&security=tls&encryption=mlkem768x25519plus.native.1rtt%2Bcustom&flow=xtls-rprx-vision&host=edge%2Bhost.example&path=%2Fstream%2Bone&sni=front.example&alpn=h2%2Chttp%2F1.1&pcs=sha256%3Aabc&vcn=peer.example#My%20Profile%2Bone"
	profile, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if profile.URI != raw || profile.Name != "My Profile+one" {
		t.Fatalf("profile did not preserve URI/name: %#v", profile)
	}
	configBytes, err := profile.Config(10808)
	if err != nil {
		t.Fatalf("Config: %v", err)
	}
	var config map[string]any
	if err := json.Unmarshal(configBytes, &config); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	outbound := config["outbounds"].([]any)[0].(map[string]any)
	settings := outbound["settings"].(map[string]any)
	vnext := settings["vnext"].([]any)[0].(map[string]any)
	user := vnext["users"].([]any)[0].(map[string]any)
	if user["encryption"] != "mlkem768x25519plus.native.1rtt+custom" || user["flow"] != "xtls-rprx-vision" {
		t.Fatalf("VLESS values were not passed through: %#v", user)
	}
	stream := outbound["streamSettings"].(map[string]any)
	if stream["network"] != "websocket" || stream["security"] != "tls" {
		t.Fatalf("unexpected stream settings: %#v", stream)
	}
	tls := stream["tlsSettings"].(map[string]any)
	if tls["serverName"] != "front.example" || tls["fingerprint"] != "chrome" || tls["pinnedPeerCertSha256"] != "sha256:abc" || tls["verifyPeerCertByName"] != "peer.example" {
		t.Fatalf("unexpected TLS mapping: %#v", tls)
	}
	if tls["allowInsecure"] != nil {
		t.Fatal("generated TLS config contains allowInsecure")
	}
	ws := stream["wsSettings"].(map[string]any)
	if ws["host"] != "edge+host.example" || ws["path"] != "/stream+one" {
		t.Fatalf("percent-decoded WebSocket fields changed: %#v", ws)
	}
	inbound := config["inbounds"].([]any)[0].(map[string]any)
	if inbound["protocol"] != "mixed" || inbound["listen"] != "127.0.0.1" || config["log"].(map[string]any)["loglevel"] != "warning" {
		t.Fatalf("unexpected local config: %#v", config)
	}

	path := filepath.Join(t.TempDir(), "state", "profiles.json")
	catalog := Catalog{Manual: []Profile{profile}}
	if err := catalog.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(loaded.Manual) != 1 || loaded.Manual[0] != profile {
		t.Fatalf("catalog changed profile: %#v", loaded)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("catalog is not private: %o", info.Mode().Perm())
	}
}
func TestLoadMissingCatalog(t *testing.T) {
	catalog, err := Load(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil || len(catalog.Manual) != 0 || len(catalog.Subscriptions) != 0 {
		t.Fatalf("missing catalog is not empty: %#v %v", catalog, err)
	}
}

func TestParseListEditAndSubscriptionReplace(t *testing.T) {
	firstURI := "vless://" + testID + "@first.example:443?security=tls#First"
	secondURI := "vless://" + testID + "@second.example:8443?security=reality&fp=chrome&pbk=public&sid=abcd#Second"
	mixed := "vmess://ignored\n" + firstURI + "\ntrojan://ignored"
	profiles, err := ParseList(mixed)
	if err != nil || len(profiles) != 1 || profiles[0].URI != firstURI {
		t.Fatalf("ParseList mixed input: profiles=%#v err=%v", profiles, err)
	}
	if _, err := ParseList(firstURI + "\nvless://broken"); err == nil {
		t.Fatal("malformed VLESS entry did not reject the entire list")
	}
	base64Profiles, err := ParseList(encodeTestBase64(t, firstURI+"\n"+secondURI))
	if err != nil || len(base64Profiles) != 2 {
		t.Fatalf("ParseList base64: profiles=%#v err=%v", base64Profiles, err)
	}

	// Editing is a clean replacement: the canonical URI and generated endpoint
	// both come from the newly parsed value, not stale derived fields.
	editedURI := "vless://" + testID + "@edited.example:9443?security=tls#Edited"
	edited, err := Parse(editedURI)
	if err != nil {
		t.Fatal(err)
	}
	editedConfig, err := edited.Config(10808)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(editedConfig), `"address": "edited.example"`) || edited.URI != editedURI || edited.Name != "Edited" {
		t.Fatalf("edited profile retained old values: %s %#v", editedConfig, edited)
	}

	catalog := Catalog{
		Manual:        []Profile{profiles[0]},
		Subscriptions: []Subscription{{URL: "https://sub.example/feed", Profiles: base64Profiles}},
	}
	replacement, err := ParseList(secondURI)
	if err != nil {
		t.Fatal(err)
	}
	catalog.Subscriptions[0].Profiles = replacement
	path := filepath.Join(t.TempDir(), "catalog.json")
	if err := catalog.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Subscriptions) != 1 || len(loaded.Subscriptions[0].Profiles) != 1 || loaded.Subscriptions[0].Profiles[0].URI != secondURI {
		t.Fatalf("subscription replacement was not durable: %#v", loaded.Subscriptions)
	}
}

func TestSecurityRejectionsAndDefaults(t *testing.T) {
	base := "vless://" + testID + "@node.example:443?security=tls"
	if _, err := Parse("vless://" + testID + "@node.example:443"); err != nil {
		t.Fatalf("security omitted should default to none: %v", err)
	}
	if _, err := Parse("vless://" + testID + "@node.example:443?security=none"); err != nil {
		t.Fatalf("explicit none should be accepted: %v", err)
	}
	if _, err := Parse("vless://" + testID + "@node.example:443?security="); err == nil {
		t.Fatal("accepted explicit empty transport security")
	}
	if _, err := Parse(base + "&encryption="); err == nil {
		t.Fatal("treated explicit empty encryption as absent")
	}
	profile, err := Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	config, err := profile.Config(12345)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(config), `"encryption": "none"`) {
		t.Fatal("omitted encryption did not use Xray's required VLESS default")
	}

	plain, err := Parse("vless://custom@node.example:443?security=none#interop")
	if err != nil {
		t.Fatalf("accepted Xray custom VLESS ID: %v", err)
	}
	plainConfig, err := plain.Config(12345)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plainConfig), `"realitySettings"`) ||
		!strings.Contains(string(plainConfig), `"security": "none"`) ||
		!strings.Contains(string(plainConfig), `"id": "custom"`) {
		t.Fatalf("plain/custom-ID profile mapped incorrectly: %s", plainConfig)
	}

	rawHTTP, err := Parse("vless://" + testID + "@node.example:443?type=tcp&security=none&headerType=http&host=front.example&path=%2Fedge")
	if err != nil {
		t.Fatalf("Parse RAW HTTP header URI: %v", err)
	}
	rawConfig, err := rawHTTP.Config(12345)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(rawConfig, &decoded); err != nil {
		t.Fatal(err)
	}
	rawOutbound := decoded["outbounds"].([]any)[0].(map[string]any)
	rawStream := rawOutbound["streamSettings"].(map[string]any)
	rawTCP := rawStream["tcpSettings"].(map[string]any)
	rawHeader := rawTCP["header"].(map[string]any)
	rawRequest := rawHeader["request"].(map[string]any)
	rawPath := rawRequest["path"].([]any)[0]
	rawHost := rawRequest["headers"].(map[string]any)["Host"].([]any)[0]
	if rawHeader["type"] != "http" || rawPath != "/edge" || rawHost != "front.example" {
		t.Fatalf("RAW HTTP header did not map to Xray: %#v", rawHeader)
	}

	unsafeExtras := []string{
		`{"masterKeyLog":"C:/keys.log"}`,
		`{"downloadSettings":{"address":"localhost","port":80,"network":"tcp","security":"tls"}}`,
		`{"downloadSettings":{"address":"node.example","port":443,"network":"tcp","security":"none"}}`,
		`{"downloadSettings":{"address":"node.example","port":443,"network":"tcp","security":"tls","tlsSettings":{"allowInsecure":true}}}`,
		`{"downloadSettings":{"address":"node.example","port":443,"network":"tcp","security":"tls","tlsSettings":{"certificates":[{"certificateFile":"cert.pem"}]}}}`,
		`{"downloadSettings":{"address":"node.example","port":443,"network":"tcp","security":"tls","tlsSettings":{"masterKeyLog":"keys.log"}}}`,
	}
	for _, extra := range unsafeExtras {
		uri := "vless://" + testID + "@node.example:443?type=xhttp&security=tls&extra=" + urlEscape(extra)
		if _, err := Parse(uri); err == nil {
			t.Errorf("accepted unsafe xhttp extra: %s", extra)
		}
	}
	modeURI := "vless://" + testID + "@node.example:443?type=xhttp&security=tls&mode=stream-one&extra=" + urlEscape(`{"downloadSettings":{"address":"node.example","port":443,"network":"tcp","security":"tls"}}`)
	if _, err := Parse(modeURI); err == nil {
		t.Fatal("accepted downloadSettings in stream-one mode")
	}
	if _, err := Parse("vless://" + testID + "@node.example:443?security=reality&pbk=pub"); err == nil {
		t.Fatal("accepted REALITY without required fingerprint")
	}
}

func TestXHTTPExtraSafeDownloadPassThrough(t *testing.T) {
	extra := `{"xmux":{"maxConcurrency":"1-4"},"downloadSettings":{"address":"node.example","port":443,"network":"tcp","security":"tls","tlsSettings":{"serverName":"node.example"}}}`
	uri := "vless://" + testID + "@node.example:443?type=xhttp&security=tls&path=%2Fapi&mode=stream-up&extra=" + urlEscape(extra)
	profile, err := Parse(uri)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	configBytes, err := profile.Config(10808)
	if err != nil {
		t.Fatalf("Config: %v", err)
	}
	var config map[string]any
	if err := json.Unmarshal(configBytes, &config); err != nil {
		t.Fatal(err)
	}
	outbound := config["outbounds"].([]any)[0].(map[string]any)
	stream := outbound["streamSettings"].(map[string]any)
	if stream["network"] != "splithttp" {
		t.Fatalf("XHTTP transport did not map to Xray: %#v", stream)
	}
	xhttp := stream["splithttpSettings"].(map[string]any)
	if xhttp["path"] != "/api" || xhttp["mode"] != "stream-up" {
		t.Fatalf("XHTTP URI fields changed: %#v", xhttp)
	}
	gotExtra := xhttp["extra"].(map[string]any)
	if gotExtra["downloadSettings"] == nil || gotExtra["xmux"] == nil {
		t.Fatalf("XHTTP extra/download settings were lost: %#v", gotExtra)
	}
}

func TestFetchRejectsNonHTTPSWithoutLeakingAddress(t *testing.T) {
	address := "http://secret.example/subscription?token=hidden"
	_, err := Fetch(context.Background(), address)
	if err == nil || strings.Contains(err.Error(), address) || strings.Contains(err.Error(), "hidden") {
		t.Fatalf("Fetch did not safely reject HTTP: %v", err)
	}
}
func TestParseListRejectsEmptyResponse(t *testing.T) {
	if _, err := ParseList(""); err == nil {
		t.Fatal("accepted an empty subscription response")
	}
}

func encodeTestBase64(t *testing.T, value string) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString([]byte(value))
}

func urlEscape(value string) string {
	const hex = "0123456789ABCDEF"
	var builder strings.Builder
	for _, b := range []byte(value) {
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.ContainsRune("-_.~", rune(b)) {
			builder.WriteByte(b)
		} else {
			builder.WriteByte('%')
			builder.WriteByte(hex[b>>4])
			builder.WriteByte(hex[b&15])
		}
	}
	return builder.String()
}
