package engine

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LonUp/ZXray/internal/profile"
)

const testID = "7493036a-9b96-48de-936c-f9179ab94877"
const marker = "zxray-authorized-loopback-traffic"

type obj = map[string]any

func TestPinnedCoreInterop(t *testing.T) {
	exe := os.Getenv("ZXRAY_TEST_XRAY")
	if exe == "" {
		t.Skip("set ZXRAY_TEST_XRAY to the official pinned Linux binary")
	}
	exe, err := filepath.Abs(exe)
	if err != nil {
		t.Fatal(err)
	}
	version, err := exec.Command(exe, "version").Output()
	if err != nil || !bytes.Contains(version, []byte("Xray 26.11.9")) || !bytes.Contains(version, []byte("676eaf6")) {
		t.Fatalf("unexpected core: %s (%v)", version, err)
	}
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, marker) }))
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()
	// Xray's server defaults block private targets. The isolated test server
	// permits exactly this local TLS endpoint, not the rest of loopback.
	originPort := target.Listener.Addr().(*net.TCPAddr).Port
	testFreedom := obj{"protocol": "freedom", "settings": obj{"finalRules": []obj{
		{"action": "allow", "network": "tcp", "ip": []string{"127.0.0.1/32"}, "port": originPort},
	}}}
	cert := target.TLS.Certificates[0]
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
	tlsServer := obj{"certificates": []obj{{"certificate": strings.Split(strings.TrimSpace(string(certPEM)), "\n"), "key": strings.Split(strings.TrimSpace(string(keyPEM)), "\n")}}}
	pin := sha256.Sum256(cert.Certificate[0])
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	psk, pk := enc(pq.Bytes()), enc(pq.EncapsulationKey().Bytes())
	xpriv, xpub := enc(priv.Bytes()), enc(priv.PublicKey().Bytes())

	for _, tc := range []struct {
		name, network, security, mask, rtt, flow     string
		x25519, padding, networkRecovery, invalidPin bool
	}{
		{name: "legacy-none-tcp", network: "tcp", networkRecovery: true},
		{name: "native-1rtt-mlkem-raw", network: "raw", mask: "native", rtt: "1rtt"},
		{name: "native-0rtt-mlkem-tls", network: "tcp", security: "tls", mask: "native", rtt: "0rtt"},
		{name: "xorpub-1rtt-ws", network: "ws", mask: "xorpub", rtt: "1rtt", padding: true},
		{name: "xorpub-0rtt-xhttp", network: "xhttp", mask: "xorpub", rtt: "0rtt"},
		{name: "random-1rtt-vision", network: "raw", mask: "random", rtt: "1rtt", flow: "xtls-rprx-vision"},
		{name: "random-0rtt-x25519-key", network: "tcp", mask: "random", rtt: "0rtt", x25519: true},
		{name: "reality-vision", network: "tcp", security: "reality", flow: "xtls-rprx-vision"},
		{name: "tls-certificate-pin-mismatch", network: "tcp", security: "tls", mask: "native", rtt: "1rtt", invalidPin: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			remotePort := freePort(t)
			clientPort := freePort(t)
			serverAccount := obj{"id": testID, "flow": tc.flow}
			serverStream := obj{"network": tc.network}
			q := url.Values{"type": {tc.network}}
			if tc.flow != "" {
				q.Set("flow", tc.flow)
			}
			decryption, encryption := "none", "none"
			if tc.mask != "" {
				secret, pub := psk, pk
				if tc.x25519 {
					secret, pub = xpriv, xpub
				}
				ttl := "0s"
				if tc.rtt == "0rtt" {
					ttl = "60s"
				}
				serverPrefix := "mlkem768x25519plus." + tc.mask + "." + ttl + "."
				clientPrefix := "mlkem768x25519plus." + tc.mask + "." + tc.rtt + "."
				if tc.padding {
					serverPrefix += "100-35-35."
					clientPrefix += "100-37-37."
				}
				decryption, encryption = serverPrefix+secret, clientPrefix+pub
				q.Set("encryption", encryption)
			}
			if tc.network == "ws" || tc.network == "xhttp" {
				q.Set("path", "/luxy")
				serverStream[tc.network+"Settings"] = obj{"path": "/luxy"}
			}
			if tc.network == "xhttp" {
				q.Set("mode", "packet-up")
				q.Set("extra", `{"xPaddingBytes":"100-200"}`)
			}
			if tc.security != "" {
				serverStream["security"] = tc.security
				q.Set("security", tc.security)
			}
			if tc.security == "tls" {
				serverStream["tlsSettings"] = tlsServer
				q.Set("sni", "example.com")
				q.Set("pcs", hex.EncodeToString(pin[:]))
				if tc.invalidPin {
					q.Set("pcs", strings.Repeat("0", 64))
				}
			}
			if tc.security == "reality" {
				serverStream["realitySettings"] = obj{"target": target.Listener.Addr().String(), "serverNames": []string{"example.com"}, "privateKey": xpriv, "shortIds": []string{"0123456789abcdef"}}
				q.Set("sni", "example.com")
				q.Set("fp", "chrome")
				q.Set("pbk", xpub)
				q.Set("sid", "0123456789abcdef")
			}
			serverConfig := marshal(t, obj{"log": obj{"loglevel": "warning"}, "inbounds": []obj{{"listen": "127.0.0.1", "port": remotePort, "protocol": "vless", "settings": obj{"clients": []obj{serverAccount}, "decryption": decryption}, "streamSettings": serverStream}}, "outbounds": []obj{testFreedom}})
			raw := fmt.Sprintf("vless://%s@127.0.0.1:%d?%s#interop", testID, remotePort, q.Encode())
			parsed, err := profile.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			dut, err := parsed.Config(clientPort)
			if err != nil {
				t.Fatal(err)
			}
			if got := findEncryption(t, dut); got != encryption {
				t.Fatal("JSON did not preserve the exact encryption input")
			}
			cliValidate(t, exe, dut, true)
			if tc.security == "reality" && os.Getenv("ZXRAY_TEST_REALITY") == "" {
				t.Log("REALITY JSON validated; set ZXRAY_TEST_REALITY=1 to also run its local TLS camouflage fixture")
				return
			}
			server := launch(t, exe, remotePort, serverConfig)
			client := launch(t, exe, clientPort, dut)
			defer client.Stop()
			if tc.invalidPin {
				if err := sendHTTPS(target, clientPort, "http"); err == nil {
					t.Fatal("incorrect Xray TLS pin allowed HTTPS traffic")
				}
				return
			}
			for _, protocol := range []string{"http", "socks5"} {
				if err := sendHTTPS(target, clientPort, protocol); err != nil {
					t.Fatal(err)
				}
			}
			if tc.networkRecovery {
				server.Stop()
				if err := sendHTTPS(target, clientPort, "http"); err == nil {
					t.Fatal("unexpected direct fallback after stop")
				}
				launch(t, exe, remotePort, serverConfig)
				if err := sendHTTPS(target, clientPort, "http"); err != nil {
					t.Fatalf("existing client did not recover: %v", err)
				}
				client.Stop()
				if conn, err := net.DialTimeout("tcp", address(clientPort), time.Second); err == nil {
					conn.Close()
					t.Fatal("listener remained after stop")
				}
				restarted := launch(t, exe, clientPort, dut)
				if err := sendHTTPS(target, clientPort, "http"); err != nil {
					t.Fatalf("after reconnect: %v", err)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				if _, _, err := Probe(ctx, clientPort, target.URL); err == nil {
					t.Fatal("application probe trusted a test-only untrusted root")
				}
				// An occupied port must never be treated as a successful core startup.
				// Xray's Linux socket sets SO_REUSEPORT, so a second Xray
				// process is not an exclusive port owner. Use a standard
				// listener to simulate an unrelated service.
				restarted.Stop()
				blocker, err := net.Listen("tcp4", address(clientPort))
				if err != nil {
					t.Fatal(err)
				}
				defer blocker.Close()
				if s, err := Start(ctx, exe, clientPort, dut, func(s string) { t.Log(s) }); err == nil {
					s.Stop()
					t.Fatal("another listener was mistaken for a newly started core")
				}
			}
		})
	}
	t.Run("malformed-encryption-rejected-by-core", func(t *testing.T) {
		p, err := profile.Parse("vless://" + testID + "@127.0.0.1:443?encryption=invalid")
		if err != nil {
			t.Fatal(err)
		}
		data, err := p.Config(10808)
		if err != nil {
			t.Fatal(err)
		}
		cliValidate(t, exe, data, false)
	})
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func freePort(t *testing.T) uint16 {
	t.Helper()
	p, err := Port()
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func launch(t *testing.T, exe string, port uint16, conf []byte) *Session {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	s, err := Start(ctx, exe, port, conf, func(msg string) { t.Log(msg) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	return s
}
func cliValidate(t *testing.T, exe string, data []byte, valid bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, exe, "run", "-test", "-format", "json", "-c", "stdin:")
	c.Stdin = bytes.NewReader(data)
	out, err := c.CombinedOutput()
	if valid {
		if err != nil || !bytes.Contains(out, []byte("Configuration OK.")) {
			t.Fatalf("core rejected valid configuration: %v %s", err, out)
		}
		return
	}
	if c.ProcessState == nil || c.ProcessState.ExitCode() != 23 {
		t.Fatalf("expected Xray config rejection (23): %v %s", err, out)
	}
}
func findEncryption(t *testing.T, data []byte) string {
	t.Helper()
	var cfg struct {
		Outbounds []struct {
			Protocol string
			Settings struct {
				Encryption string
				Vnext      []struct{ Users []struct{ Encryption string } }
			}
		}
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	for _, out := range cfg.Outbounds {
		if out.Protocol == "vless" {
			if len(out.Settings.Vnext) > 0 && len(out.Settings.Vnext[0].Users) > 0 {
				return out.Settings.Vnext[0].Users[0].Encryption
			}
			return out.Settings.Encryption
		}
	}
	t.Fatal("no VLESS outbound")
	return ""
}
func sendHTTPS(target *httptest.Server, port uint16, protocol string) error {
	tr := target.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(&url.URL{Scheme: protocol, Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))})
	defer tr.CloseIdleConnections()
	c := http.Client{Transport: tr, Timeout: 3 * time.Second}
	res, err := c.Get(target.URL)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode != 200 || string(b) != marker {
		return fmt.Errorf("incorrect proxied response: %s %q", res.Status, b)
	}
	return nil
}
