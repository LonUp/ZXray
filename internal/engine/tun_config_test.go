package engine

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/LonUp/ZXray/internal/profile"
)

func TestPinnedTUNConfig(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encryption := "mlkem768x25519plus.native.1rtt." + base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	p, err := profile.Parse("vless://" + testID + "@127.0.0.1:443?encryption=" + encryption)
	if err != nil {
		t.Fatal(err)
	}
	const adapter, physical = "ZXray-test-adapter", "Test physical Ethernet"
	config, err := p.TUNConfig(adapter, physical)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Inbounds []struct {
			Protocol, Listen string
			Port             uint16
			Settings         struct {
				Name, AutoOutboundsInterface                   string
				AutoSystemRoutingTable, AutoSystemWfpBlockLeak []string
			}
		}
	}
	if err := json.Unmarshal(config, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Inbounds) != 1 || got.Inbounds[0].Protocol != "tun" || got.Inbounds[0].Port != 0 || got.Inbounds[0].Listen != "" {
		t.Fatalf("TUN unexpectedly exposes a socket or lacks its adapter: %s", config)
	}
	s := got.Inbounds[0].Settings
	if s.Name != adapter || s.AutoOutboundsInterface != physical ||
		!slices.Equal(s.AutoSystemRoutingTable, []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"}) ||
		!slices.Equal(s.AutoSystemWfpBlockLeak, []string{"allexceptlan"}) {
		t.Fatalf("TUN configuration would not protect both families or bind the selected egress: %s", config)
	}
	if findEncryption(t, config) != encryption {
		t.Fatal("switching to TUN changed VLESS Encryption")
	}
	if _, err := p.TUNConfig(adapter, adapter); err == nil {
		t.Fatal("TUN was allowed to use itself as the outbound adapter")
	}
	if exe := os.Getenv("ZXRAY_TEST_XRAY"); exe != "" {
		exe, err = filepath.Abs(exe)
		if err != nil {
			t.Fatal(err)
		}
		// Xray run -test builds the config but never calls the TUN Start
		// method and never installs a driver or changes host routing.
		cliValidate(t, exe, config, true)
	}
}
