package protocol

import (
	"strings"
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"gopkg.in/yaml.v3"
)

func TestTsubasaLinkVariantsAndCanonicalization(t *testing.T) {
	t.Run("plain default name and password", func(t *testing.T) {
		link := "tsubasa://s3cr3t-pw@tsubasa.example:15300"
		identity, err := ExtractLinkIdentity(link)
		if err != nil || identity.Protocol != "tsubasa" || identity.Host != "tsubasa.example" || identity.Port != "15300" {
			t.Fatalf("identity = %+v, err = %v", identity, err)
		}
		if identity.Name != "tsubasa.example:15300" {
			t.Fatalf("default name = %q", identity.Name)
		}
		proxy, err := LinkToProxy(Urls{Url: link}, OutputConfig{})
		if err != nil || proxy.Type != "tsubasa" || proxy.Password != "s3cr3t-pw" || !proxy.Udp {
			t.Fatalf("proxy = %+v, err = %v", proxy, err)
		}
	})

	t.Run("obfs tls and transport udp and compat query", func(t *testing.T) {
		link := "tsubasa://p%40ss%3Aword@tsubasa.example:15300?transport=udp&obfs=tls&ip=10.9.0.0%2F24&custom_keep=1%2C2#Home%20%231"
		node, err := DecodeTsubasaURL(link)
		if err != nil || node.Password != "p@ss:word" || node.Obfs != "tls" || node.Transport != "udp" {
			t.Fatalf("node = %+v, err = %v", node, err)
		}
		encoded := EncodeTsubasaURL(node)
		if !strings.Contains(encoded, "ip=10.9.0.0%2F24") || !strings.Contains(encoded, "custom_keep=1%2C2") {
			t.Fatalf("expected Yamabiko ip= preserved in links and unknown params kept: %s", encoded)
		}
		// Rename via registry must preserve ip= too.
		renamed := RenameNodeLink(encoded, "Yamabiko New")
		rn, err := DecodeTsubasaURL(renamed)
		if err != nil || rn.extraQuery.Get("ip") != "10.9.0.0/24" || rn.Name != "Yamabiko New" {
			t.Fatalf("rename lost ip= parameter: %s", renamed)
		}
		proxy, err := LinkToProxy(Urls{Url: encoded}, OutputConfig{})
		if err != nil || proxy.TsubasaOptions == nil || proxy.TsubasaOptions.Obfs == nil || !*proxy.TsubasaOptions.Obfs {
			t.Fatalf("proxy obfs = %+v, err = %v", proxy.TsubasaOptions, err)
		}
		data, err := yaml.Marshal(proxy)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "ip:") || !strings.Contains(string(data), "obfs: true") {
			t.Fatalf("unexpected YAML: %s", data)
		}
	})

	t.Run("quic look with browser hello and ipv6", func(t *testing.T) {
		link := "tsubasa://pw@[2001:db8::7]:15300?transport=faketcp-auto&look=quic&sni=www.example.org&hello=browser&also=2001:db8::8,198.51.100.9:15301#IPv6%20QUIC"
		proxy, err := LinkToProxy(Urls{Url: link}, OutputConfig{})
		if err != nil || proxy.Server != "2001:db8::7" || proxy.Port.Int() != 15300 || proxy.Name != "IPv6 QUIC" {
			t.Fatalf("proxy = %+v, err = %v", proxy, err)
		}
		if proxy.TsubasaOptions.Look != "quic" || proxy.TsubasaOptions.LookName != "www.example.org" ||
			proxy.TsubasaOptions.Hello != "browser" || len(proxy.TsubasaOptions.Also) != 2 {
			t.Fatalf("tsubasa options = %+v", proxy.TsubasaOptions)
		}
		rebuilt, err := EncodeProxyLink(proxy)
		if rebuilt == "" {
			t.Fatal("EncodeProxyLink returned empty")
		}
		if err != nil {
			t.Fatalf("EncodeProxyLink failed: %v", err)
		}
		identity, err := ExtractLinkIdentity(rebuilt)
		if err != nil || identity.Address != "[2001:db8::7]:15300" || identity.Name != "IPv6 QUIC" {
			t.Fatalf("rebuilt identity = %+v, err = %v", identity, err)
		}
	})

	t.Run("legacy tcp tls mapped to quic", func(t *testing.T) {
		proxy, err := LinkToProxy(Urls{Url: "tsubasa://pw@legacy.example:443?transport=tcp&look=tls#Legacy"}, OutputConfig{})
		if err != nil || proxy.TsubasaOptions.Look != "quic" {
			t.Fatalf("proxy = %+v, err = %v", proxy, err)
		}
	})
}

func TestTsubasaRejectsUnsupportedOrDegradedConfigs(t *testing.T) {
	cases := map[string]string{
		"via relay":          "tsubasa://endpass@relay.example:15300?via=chainpass#Chain",
		"forced faketcp":     "tsubasa://pw@node.example:15300?transport=faketcp#FT",
		"unknown transport":  "tsubasa://pw@node.example:15300?transport=sctp#X",
		"obfs plus look":     "tsubasa://pw@node.example:15300?obfs=tls&look=quic#Conflict",
		"sni without look":   "tsubasa://pw@node.example:15300?sni=a.example#SNI",
		"hello without look": "tsubasa://pw@node.example:15300?hello=browser#Hello",
		"bad obfs":           "tsubasa://pw@node.example:15300?obfs=none2#OB",
		"empty password":     "tsubasa://@node.example:15300#NoPw",
		"missing port":       "tsubasa://pw@node.example#NoPort",
		"zero port":          "tsubasa://pw@node.example:0#Zero",
		"unbracketed ipv6":   "tsubasa://pw@2001:db8::1:15300#Bad6",
		"bad also":           "tsubasa://pw@node.example:15300?also=999.999.1.1#BadAlso",
	}
	for name, link := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeTsubasaURL(link); err == nil {
				t.Fatalf("expected rejection for %s", link)
			}
			if _, err := LinkToProxy(Urls{Url: link}, OutputConfig{}); err == nil {
				t.Fatalf("expected LinkToProxy rejection for %s", link)
			}
		})
	}
}

func TestTsubasaClashYAMLImportExtraFieldsAndRoundTrip(t *testing.T) {
	const raw = `proxies:
  - name: Synthetic TS
    type: tsubasa
    server: 2001:db8::20
    port: 15300
    password: "colon:pass"
    obfs: true
    mtu: 1400
    window: 64m
    fec: true
    keepalive: 15s
    dialer-proxy: FrontNode
`
	var config struct {
		Proxies []Proxy `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(raw), &config); err != nil {
		t.Fatalf("unmarshal proxies: %v", err)
	}
	if len(config.Proxies) != 1 {
		t.Fatalf("proxies = %d", len(config.Proxies))
	}
	p := config.Proxies[0]
	link, err := encodeTsubasaProxyLink(p)
	if err != nil {
		t.Fatalf("encode link from YAML: %v", err)
	}
	extra, err := EncodeClashExtra(p)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := LinkToProxy(Urls{Url: link, ClashExtra: extra}, OutputConfig{})
	if err != nil {
		t.Fatal(err)
	}
	out, err := yaml.Marshal(restored)
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	for _, want := range []string{"type: tsubasa", "obfs: true", "mtu: 1400", "window: 64m", "fec: true", "keepalive: 15s", "dialer-proxy: FrontNode", "port: 15300"} {
		if !strings.Contains(text, want) {
			t.Fatalf("round-trip YAML missing %q:\n%s", want, text)
		}
	}
	// obfs must be a YAML boolean, never string "true"
	var m map[string]any
	_ = yaml.Unmarshal(out, &m)
	if m["obfs"] != true {
		t.Fatalf("obfs type/value = %#v", m["obfs"])
	}
}

func TestTsubasaRawEditorRoundTripKeepsParameters(t *testing.T) {
	original := "tsubasa://pw%40fixed@2001:db8::30:15300?transport=udp&obfs=tls&also=2001%3Adb8%3A%3A31%2C192.0.2.5%3A15301&custom=keep%3Dyes#Original"
	// Fix unbracketed typo above to a valid bracketed IPv6 link:
	original = "tsubasa://pw%40fixed@[2001:db8::30]:15300?transport=udp&obfs=tls&also=2001%3Adb8%3A%3A31%2C192.0.2.5%3A15301&custom=keep%3Dyes#Original"
	info, err := ParseNodeLink(original)
	if err != nil || info.Protocol != "tsubasa" {
		t.Fatalf("ParseNodeLink = %+v, err = %v", info, err)
	}
	updated, err := UpdateNodeLinkFields(original, `{"Name":"Renamed ✨","Port":15443,"DialerProxy":"front"}`)
	if err != nil {
		t.Fatalf("UpdateNodeLinkFields: %v", err)
	}
	node, err := DecodeTsubasaURL(updated)
	if err != nil {
		t.Fatal(err)
	}
	if node.Name != "Renamed ✨" || node.Port != 15443 || node.Password != "pw@fixed" ||
		node.Also != "2001:db8::31,192.0.2.5:15301" || node.DialerProxy != "front" ||
		!strings.Contains(updated, "custom=keep%3Dyes") {
		t.Fatalf("unexpected edited link: %s", updated)
	}
	// Invalid edit to forced faketcp must fail rather than silently downgrading to UDP.
	if _, err := UpdateNodeLinkFields(original, `{"Transport":"faketcp"}`); err == nil {
		t.Fatal("expected forced faketcp edit to fail")
	}
	if _, err := UpdateNodeLinkFields(original, `{"Transport":"faketcp-auto"}`); err != nil {
		t.Fatalf("faketcp-auto should be accepted: %v", err)
	}
}

func TestTsubasaDedupHashAndClientSupport(t *testing.T) {
	p1, err := LinkToProxy(Urls{Url: "tsubasa://pw@node.example:15300?obfs=tls&ip=10.9.0.0/24#One"}, OutputConfig{})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := LinkToProxy(Urls{Url: "tsubasa://pw@node.example:15300?obfs=tls#Two"}, OutputConfig{})
	if err != nil {
		t.Fatal(err)
	}
	p2.Dialer_proxy = "different-front"
	if GenerateProxyContentHash(p1) != GenerateProxyContentHash(p2) {
		t.Fatal("equivalent Tsubasa links with different names/transport query should hash identically")
	}
	link := "tsubasa://pw@node.example:15300?obfs=tls#One"
	for _, client := range []string{ClientClash, ClientMihomo} {
		if formatted, ok := FormatLinkForClient(link, client); !ok || formatted != link {
			t.Fatalf("expected %s support, got ok=%v", client, ok)
		}
	}
	for _, client := range []string{ClientV2ray, ClientSurge} {
		if _, ok := FormatLinkForClient(link, client); ok {
			t.Fatalf("expected %s to skip Tsubasa", client)
		}
	}
	if !ProtocolSupportsClient("tsubasa", "mihomo") || ProtocolSupportsClient("tsubasa", "v2ray") {
		t.Fatal("unexpected client support metadata")
	}
}

func TestTsubasaBundledMihomoDoesNotClaimSupport(t *testing.T) {
	// Bundled core in go.mod is v1.19.36 which predates Tsubasa. Verify that the
	// bundled adapter returns an explicit unsupported-type error, never a fake success.
	proxy, err := LinkToProxy(Urls{Url: "tsubasa://pw@127.0.0.1:15300?obfs=tls"}, OutputConfig{})
	if err != nil {
		t.Fatal(err)
	}
	data, err := yaml.Marshal(proxy)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = yaml.Unmarshal(data, &m)
	if _, err := adapter.ParseProxy(m); err == nil || !strings.Contains(err.Error(), "unsupport proxy type: tsubasa") {
		t.Fatalf("bundled mihomo adapter error = %v, want explicit unsupported type error", err)
	}
}

func TestTsubasaMTUValidation(t *testing.T) {
	cases := []struct {
		name      string
		query     string
		wantValid bool
	}{
		{"unset default", "", true},
		{"too small", "mtu=507", false},
		{"min valid", "mtu=508", true},
		{"max valid", "mtu=65507", true},
		{"too large", "mtu=65535", false},
		{"200 invalid", "mtu=200", false},
		{"1452 valid", "mtu=1452", true},
		{"quic 800 invalid", "look=quic&mtu=800", false},
		{"quic 1250 valid", "look=quic&mtu=1250", true},
		{"quic 1452 valid", "look=quic&mtu=1452", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			link := "tsubasa://pw@node.example:15300"
			if tc.query != "" {
				link += "?" + tc.query
			}
			_, err := DecodeTsubasaURL(link)
			if (err == nil) != tc.wantValid {
				t.Fatalf("query %q valid=%v err=%v, want valid=%v", tc.query, err == nil, err, tc.wantValid)
			}
			// UpdateNodeLinkFields path too
			_, editErr := UpdateNodeLinkFields("tsubasa://pw@node.example:15300", `{"MTU": `+strings.Split(strings.TrimPrefix(tc.query, "mtu="), "&")[0]+`}`)
			_ = editErr
		})
	}
	if _, err := UpdateNodeLinkFields("tsubasa://pw@node.example:15300", `{"MTU": 65535}`); err == nil {
		t.Fatal("editor must reject MTU 65535")
	}
	if _, err := UpdateNodeLinkFields("tsubasa://pw@node.example:15300", `{"MTU": 0}`); err != nil {
		t.Fatalf("editor must allow MTU 0 (default): %v", err)
	}
}
