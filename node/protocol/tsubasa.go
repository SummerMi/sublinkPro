package protocol

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"sublink/internal/yamlutil"

	"gopkg.in/yaml.v3"
)

const tsubasaType = "tsubasa"

// Tsubasa describes a Tsubasa share link supported by Mihomo.
type Tsubasa struct {
	Name        string
	Server      string
	Port        int
	Password    string
	Transport   string
	Obfs        string
	Look        string
	SNI         string
	Hello       string
	Also        string
	MTU         int
	DialerProxy string

	extraQuery url.Values
}

// TsubasaProxyOptions holds Tsubasa's typed Clash YAML options. Other Mihomo
// settings not listed here remain in Proxy.ClashExtra and round-trip in YAML.
type TsubasaProxyOptions struct {
	Obfs     *bool    `yaml:"obfs,omitempty"`
	Look     string   `yaml:"look,omitempty"`
	LookName string   `yaml:"look-name,omitempty"`
	Hello    string   `yaml:"hello,omitempty"`
	Also     []string `yaml:"also,omitempty"`
}

type tsubasaProtocol struct{ *ProxyProtocolSpec }

var tsubasaYAMLFields = map[string]struct{}{
	"obfs": {}, "look": {}, "look-name": {}, "hello": {}, "also": {}, "mtu": {},
}

func init() {
	base := newProtocolSpec(tsubasaType, []string{tsubasaType + "://"}, "Tsubasa", "#0e7490", "T", Tsubasa{}, "Name",
		DecodeTsubasaURL, EncodeTsubasaURL, func(node Tsubasa) LinkIdentity {
			return buildIdentity(tsubasaType, node.Name, node.Server, strconv.Itoa(node.Port))
		},
		FieldMeta{Name: "Name", Label: "节点名称", Type: "string", Group: "basic"},
		FieldMeta{Name: "Server", Label: "服务器地址", Type: "string", Group: "basic"},
		FieldMeta{Name: "Port", Label: "端口", Type: "int", Group: "basic"},
		FieldMeta{Name: "Password", Label: "密码", Type: "string", Group: "auth", Secret: true},
		FieldMeta{Name: "Transport", Label: "传输方式", Type: "string", Group: "transport", Options: []string{"udp", "faketcp-auto"}, Description: "留空或 udp 走 UDP；faketcp-auto 在 Mihomo 中也只走 UDP（无 FakeTCP 传输）；不支持强制 faketcp 或 via"},
		FieldMeta{Name: "Obfs", Label: "混淆方式", Type: "string", Group: "transport", Options: []string{"none", "tls"}},
		FieldMeta{Name: "Look", Label: "外观", Type: "string", Group: "transport", Options: []string{"quic"}},
		FieldMeta{Name: "SNI", Label: "伪装域名（look-name）", Type: "string", Group: "tls"},
		FieldMeta{Name: "Hello", Label: "握手外观", Type: "string", Group: "tls", Options: []string{"browser"}},
		FieldMeta{Name: "Also", Label: "额外路径地址", Type: "string", Group: "advanced", Description: "逗号分隔的 IP 或 IP:端口", Advanced: true},
		FieldMeta{Name: "MTU", Label: "MTU", Type: "int", Group: "advanced", Advanced: true},
		FieldMeta{Name: "DialerProxy", Label: "前置代理", Type: "string", Group: "advanced", Advanced: true},
	).WithClientSupport(ClientClash, ClientMihomo)

	spec := newProxyProtocolSpec(base, buildTsubasaProxy, func(proxy Proxy) bool {
		return proxyTypeMatches(proxy, tsubasaType)
	}, convertProxyToTsubasa, EncodeTsubasaURL)
	spec.fromProxy = func(proxy Proxy) (string, error) {
		return encodeTsubasaProxyLink(proxy)
	}
	MustRegisterProtocol(tsubasaProtocol{spec})
}

func DecodeTsubasaURL(link string) (Tsubasa, error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil || u.Opaque != "" || (u.Path != "" && u.Path != "/") || !strings.EqualFold(u.Scheme, tsubasaType) {
		return Tsubasa{}, errors.New("无效的 Tsubasa 链接格式")
	}
	if strings.Count(u.Host, ":") > 1 && !strings.HasPrefix(u.Host, "[") {
		return Tsubasa{}, errors.New("Tsubasa IPv6 地址必须放在方括号内")
	}
	query := u.Query()
	if via := query.Get("via"); via != "" {
		return Tsubasa{}, errors.New("Mihomo 不支持 Tsubasa 的 via 中继链接（链式中继），请改用代理组或原生直连节点")
	}
	password := ""
	if u.User != nil {
		password = u.User.Username()
		if suffix, hasSuffix := u.User.Password(); hasSuffix {
			password += ":" + suffix
		}
	}
	node := Tsubasa{
		Name: u.Fragment, Server: u.Hostname(), Password: password,
		Transport: query.Get("transport"), Obfs: query.Get("obfs"),
		Look: query.Get("look"), SNI: query.Get("sni"),
		Hello: query.Get("hello"), Also: query.Get("also"),
		DialerProxy: query.Get("dialer-proxy"),
	}
	if portText := u.Port(); portText != "" {
		port, err := strconv.Atoi(portText)
		if err != nil {
			return Tsubasa{}, errors.New("Tsubasa 端口无效")
		}
		node.Port = port
	}
	if mtuText := query.Get("mtu"); mtuText != "" {
		mtu, err := strconv.Atoi(mtuText)
		if err != nil {
			return Tsubasa{}, errors.New("Tsubasa MTU 参数无效")
		}
		node.MTU = mtu
	}
	extra := maps.Clone(query)
	for _, key := range []string{"transport", "obfs", "look", "sni", "hello", "also", "mtu", "dialer-proxy", "via"} {
		extra.Del(key)
	}
	if len(extra) > 0 {
		node.extraQuery = extra
	}
	if err := node.normalize(); err != nil {
		return Tsubasa{}, err
	}
	return node, nil
}

func (node *Tsubasa) normalize() error {
	node.Server = strings.TrimSpace(node.Server)
	if strings.HasPrefix(node.Server, "[") && strings.HasSuffix(node.Server, "]") {
		node.Server = strings.TrimSuffix(strings.TrimPrefix(node.Server, "["), "]")
	}
	if node.Server == "" || strings.ContainsAny(node.Server, " \t\r\n/?#@[]") {
		return errors.New("Tsubasa 服务器地址无效")
	}
	if strings.Contains(node.Server, ":") {
		address, err := netip.ParseAddr(node.Server)
		if err != nil || !address.Is6() || address.Zone() != "" {
			return errors.New("Tsubasa IPv6 地址无效")
		}
	}
	if node.Port < 1 || node.Port > 65535 {
		return errors.New("Tsubasa 端口必须在 1 到 65535 之间")
	}
	if node.Password == "" {
		return errors.New("Tsubasa 密码不能为空")
	}
	if strings.ContainsFunc(node.Password, unicode.IsControl) {
		return errors.New("Tsubasa 密码不能包含控制字符")
	}

	node.Transport = strings.ToLower(strings.TrimSpace(node.Transport))
	switch node.Transport {
	case "", "udp", "faketcp-auto":
	case "tcp":
		// Match Mihomo's converter: legacy tcp/tls is QUIC over UDP; bare tcp is accepted as default transport.
		if strings.EqualFold(node.Look, "tls") {
			node.Look = "quic"
		}
		node.Transport = ""
	default:
		return fmt.Errorf("Mihomo 不支持 Tsubasa 传输方式 %q（支持留空、transport=udp 或 transport=faketcp-auto；不支持强制 faketcp）", node.Transport)
	}

	node.Look = strings.ToLower(strings.TrimSpace(node.Look))
	switch node.Look {
	case "", "quic":
	default:
		return fmt.Errorf("Mihomo 不支持 Tsubasa look=%q（仅支持 quic 或留空）", node.Look)
	}

	node.Obfs = strings.ToLower(strings.TrimSpace(node.Obfs))
	switch node.Obfs {
	case "", "none":
		node.Obfs = ""
	case "tls":
		if node.Look != "" {
			return errors.New("Tsubasa 的 obfs=tls 与 look=quic 互斥，请只保留一种")
		}
	default:
		return fmt.Errorf("Mihomo 不支持 Tsubasa obfs=%q（仅支持 tls 或 none）", node.Obfs)
	}

	node.Hello = strings.ToLower(strings.TrimSpace(node.Hello))
	if node.Hello != "" && (node.Hello != "browser" || node.Look != "quic") {
		return errors.New("Tsubasa hello=browser 仅在 look=quic 时可用")
	}
	node.SNI = strings.TrimSpace(node.SNI)
	if node.SNI != "" && node.Look != "quic" {
		return errors.New("Tsubasa 指定 sni 时必须同时使用 look=quic")
	}
	if node.SNI != "" {
		if strings.ContainsAny(node.SNI, " \t\r\n://") || strings.ContainsFunc(node.SNI, unicode.IsControl) {
			return errors.New("Tsubasa 伪装域名（sni）格式无效")
		}
	}
	if node.MTU != 0 {
		if node.MTU < 508 || node.MTU > 65507 {
			return errors.New("Tsubasa MTU 必须在 508 到 65507 之间（或留空使用默认 MTU）")
		}
		if node.Look == "quic" && node.MTU < 1250 {
			return errors.New("Tsubasa look=quic 时 MTU 必须至少为 1250")
		}
	}

	if strings.TrimSpace(node.Also) != "" {
		cleaned := make([]string, 0)
		for _, item := range strings.Split(node.Also, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if err := validateTsubasaAlso(item); err != nil {
				return err
			}
			if address, err := netip.ParseAddr(item); err == nil {
				item = address.Unmap().String()
			} else if addrPort, err := netip.ParseAddrPort(item); err == nil {
				item = netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port()).String()
			}
			cleaned = append(cleaned, item)
		}
		node.Also = strings.Join(cleaned, ",")
	}
	node.Name = strings.TrimSpace(node.Name)
	if node.Name == "" {
		node.Name = formatURLHostPort(node.Server, strconv.Itoa(node.Port))
	}
	return nil
}

func validateTsubasaAlso(item string) error {
	if address, err := netip.ParseAddr(item); err == nil && address.Zone() == "" {
		return nil
	}
	if addrPort, err := netip.ParseAddrPort(item); err == nil && addrPort.Port() != 0 {
		return nil
	}
	return fmt.Errorf("Tsubasa also 地址 %q 无效（应为不带 zone 的 IP 或 IP:端口）", item)
}

func (node Tsubasa) encodeLink() (string, error) {
	if err := node.normalize(); err != nil {
		return "", err
	}
	query := maps.Clone(node.extraQuery)
	if query == nil {
		query = url.Values{}
	}
	setOptional := func(key, value string) {
		if value != "" {
			query.Set(key, value)
		} else {
			query.Del(key)
		}
	}
	setOptional("transport", node.Transport)
	setOptional("obfs", node.Obfs)
	setOptional("look", node.Look)
	setOptional("sni", node.SNI)
	setOptional("hello", node.Hello)
	setOptional("also", node.Also)
	setOptional("dialer-proxy", node.DialerProxy)
	if node.MTU > 0 {
		query.Set("mtu", strconv.Itoa(node.MTU))
	} else {
		query.Del("mtu")
	}
	return (&url.URL{
		Scheme: tsubasaType, User: url.User(node.Password),
		Host:     formatURLHostPort(node.Server, strconv.Itoa(node.Port)),
		RawQuery: query.Encode(), Fragment: node.Name,
	}).String(), nil
}

func EncodeTsubasaURL(node Tsubasa) string {
	encoded, err := node.encodeLink()
	if err != nil {
		return ""
	}
	return encoded
}

func (tsubasaProtocol) EncodeLink(value any) (string, error) {
	node, ok := value.(Tsubasa)
	if !ok {
		return "", errors.New("无效的 Tsubasa 节点参数")
	}
	return node.encodeLink()
}

func (node Tsubasa) toProxy() Proxy {
	var also []string
	if node.Also != "" {
		also = strings.Split(node.Also, ",")
	}
	options := &TsubasaProxyOptions{
		Look: node.Look, LookName: node.LookName(), Hello: node.Hello, Also: also,
	}
	if node.Obfs == "tls" {
		flag := true
		options.Obfs = &flag
	}
	return Proxy{
		Name: node.Name, Type: tsubasaType, Server: node.Server, Port: FlexPort(node.Port),
		Password: node.Password, Udp: true, Dialer_proxy: node.DialerProxy, Mtu: node.MTU,
		TsubasaOptions: options,
	}
}

func (node Tsubasa) LookName() string {
	if node.Look != "quic" {
		return ""
	}
	return node.SNI
}

func tsubasaOptionsForProxy(proxy Proxy) TsubasaProxyOptions {
	if proxy.TsubasaOptions != nil {
		options := *proxy.TsubasaOptions
		options.Also = append([]string(nil), options.Also...)
		if options.Obfs != nil {
			flag := *options.Obfs
			options.Obfs = &flag
		}
		return options
	}
	options := TsubasaProxyOptions{}
	if proxy.Obfs == "tls" || proxy.Obfs == "true" {
		flag := true
		options.Obfs = &flag
	}
	return options
}

func convertProxyToTsubasa(proxy Proxy) Tsubasa {
	options := tsubasaOptionsForProxy(proxy)
	obfs := ""
	if options.Obfs != nil && *options.Obfs {
		obfs = "tls"
	}
	return Tsubasa{
		Name: proxy.Name, Server: proxy.Server, Port: proxy.Port.Int(), Password: proxy.Password,
		Obfs: obfs, Look: options.Look, SNI: options.LookName, Hello: options.Hello,
		Also: strings.Join(options.Also, ","), MTU: proxy.Mtu, DialerProxy: proxy.Dialer_proxy,
	}
}

func encodeTsubasaProxyLink(proxy Proxy) (string, error) {
	node := convertProxyToTsubasa(proxy)
	if node.SNI == "" && proxy.Sni != "" {
		node.SNI = proxy.Sni
	}
	return node.encodeLink()
}

func buildTsubasaProxy(link Urls, _ OutputConfig) (Proxy, error) {
	node, err := DecodeTsubasaURL(link.Url)
	if err != nil {
		return Proxy{}, err
	}
	if link.DialerProxyName != "" {
		node.DialerProxy = link.DialerProxyName
	}
	// Share-link `ip=` is a Yamabiko client-only tunnel subnet, not a Mihomo outbound field.
	return node.toProxy(), nil
}

func (tsubasaProtocol) decodeProxyYAML(value *yaml.Node, proxy *Proxy) error {
	var options TsubasaProxyOptions
	if err := yamlutil.DecodeWithStringBools(value, &options); err != nil {
		return fmt.Errorf("解析 Tsubasa YAML 选项失败: %w", err)
	}
	// Proxy.Obfs is a string for other protocols; keep it clear so only TsubasaOptions emits boolean obfs.
	proxy.Obfs = ""
	if options.LookName == "" && proxy.Sni != "" {
		options.LookName = proxy.Sni
	}
	proxy.Sni = ""
	// Mihomo's parser initializes Tsubasa with UDP: true.
	proxy.Udp = true
	proxy.TsubasaOptions = &options
	return nil
}

func (tsubasaProtocol) encodeProxyYAML(proxy Proxy) any {
	base := proxyYAML(proxy)
	base.Obfs = ""
	base.Sni = ""
	base.Udp = true
	options := tsubasaOptionsForProxy(proxy)
	raw, err := yaml.Marshal(base)
	if err != nil {
		return base
	}
	var document yaml.Node
	if err := yaml.Unmarshal(raw, &document); err != nil {
		return base
	}
	mapping := yamlMappingNode(&document)
	if mapping == nil {
		return base
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == "obfs" || mapping.Content[index].Value == "mtu" {
			mapping.Content = append(mapping.Content[:index], mapping.Content[index+2:]...)
			index--
		}
	}
	addField := func(key string, value any) {
		data, err := yaml.Marshal(value)
		if err != nil {
			return
		}
		var node yaml.Node
		if err := yaml.Unmarshal(data, &node); err != nil || len(node.Content) == 0 {
			return
		}
		mapping.Content = append(mapping.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, node.Content[0])
	}
	if options.Obfs != nil && *options.Obfs {
		addField("obfs", true)
	}
	if options.Look != "" {
		addField("look", options.Look)
	}
	if options.LookName != "" {
		addField("look-name", options.LookName)
	}
	if options.Hello != "" {
		addField("hello", options.Hello)
	}
	if len(options.Also) > 0 {
		addField("also", options.Also)
	}
	if proxy.Mtu > 0 {
		addField("mtu", proxy.Mtu)
	}
	return mapping
}

func (tsubasaProtocol) proxyYAMLFieldNames() map[string]struct{} {
	return tsubasaYAMLFields
}

func (tsubasaProtocol) normalizeProxyForHash(proxy Proxy) Proxy {
	node := convertProxyToTsubasa(proxy)
	if node.SNI == "" {
		node.SNI = proxy.Sni
	}
	if err := node.normalize(); err != nil {
		return proxy
	}
	normalized := node.toProxy()
	normalized.ClashExtra = proxy.ClashExtra
	return normalized
}
