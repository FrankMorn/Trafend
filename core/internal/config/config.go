// Package config registers settings with their metadata, layers presets,
// user changes and per-app overrides, and persists the user's changes
// (design §4.2).
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"trafend.local/core/internal/runtime"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Setting keys.
const (
	Preset          = "preset"
	NewApps         = "filter.newApps"        // "ask", "verified" (allow the verified, ask the rest) or "allow"
	UnknownProcess  = "filter.unknownProcess" // "allow" or "deny"
	BlockBypass     = "filter.blockBypass"
	ListMalware     = "lists.malware"
	ListAds         = "lists.ads"
	ListAdult       = "lists.adult"
	DNSProvider     = "dns.provider"
	DNSCustom       = "dns.custom"
	DNSBlockAnswer  = "dns.blockedAnswer" // "zeroip" or "nxdomain"
	DNSTTL          = "dns.ttl"
	DNSRebind       = "dns.rebindProtection"
	PromptTimeout   = "prompt.timeout"
	HistoryKeepDays = "history.retentionDays"
	ListsUpdateHrs  = "lists.updateHours"
	BlockInbound    = "filter.blockInbound"  // 外部设备主动连进来
	BlockLAN        = "filter.blockLAN"      // 连局域网里的设备
	BlockInternet   = "filter.blockInternet" // 连互联网
	BlockDirectIP   = "filter.blockDirectIP" // 不查网址直接连 IP（P2P 等）
	DevMode         = "dev.mode"             // toolchains reach package registries without asking
	RiskEnabled     = "risk.enabled"         // the behaviour analysis (连接风险)
	RiskAlerts      = "risk.alerts"          // how much it says: few, normal, many
	// 网络环境
	NetPublicTighten = "netenv.publicTighten" // on a network called 公共, block connections coming in

	// telemetry: the vendors whose telemetry addresses are blocked
	// (telemetry.json IDs, comma separated; "" none)
	TelemetryBlock = "lists.telemetry"
)

// Metered networks (计费网络省流): the user's choice to pause apps and
// be told about heavy use. The apps to pause are kept by the engine.
const (
	MeteredPause = "metered.pause"
	MeteredAlert = "metered.alert"
)

// Presets.
const (
	Relaxed  = "relaxed"
	Standard = "standard"
	Strict   = "strict"
)

// Option is a registered setting.
type Option struct {
	Key      string
	Type     string // bool, int, string, enum
	Category string
	Advanced bool
	PerApp   bool
	Feature  string
	Label    string
	Help     string
	Options  []apitypes.Option
	Default  any
	// Min, Max bound an int setting; Unit is shown after its value.
	Min, Max int
	Unit     string
	// Presets gives the value per preset; missing presets use Default.
	Presets map[string]any
}

// Registry is the set of options in display order.
var Registry = []Option{
	{Key: Preset, Type: "enum", Category: l10n.N("保护"), Label: l10n.N("保护强度"), Default: Standard,
		Help:    l10n.N("标准适合大多数人；严格会拒绝无法识别的程序"),
		Options: []apitypes.Option{{Value: Relaxed, Label: l10n.N("宽松")}, {Value: Standard, Label: l10n.N("标准")}, {Value: Strict, Label: l10n.N("严格")}}},
	{Key: NewApps, Type: "enum", Category: l10n.N("保护"), Label: l10n.N("新应用首次联网"), Default: "verified",
		Presets: map[string]any{Relaxed: "allow", Standard: "verified", Strict: "ask"},
		Options: []apitypes.Option{{Value: "ask", Label: l10n.N("询问")},
			{Value: "verified", Label: l10n.N("已验证的允许，其余询问"), Help: l10n.N("系统组件、商店应用、知名厂商及签名与安装一致的应用直接允许，其余询问")},
			{Value: "allow", Label: l10n.N("直接允许")}}},
	{Key: RiskEnabled, Type: "bool", Category: l10n.N("保护"), Label: l10n.N("可疑行为检测"), Default: true,
		Help: l10n.N("识别定时上报、上传突增、陌生目的地和可疑 DNS 查询。仅在本机分析，只提醒不拦截")},
	{Key: RiskAlerts, Type: "enum", Category: l10n.N("保护"), Label: l10n.N("提醒灵敏度"), Default: "normal",
		Options: []apitypes.Option{
			{Value: "few", Label: l10n.N("较低"), Help: l10n.N("仅提醒定时上报和大量上传")},
			{Value: "normal", Label: l10n.N("正常")},
			{Value: "many", Label: l10n.N("较高"), Help: l10n.N("阈值减半，新目的地等细微变化也提醒")}}},
	{Key: NetPublicTighten, Type: "bool", Category: l10n.N("保护"), Label: l10n.N("在公共网络上自动收紧"), Default: true,
		Help: l10n.N("连接标为公共的网络时，阻止其他设备主动连入本机，系统组件除外")},
	{Key: ListMalware, Type: "bool", Category: l10n.N("拦截"), Label: l10n.N("拦截恶意网站"), Help: l10n.N("钓鱼、诈骗和传播恶意软件的网站"), Default: true, PerApp: true},
	{Key: ListAds, Type: "bool", Category: l10n.N("拦截"), Label: l10n.N("拦截广告与追踪"), Help: l10n.N("国内外的广告、统计与追踪服务"), Default: true, PerApp: true,
		Presets: map[string]any{Relaxed: false}},
	{Key: ListAdult, Type: "bool", Category: l10n.N("拦截"), Label: l10n.N("拦截成人内容"), Default: false, PerApp: true},
	{Key: DNSProvider, Type: "enum", Category: "DNS", Label: l10n.N("DNS 服务商"), Default: "auto",
		Help: l10n.N("Trafend 通过加密连接向其查询域名"),
		Options: []apitypes.Option{
			{Value: "auto", Label: l10n.N("自动（推荐）"), Help: l10n.N("测速后选用最快的可用服务商；切换网络时重新测速，连接失败立即换用下一家")},
			{Value: "cloudflare", Label: l10n.N("Cloudflare（安全版）"), Help: l10n.N("全球节点，速度快，并拦截已知恶意网站。推荐")},
			{Value: "quad9", Label: "Quad9", Help: l10n.N("瑞士非营利机构，注重隐私，并拦截已知恶意网站")},
			{Value: "adguard", Label: "AdGuard", Help: l10n.N("额外拦截广告和追踪，少数网站可能显示不全")},
			{Value: "alidns", Label: l10n.N("阿里 DNS"), Help: l10n.N("中国大陆访问更快更稳定。仅加密，不额外拦截")},
			{Value: "dnspod", Label: l10n.N("腾讯 DNSPod"), Help: l10n.N("中国大陆访问更快更稳定。仅加密，不额外拦截")},
			{Value: "system", Label: l10n.N("不加密（网络默认 DNS）"), Help: l10n.N("Wi‑Fi 提供方和运营商可看到你访问的网站，并可能篡改结果。仅在其他选项均不可用时使用")},
			{Value: "custom", Label: l10n.N("自定义"), Help: l10n.N("填写加密 DNS 地址（DoH 或 DoT）")}}},
	{Key: HistoryKeepDays, Type: "enum", Category: l10n.N("记录"), Label: l10n.N("记录保留"), Default: 30,
		Options: []apitypes.Option{{Value: 7, Label: l10n.N("7 天")}, {Value: 30, Label: l10n.N("30 天")}, {Value: 90, Label: l10n.N("90 天")}}},
	// Advanced, in display order: what gets blocked, then how DNS answers,
	// then housekeeping.
	{Key: UnknownProcess, Type: "enum", Category: l10n.N("保护"), Advanced: true, Label: l10n.N("无法识别的程序"),
		Help: l10n.N("无法确定发起应用的连接（如进程已退出）如何处理。严格模式下拒绝"), Default: "allow",
		Presets: map[string]any{Strict: "deny"},
		Options: []apitypes.Option{{Value: "allow", Label: l10n.N("允许")}, {Value: "deny", Label: l10n.N("拒绝")}}},
	{Key: BlockBypass, Type: "bool", Category: l10n.N("保护"), Advanced: true, PerApp: true, Label: l10n.N("阻止应用绕过 DNS"),
		Help: l10n.N("拦截应用自带的 DNS 与加密 DNS，统一经由 Trafend 解析"), Default: true, Presets: map[string]any{Relaxed: false}},
	{Key: BlockInbound, Type: "bool", Category: l10n.N("保护"), Advanced: true, PerApp: true, Label: l10n.N("阻止入站连接"),
		Help: l10n.N("拦截其他设备主动连入本机的连接，系统组件除外"), Default: false, Presets: map[string]any{Strict: true}},
	{Key: BlockDirectIP, Type: "bool", Category: l10n.N("保护"), Advanced: true, PerApp: true, Label: l10n.N("阻止直连 IP"),
		Help: l10n.N("未经 DNS 解析直接连接公网 IP，常见于 P2P 下载和部分恶意软件"), Default: false},
	{Key: BlockLAN, Type: "bool", Category: l10n.N("保护"), Advanced: true, PerApp: true, Label: l10n.N("阻止访问局域网"),
		Help: l10n.N("禁止连接局域网设备，如打印机、NAS。通常仅对单个应用开启"), Default: false},
	{Key: BlockInternet, Type: "bool", Category: l10n.N("保护"), Advanced: true, PerApp: true, Label: l10n.N("阻止访问互联网"),
		Help: l10n.N("仅允许连接局域网设备。通常仅对单个应用开启"), Default: false},
	{Key: DevMode, Type: "bool", Category: l10n.N("保护"), Advanced: true, Label: l10n.N("开发者模式"), Default: false,
		Help: l10n.N("Go、Python、Node.js 等工具从官方仓库或国内镜像下载依赖时不询问")},
	{Key: PromptTimeout, Type: "int", Category: l10n.N("保护"), Advanced: true, Label: l10n.N("询问等待时间"), Unit: l10n.N("秒"), Min: 5, Max: 120,
		Help: l10n.N("询问窗口的等待时长，超时未选则拒绝这一次"), Default: 15},
	{Key: DNSBlockAnswer, Type: "enum", Category: "DNS", Advanced: true, Label: l10n.N("拦截时的 DNS 响应"),
		Help: l10n.N("0.0.0.0 使请求立即失败；NXDOMAIN 对少数应用兼容性更好"), Default: "zeroip",
		Options: []apitypes.Option{{Value: "zeroip", Label: "0.0.0.0"}, {Value: "nxdomain", Label: l10n.N("域名不存在（NXDOMAIN）")}}},
	{Key: DNSTTL, Type: "int", Category: "DNS", Advanced: true, Label: l10n.N("DNS 缓存上限"), Unit: l10n.N("秒"), Min: 5, Max: 3600,
		Help: l10n.N("越短，设置生效越快、应用识别越准；越长，查询次数越少"), Default: 15},
	{Key: DNSRebind, Type: "bool", Category: "DNS", Advanced: true, Label: l10n.N("DNS 重绑定保护"), Default: true,
		Help: l10n.N("禁止公网域名解析到局域网地址，防止网页借此攻击路由器等设备")},
	{Key: ListsUpdateHrs, Type: "int", Category: l10n.N("拦截"), Advanced: true, Label: l10n.N("拦截列表更新间隔"), Unit: l10n.N("小时"), Min: 1, Max: 168,
		Help: l10n.N("自动下载最新拦截列表的间隔"), Default: 24},
	// telemetry: shown as its own list of vendors under 拦截, not as text
	{Key: TelemetryBlock, Type: "string", Category: l10n.N("拦截"), Label: l10n.N("拦截遥测"),
		Help: l10n.N("按厂商拦截使用统计、诊断数据和崩溃报告的上报地址，不影响更新和登录"), Default: ""},
	// Shown under DNS when the provider is "custom", not in Advanced.
	{Key: DNSCustom, Type: "string", Category: "DNS", Label: l10n.N("自定义 DNS 地址"),
		Help: l10n.N("例如 doh://dns.example.com/dns-query?bootstrap=1.2.3.4 或 dot://dns.example.com?bootstrap=1.2.3.4，多个以空格分隔"), Default: ""},
	// Shown in their own group (计费网络).
	{Key: MeteredPause, Type: "bool", Category: l10n.N("计费网络"), Label: l10n.N("计费网络时暂停后台大流量应用"), Default: false,
		Help: l10n.N("连接手机热点或按流量计费的网络时，下列应用不能联网")},
	{Key: MeteredAlert, Type: "bool", Category: l10n.N("计费网络"), Label: l10n.N("计费网络时提醒大流量"), Default: true,
		Help: l10n.N("单个应用 30 分钟内用量超过 200 MB 时通知一次")},
}

func find(key string) (*Option, bool) {
	for i := range Registry {
		if Registry[i].Key == key {
			return &Registry[i], true
		}
	}
	return nil, false
}

// Config holds the user's changes on top of the preset.
type Config struct {
	mu      sync.RWMutex
	path    string
	changes map[string]any
	bus     *runtime.Bus
}

// Load reads settings.json from path (missing is fine).
func Load(path string, bus *runtime.Bus) (*Config, error) {
	c := &Config{path: path, changes: map[string]any{}, bus: bus}
	if path == "" {
		return c, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &c.changes); err != nil {
		return nil, fmt.Errorf("settings.json: %w", err)
	}
	for k, v := range c.changes {
		o, ok := find(k)
		if !ok {
			delete(c.changes, k)
			continue
		}
		nv, err := coerce(o, v)
		if err != nil {
			delete(c.changes, k)
			continue
		}
		c.changes[k] = nv
	}
	return c, nil
}

func (c *Config) presetLocked() string {
	if p, ok := c.changes[Preset].(string); ok {
		return p
	}
	return Standard
}

func (o *Option) presetValue(preset string) any {
	if v, ok := o.Presets[preset]; ok {
		return v
	}
	return o.Default
}

// Get returns the effective value: per-app override, else user change,
// else the preset's value.
func (c *Config) Get(key string, overrides map[string]any) any {
	o, ok := find(key)
	if !ok {
		return nil
	}
	if o.PerApp && overrides != nil {
		if v, ok := overrides[key]; ok {
			if nv, err := coerce(o, v); err == nil {
				return nv
			}
		}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if v, ok := c.changes[key]; ok {
		return v
	}
	return o.presetValue(c.presetLocked())
}

// Bool is Get for a bool setting.
func (c *Config) Bool(key string, overrides map[string]any) bool {
	b, _ := c.Get(key, overrides).(bool)
	return b
}

// Int is Get for an int setting.
func (c *Config) Int(key string) int {
	switch v := c.Get(key, nil).(type) {
	case int:
		return v
	case float64:
		return int(v)
	}
	return 0
}

// String is Get for a string or enum setting.
func (c *Config) String(key string, overrides map[string]any) string {
	s, _ := c.Get(key, overrides).(string)
	return s
}

// Set stores a user change. Setting the preset clears the changes of the
// settings it governs, so the preset takes effect.
func (c *Config) Set(key string, value any) error {
	o, ok := find(key)
	if !ok {
		return fmt.Errorf("unknown setting %q", key)
	}
	v, err := coerce(o, value)
	if err != nil {
		return err
	}
	c.mu.Lock()
	if key == Preset {
		for i := range Registry {
			if Registry[i].Presets != nil {
				delete(c.changes, Registry[i].Key)
			}
		}
	}
	if !o.Advanced && key != Preset && v == o.presetValue(c.presetLocked()) {
		delete(c.changes, key)
	} else {
		c.changes[key] = v
	}
	err = c.saveLocked()
	c.mu.Unlock()
	if c.bus != nil {
		c.bus.Publish(apitypes.TSettings, "changed", key)
	}
	return err
}

// Reset removes the user's change of key.
func (c *Config) Reset(key string) error {
	c.mu.Lock()
	delete(c.changes, key)
	err := c.saveLocked()
	c.mu.Unlock()
	if c.bus != nil {
		c.bus.Publish(apitypes.TSettings, "changed", key)
	}
	return err
}

// Coerce validates value for key, as for a per-app override.
func Coerce(key string, value any) (any, error) {
	o, ok := find(key)
	if !ok {
		return nil, fmt.Errorf("unknown setting %q", key)
	}
	if !o.PerApp {
		return nil, fmt.Errorf("setting %q cannot be set per app", key)
	}
	return coerce(o, value)
}

// List describes every setting with its value; overrides gives an app's
// values when listing an app's settings (only per-app ones then).
func (c *Config) List(overrides map[string]any, perAppOnly bool) []apitypes.Setting {
	var out []apitypes.Setting
	c.mu.RLock()
	preset := c.presetLocked()
	c.mu.RUnlock()
	for i := range Registry {
		o := &Registry[i]
		if perAppOnly && !o.PerApp {
			continue
		}
		v := c.Get(o.Key, overrides)
		out = append(out, apitypes.Setting{
			Key: o.Key, Type: o.Type, Category: l10n.T(o.Category), Advanced: o.Advanced, PerApp: o.PerApp,
			Feature: o.Feature, Label: l10n.T(o.Label), Help: l10n.T(o.Help), Options: sayOptions(o.Options), Min: o.Min, Max: o.Max, Unit: l10n.T(o.Unit),
			Default: o.presetValue(preset), Value: v, Changed: v != o.presetValue(preset),
		})
	}
	return out
}

// sayOptions returns opts with their labels and help in the language in use.
func sayOptions(opts []apitypes.Option) []apitypes.Option {
	if opts == nil {
		return nil
	}
	out := make([]apitypes.Option, len(opts))
	for i, o := range opts {
		o.Label, o.Help = l10n.T(o.Label), l10n.T(o.Help)
		out[i] = o
	}
	return out
}

func (c *Config) saveLocked() error {
	if c.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(c.changes, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(c.path, data)
}

// WriteFileAtomic writes a temp file next to path and renames it over path.
func WriteFileAtomic(path string, data []byte) error {
	return WriteFileAtomicWith(path, data, nil)
}

// WriteFileAtomicWith is WriteFileAtomic with a last step on the finished
// file (its access rights) before it appears under its name.
func WriteFileAtomicWith(path string, data []byte, prepare func(tmp string) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if prepare != nil {
		if err := prepare(tmp.Name()); err != nil {
			os.Remove(tmp.Name())
			return err
		}
	}
	return os.Rename(tmp.Name(), path)
}

// Validators check string settings whose format another package knows
// (the DNS address syntax); set at start-up.
var Validators = map[string]func(string) error{}

func coerce(o *Option, v any) (any, error) {
	switch o.Type {
	case "bool":
		if b, ok := v.(bool); ok {
			return b, nil
		}
	case "int":
		var n int
		switch x := v.(type) {
		case int:
			n = x
		case float64:
			if x != float64(int(x)) {
				return nil, fmt.Errorf("%s: %v is not a whole number", o.Key, v)
			}
			n = int(x)
		case json.Number:
			i, err := x.Int64()
			if err != nil {
				return nil, err
			}
			n = int(i)
		default:
			return nil, fmt.Errorf("%s: %v (%T) is not a number", o.Key, v, v)
		}
		if o.Min != 0 || o.Max != 0 {
			if n < o.Min || n > o.Max {
				return nil, errors.New(l10n.Tf("%s 应在 %d 到 %d%s 之间", l10n.T(o.Label), o.Min, o.Max, l10n.T(o.Unit)))
			}
		}
		return n, nil
	case "string":
		if s, ok := v.(string); ok {
			s = strings.TrimSpace(s)
			if check := Validators[o.Key]; check != nil && s != "" {
				if err := check(s); err != nil {
					return nil, err
				}
			}
			return s, nil
		}
	case "enum":
		for _, opt := range o.Options {
			if eq(opt.Value, v) {
				return opt.Value, nil
			}
		}
		return nil, fmt.Errorf("%s: %v is not one of the options", o.Key, v)
	}
	return nil, fmt.Errorf("%s: %v (%T) is not a %s", o.Key, v, v, o.Type)
}

func eq(a, b any) bool {
	if a == b {
		return true
	}
	ai, aok := a.(int)
	bf, bok := b.(float64)
	return aok && bok && float64(ai) == bf
}

// Keys returns all registered keys.
func Keys() []string {
	var ks []string
	for _, o := range Registry {
		ks = append(ks, o.Key)
	}
	return slices.Clip(ks)
}
