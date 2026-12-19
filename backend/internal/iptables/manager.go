package iptables

import (
	"context"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wallfacer-forwarder/internal/config"
	"wallfacer-forwarder/internal/database"
	"wallfacer-forwarder/internal/model"
)

type NicInfo struct {
	Interface string `json:"interface"`
	IP        string `json:"ip"`
}

var validIfaceRegex = regexp.MustCompile(`^[a-zA-Z0-9_.:+-]{1,15}$`)

func IsIPv4Address(host string) bool {
	ip := net.ParseIP(strings.TrimSpace(host))
	return ip != nil && ip.To4() != nil
}

// NormalizeIPv4OrCIDR 校验并规范化单个 IPv4 或 IPv4 CIDR（空字符串或 0.0.0.0/0 视为全部来源，返回 nil）
func NormalizeIPv4OrCIDR(raw string) (*string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "0.0.0.0/0" || strings.EqualFold(s, "any") {
		return nil, nil
	}
	if strings.Contains(s, "/") {
		ip, ipNet, err := net.ParseCIDR(s)
		if err != nil || ip == nil || ip.To4() == nil {
			return nil, fmt.Errorf("IPv4 网段格式不合法: %s", s)
		}
		norm := ipNet.String()
		return &norm, nil
	}
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		return nil, fmt.Errorf("IPv4 地址格式不合法: %s", s)
	}
	norm := ip.To4().String()
	return &norm, nil
}

// NormalizeWhitelistIPs 校验并规范化逗号/空白分隔的 IPv4 / CIDR 白名单列表
func NormalizeWhitelistIPs(raw string) (*string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == '，' || r == ';' || r == '；' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	seen := make(map[string]bool)
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if p == "0.0.0.0/0" {
			return nil, fmt.Errorf("白名单无需填写 0.0.0.0/0（留空即表示允许全部来源）")
		}
		norm, err := NormalizeIPv4OrCIDR(p)
		if err != nil {
			return nil, fmt.Errorf("白名单条目 [%s] 无效: %v", p, err)
		}
		if norm != nil && !seen[*norm] {
			seen[*norm] = true
			out = append(out, *norm)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	if len(out) > 32 {
		return nil, fmt.Errorf("单条规则白名单条目不能超过 32 个")
	}
	joined := strings.Join(out, ",")
	if len(joined) > 512 {
		return nil, fmt.Errorf("白名单总长度不能超过 512 个字符")
	}
	return &joined, nil
}

// NormalizeSourceCIDRs 校验并规范化防火墙规则的来源 IP / CIDR 列表（支持逗号/分号/空格/换行分隔的多个 IPv4 或网段；留空或包含 0.0.0.0/0 / any 表示全部来源）
func NormalizeSourceCIDRs(raw string) (*string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == '，' || r == ';' || r == '；' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	seen := make(map[string]bool)
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if p == "0.0.0.0/0" || strings.EqualFold(p, "any") {
			return nil, nil
		}
		norm, err := NormalizeIPv4OrCIDR(p)
		if err != nil {
			return nil, fmt.Errorf("来源 IP/网段 [%s] 无效: %v", p, err)
		}
		if norm != nil && !seen[*norm] {
			seen[*norm] = true
			out = append(out, *norm)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	if len(out) > 64 {
		return nil, fmt.Errorf("单条防火墙规则来源 IP/网段不能超过 64 个")
	}
	joined := strings.Join(out, ",")
	if len(joined) > 1024 {
		return nil, fmt.Errorf("来源 IP/网段总长度不能超过 1024 个字符")
	}
	return &joined, nil
}

// ParseWhitelistEntries 将存储的白名单字符串解析为切片
func ParseWhitelistEntries(raw *string) []string {
	if raw == nil || strings.TrimSpace(*raw) == "" {
		return nil
	}
	parts := strings.Split(*raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// NormalizePortSpec 校验并规范化防火墙端口表达式（支持单端口 3306、范围 8000:8080/8000-8080、多端口 80,443）
func NormalizePortSpec(raw string, proto string) (*string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	p := strings.ToLower(strings.TrimSpace(proto))
	if p == "all" || p == "icmp" {
		return nil, fmt.Errorf("协议为 %s 时不能指定端口（请留空或选择 tcp / udp / tcp+udp）", p)
	}
	items := strings.Split(s, ",")
	if len(items) > 15 {
		return nil, fmt.Errorf("单条防火墙规则最多支持 15 个端口或端口段")
	}
	var out []string
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		item = strings.ReplaceAll(item, "-", ":")
		if strings.Contains(item, ":") {
			bounds := strings.Split(item, ":")
			if len(bounds) != 2 {
				return nil, fmt.Errorf("端口段格式不合法: %s", item)
			}
			p1, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			p2, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil || p1 < 1 || p1 > 65535 || p2 < 1 || p2 > 65535 || p1 > p2 {
				return nil, fmt.Errorf("端口段范围不合法: %s（需在 1~65535 且起始<=结束）", item)
			}
			out = append(out, fmt.Sprintf("%d:%d", p1, p2))
		} else {
			port, err := strconv.Atoi(item)
			if err != nil || port < 1 || port > 65535 {
				return nil, fmt.Errorf("端口号不合法: %s（需在 1~65535）", item)
			}
			out = append(out, strconv.Itoa(port))
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	joined := strings.Join(out, ",")
	return &joined, nil
}

// ValidateInterfaceName 校验网卡名称
func ValidateInterfaceName(raw string) (*string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if !validIfaceRegex.MatchString(s) {
		return nil, fmt.Errorf("网卡名称格式不合法: %s", s)
	}
	return &s, nil
}

func ResolveHostIPv4(host string) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", fmt.Errorf("目标地址不能为空")
	}
	if IsIPv4Address(host) {
		return host, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return "", fmt.Errorf("域名 %s 解析失败: %v", host, err)
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4.String(), nil
		}
	}
	return "", fmt.Errorf("域名 %s 未解析到任何 IPv4 地址", host)
}

func GetLocalNicIPs() []NicInfo {
	var list []NicInfo
	seen := make(map[string]bool)

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				var ip net.IP
				switch v := addr.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil || ip.IsLoopback() {
					continue
				}
				v4 := ip.To4()
				if v4 == nil {
					continue
				}
				ipStr := v4.String()
				if !strings.HasPrefix(ipStr, "127.") && !seen[ipStr] {
					seen[ipStr] = true
					list = append(list, NicInfo{Interface: iface.Name, IP: ipStr})
				}
			}
		}
	}
	return list
}

func GetLocalSnatIP(targetIP string) string {
	probe := "223.5.5.5"
	if targetIP != "" && IsIPv4Address(targetIP) {
		probe = targetIP
	}
	if conn, err := net.DialTimeout("udp4", probe+":80", 2*time.Second); err == nil {
		defer conn.Close()
		if udpAddr, ok := conn.LocalAddr().(*net.UDPAddr); ok && udpAddr.IP != nil {
			ipStr := udpAddr.IP.String()
			if !strings.HasPrefix(ipStr, "127.") {
				return ipStr
			}
		}
	}
	nics := GetLocalNicIPs()
	if len(nics) > 0 {
		return nics[0].IP
	}
	return "127.0.0.1"
}

// ==================== macOS / 跨平台原生 Goroutine 端口转发器 ====================

// ruleRelayCounter 兼容 Go 1.18+（使用 int64 + atomic 函数而非 Go 1.19 的 atomic.Int64）
type ruleRelayCounter struct {
	upBytes   int64
	downBytes int64
}

func (c *ruleRelayCounter) addUp(n int64)   { atomic.AddInt64(&c.upBytes, n) }
func (c *ruleRelayCounter) addDown(n int64) { atomic.AddInt64(&c.downBytes, n) }
func (c *ruleRelayCounter) loadUp() int64   { return atomic.LoadInt64(&c.upBytes) }
func (c *ruleRelayCounter) loadDown() int64 { return atomic.LoadInt64(&c.downBytes) }

type countingWriter struct {
	dst io.Writer
	add func(int64)
}

func (w *countingWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	if n > 0 {
		w.add(int64(n))
	}
	return n, err
}

type activeListener struct {
	spec       string
	tcpLn      net.Listener
	udpConn    net.PacketConn
	stopSignal chan struct{}
}

type Manager struct {
	mu               sync.Mutex
	inputChain       string
	preroutingChain  string
	dnatChain        string
	postroutingChain string
	forwardChain     string
	fwdAllowChain    string
	acctChain        string
	mangleAcctOK     bool
	supportsWaitFlag bool
	isLinux          bool
	isMacOS          bool
	iptablesBin      string
	configDryRun     bool
	effectiveDryRun  bool
	useNativeRelay   bool

	ruleSpeeds        map[int][2]float64
	lastChainCounters map[int][2]int64
	lastSampleTime    time.Time
	lastHostNetBytes  [2]int64
	hasHostBaseline   bool
	hostUpSpeed       float64
	hostDownSpeed     float64
	hostUpBytes       int64
	hostDownBytes     int64

	relayCounters map[int]*ruleRelayCounter
	listeners     map[int]*activeListener
}

var Mgr = NewManager()

func NewManager() *Manager {
	m := &Manager{
		ruleSpeeds:        make(map[int][2]float64),
		lastChainCounters: make(map[int][2]int64),
		lastSampleTime:    time.Now(),
		relayCounters:     make(map[int]*ruleRelayCounter),
		listeners:         make(map[int]*activeListener),
	}
	m.ReloadConfig()
	outB, inB := m.readHostNicBytes()
	m.lastHostNetBytes = [2]int64{outB, inB}
	m.hasHostBaseline = true
	return m
}

func lookupIptablesBin() string {
	if p, err := exec.LookPath("iptables"); err == nil && p != "" {
		return p
	}
	for _, cand := range []string{"/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables"} {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	return ""
}

// ReloadConfig 根据已加载的 config.yaml 刷新链前缀与运行模式（必须在 main() 调用 config.Load 之后调用）
func (m *Manager) ReloadConfig() {
	snap := config.Snapshot()
	prefix := strings.TrimSpace(snap.Iptables.ChainPrefix)
	if prefix == "" {
		prefix = "IPT_FWD"
	}
	iptBin := lookupIptablesBin()
	sysOS := runtime.GOOS
	isLinux := sysOS == "linux"
	isMac := sysOS == "darwin"
	cfgDryRun := snap.Iptables.DryRun
	effDryRun := cfgDryRun || !isLinux || iptBin == "" || os.Geteuid() != 0
	// 仅在未显式配置 dry_run: true 且无法直接调用 Linux iptables 时启用原生转发器
	nativeRelay := !cfgDryRun && effDryRun

	waitOK := false
	if isLinux && !effDryRun && iptBin != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := exec.CommandContext(ctx, iptBin, "-w", "-L", "-n").Run(); err == nil {
			waitOK = true
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.inputChain = prefix + "_INPUT"
	m.preroutingChain = prefix + "_PREROUTING"
	m.dnatChain = prefix + "_DNAT"
	m.postroutingChain = prefix + "_POSTROUTING"
	m.forwardChain = prefix + "_FORWARD"
	m.fwdAllowChain = prefix + "_FWD_ALLOW"
	m.acctChain = prefix + "_ACCT"
	m.supportsWaitFlag = waitOK
	m.isLinux = isLinux
	m.isMacOS = isMac
	m.iptablesBin = iptBin
	m.configDryRun = cfgDryRun
	m.effectiveDryRun = effDryRun
	m.useNativeRelay = nativeRelay
}

func (m *Manager) runCmd(args ...string) (string, error) {
	if m.effectiveDryRun {
		log.Printf("[IPTABLES-SYNC] iptables %s", strings.Join(args, " "))
		return "", nil
	}
	finalArgs := args
	if m.supportsWaitFlag {
		finalArgs = make([]string, 0, len(args)+1)
		finalArgs = append(finalArgs, "-w")
		finalArgs = append(finalArgs, args...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, m.iptablesBin, finalArgs...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("iptables %s 失败: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func (m *Manager) EnsureIPForwardEnabled() bool {
	snap := config.Snapshot()
	if m.isLinux && !m.effectiveDryRun && snap.Iptables.AutoEnableIPForward {
		_ = os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0644)
	}
	return m.CheckIPForwardStatus()
}

func (m *Manager) CheckIPForwardStatus() bool {
	if m.isLinux {
		if b, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); err == nil {
			return strings.TrimSpace(string(b)) == "1"
		}
	}
	return true
}

// splitRuleArgs 按 iptables -S 语法拆分规则参数（保留双引号内空格与转义）
func splitRuleArgs(line string) []string {
	var args []string
	var cur strings.Builder
	inQuote := false
	escaped := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && inQuote {
			escaped = true
			continue
		}
		if ch == '"' {
			inQuote = !inQuote
			continue
		}
		if !inQuote && (ch == ' ' || ch == '\t') {
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}

// parseChainRule 解析 iptables -S 输出的一条 -A <chain> ... -j <target> 规则
func parseChainRule(line string, chainName string) (matchTokens []string, target string, ok bool) {
	tokens := splitRuleArgs(strings.TrimSpace(line))
	if len(tokens) < 4 || tokens[0] != "-A" || tokens[1] != chainName {
		return nil, "", false
	}
	jIdx := -1
	for i := 2; i < len(tokens)-1; i++ {
		if tokens[i] == "-j" || tokens[i] == "--jump" {
			jIdx = i
			break
		}
	}
	if jIdx < 0 || jIdx+1 >= len(tokens) {
		return nil, "", false
	}
	return tokens[2:jIdx], tokens[jIdx+1], true
}

// isCatchAllMatch 判断规则是否没有任何过滤条件（如 -A FORWARD -j REJECT --reject-with ...）
func isCatchAllMatch(matchTokens []string) bool {
	for i := 0; i < len(matchTokens); i++ {
		tok := matchTokens[i]
		if tok == "-m" && i+1 < len(matchTokens) && matchTokens[i+1] == "comment" {
			i++
			continue
		}
		if tok == "--comment" && i+1 < len(matchTokens) {
			i++
			continue
		}
		return false
	}
	return true
}

// isPreroutingGuardCompatible 判断 filter/INPUT 匹配条件是否适合镜像到 nat/PREROUTING 守卫链
func isPreroutingGuardCompatible(matchTokens []string, target string) bool {
	isLoopbackIn := false
	isEstabOrInvalidOnly := false
	for i := 0; i < len(matchTokens); i++ {
		tok := matchTokens[i]
		switch tok {
		case "-o", "--out-interface":
			// PREROUTING 尚未路由，不支持出接口匹配
			return false
		case "-m":
			if i+1 < len(matchTokens) && matchTokens[i+1] == "owner" {
				return false
			}
		case "--uid-owner", "--gid-owner":
			return false
		case "-i", "--in-interface":
			if i+1 < len(matchTokens) && matchTokens[i+1] == "lo" && (i == 0 || matchTokens[i-1] != "!") {
				isLoopbackIn = true
			}
		case "--ctstate", "--state":
			if i+1 < len(matchTokens) {
				st := strings.ToUpper(matchTokens[i+1])
				if !strings.Contains(st, "NEW") {
					isEstabOrInvalidOnly = true
				}
			}
		}
	}
	if isEstabOrInvalidOnly {
		return false
	}
	if target == "ACCEPT" && isLoopbackIn {
		return false
	}
	return true
}

// computeForwardJumpPlan 计算 filter/FORWARD 中跳转到 forwardChain 的安全位置：
// 始终排在管理员/Docker/UFW 等具体禁止/过滤规则之后，排在末尾无条件兜底 DROP/REJECT 之前。
func computeForwardJumpPlan(forwardSpecOutput string, forwardChain string) (alreadyCorrect bool, insertPos int, oldIndices []int) {
	lines := strings.Split(forwardSpecOutput, "\n")
	ruleIdx := 0
	nonFwdCount := 0
	catchAllVirtualPos := 0

	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(line, "-A FORWARD ") {
			continue
		}
		ruleIdx++
		matchTokens, target, ok := parseChainRule(line, "FORWARD")
		if !ok {
			nonFwdCount++
			continue
		}
		if target == forwardChain && isCatchAllMatch(matchTokens) {
			oldIndices = append(oldIndices, ruleIdx)
			continue
		}
		nonFwdCount++
		if catchAllVirtualPos == 0 && isCatchAllMatch(matchTokens) {
			if target == "DROP" || target == "REJECT" || target == "ufw-reject-forward" || target == "ufw-track-forward" {
				catchAllVirtualPos = nonFwdCount
			}
		}
	}

	desiredVirtualPos := nonFwdCount + 1
	if catchAllVirtualPos > 0 {
		desiredVirtualPos = catchAllVirtualPos
	}

	if len(oldIndices) == 1 && oldIndices[0] == desiredVirtualPos {
		return true, 0, nil
	}

	// 计算在删除旧规则之前直接插入的新位置（先插后删，避免空窗丢包）
	if catchAllVirtualPos == 0 {
		// 追加到末尾（用 0 表示 -A FORWARD）
		return false, 0, oldIndices
	}
	shift := 0
	for _, idx := range oldIndices {
		if idx < desiredVirtualPos+shift {
			shift++
		}
	}
	return false, desiredVirtualPos + shift, oldIndices
}

// buildInputGuardCommands 解析 filter/INPUT（及 ufw-user-input）中的显式 DROP/REJECT 规则，
// 在 nat/IPT_FWD_PREROUTING 中生成前置守卫规则：命中禁止规则时执行 -j RETURN 跳过 DNAT，
// 让数据包进入 filter/INPUT 被原有防火墙规则正常拦截，确保「对外禁止访问」规则持续生效。
func buildInputGuardCommands(inputSpecOutput, ufwInputSpecOutput, skipChain, preroutingChain, dnatChain string, respectInputPolicy bool) [][]string {
	type parsedRule struct {
		matchTokens []string
		target      string
		catchAll    bool
	}

	parseRules := func(spec, chain string) (policy string, list []parsedRule) {
		for _, raw := range strings.Split(spec, "\n") {
			line := strings.TrimSpace(raw)
			if strings.HasPrefix(line, "-P "+chain+" ") {
				parts := strings.Fields(line)
				if len(parts) >= 3 {
					policy = parts[2]
				}
				continue
			}
			matchTokens, target, ok := parseChainRule(line, chain)
			if !ok {
				continue
			}
			// 跳过 wallfacer 自身挂载到 INPUT 的专属链，避免与 BuildFirewallCommands 重复
			if skipChain != "" && target == skipChain {
				continue
			}
			list = append(list, parsedRule{
				matchTokens: matchTokens,
				target:      target,
				catchAll:    isCatchAllMatch(matchTokens),
			})
		}
		return policy, list
	}

	inputPolicy, inputRules := parseRules(inputSpecOutput, "INPUT")
	_, ufwRules := parseRules(ufwInputSpecOutput, "ufw-user-input")

	// 若 INPUT 通过 ufw-before-input / ufw-user-input 跳转，按顺序内联展开 ufw-user-input 的显式规则
	var effective []parsedRule
	ufwExpanded := false
	for _, r := range inputRules {
		if !ufwExpanded && len(ufwRules) > 0 && (r.target == "ufw-before-input" || r.target == "ufw-user-input") {
			effective = append(effective, ufwRules...)
			ufwExpanded = true
			continue
		}
		effective = append(effective, r)
	}
	if !ufwExpanded && len(ufwRules) > 0 {
		effective = append(effective, ufwRules...)
	}

	lastBlockIdx := -1
	hasCatchAllBlock := false
	for i, r := range effective {
		if r.target == "DROP" || r.target == "REJECT" {
			if r.catchAll {
				hasCatchAllBlock = true
			} else {
				lastBlockIdx = i
			}
		}
	}

	enforceDefaultDeny := respectInputPolicy && (inputPolicy == "DROP" || hasCatchAllBlock)
	var cmds [][]string

	limit := lastBlockIdx
	if enforceDefaultDeny {
		limit = len(effective) - 1
	}

	for i := 0; i <= limit; i++ {
		r := effective[i]
		if r.catchAll {
			continue
		}
		if r.target != "DROP" && r.target != "REJECT" && r.target != "ACCEPT" {
			continue
		}
		if !isPreroutingGuardCompatible(r.matchTokens, r.target) {
			continue
		}
		jumpTarget := dnatChain
		if r.target == "DROP" || r.target == "REJECT" {
			jumpTarget = "RETURN"
		}
		cmd := make([]string, 0, 6+len(r.matchTokens))
		cmd = append(cmd, "-t", "nat", "-A", preroutingChain)
		cmd = append(cmd, r.matchTokens...)
		cmd = append(cmd, "-j", jumpTarget)
		cmds = append(cmds, cmd)
	}

	if !enforceDefaultDeny {
		cmds = append(cmds, []string{"-t", "nat", "-A", preroutingChain, "-j", dnatChain})
	}
	return cmds
}

// ensureTopJump 将自定义链稳定挂载在目标父链第 1 行（先插后删，无空窗且自动清理重复/错位跳转）
func (m *Manager) ensureTopJump(table, parentChain, childChain string) bool {
	out, err := m.runCmd("-t", table, "-S", parentChain)
	if err != nil {
		if _, cerr := m.runCmd("-t", table, "-C", parentChain, "-j", childChain); cerr != nil {
			if _, ierr := m.runCmd("-t", table, "-I", parentChain, "1", "-j", childChain); ierr != nil {
				return false
			}
		}
		return true
	}
	prefix := "-A " + parentChain + " "
	var existing []int
	idx := 0
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		idx++
		matchTokens, target, ok := parseChainRule(line, parentChain)
		if ok && target == childChain && isCatchAllMatch(matchTokens) {
			existing = append(existing, idx)
		}
	}
	if len(existing) == 1 && existing[0] == 1 {
		return true
	}
	if _, ierr := m.runCmd("-t", table, "-I", parentChain, "1", "-j", childChain); ierr != nil {
		return false
	}
	for i := len(existing) - 1; i >= 0; i-- {
		_, _ = m.runCmd("-t", table, "-D", parentChain, strconv.Itoa(existing[i]+1))
	}
	return true
}

func (m *Manager) ensureChains() {
	if m.effectiveDryRun {
		return
	}
	_, _ = m.runCmd("-t", "filter", "-N", m.inputChain)
	_, _ = m.runCmd("-t", "nat", "-N", m.preroutingChain)
	_, _ = m.runCmd("-t", "nat", "-N", m.dnatChain)
	_, _ = m.runCmd("-t", "nat", "-N", m.postroutingChain)
	_, _ = m.runCmd("-t", "filter", "-N", m.forwardChain)
	_, _ = m.runCmd("-t", "filter", "-N", m.fwdAllowChain)

	// 在 mangle/FORWARD 第 1 行挂接纯计数链 IPT_FWD_ACCT（兼容 eth0、WireGuard/TUN 点对点网卡等全部网卡）
	_, _ = m.runCmd("-t", "mangle", "-N", m.acctChain)
	if _, err := m.runCmd("-t", "mangle", "-L", m.acctChain, "-n"); err == nil {
		m.mangleAcctOK = m.ensureTopJump("mangle", "FORWARD", m.acctChain)
	} else {
		m.mangleAcctOK = false
	}

	// wallfacer 全面接管防火墙访问控制（默认全部禁止 + 白名单放行 + 转发规则自动过白）：
	// 将自定义链统一挂载到各父链第 1 行，避免被宿主机遗留规则拦截或短路流量计数
	m.ensureTopJump("filter", "INPUT", m.inputChain)
	m.ensureTopJump("nat", "PREROUTING", m.preroutingChain)
	m.ensureTopJump("nat", "POSTROUTING", m.postroutingChain)
	m.ensureTopJump("filter", "FORWARD", m.forwardChain)
}

func expandProtocols(proto string) []string {
	p := strings.ToLower(strings.TrimSpace(proto))
	if p == "tcp+udp" {
		return []string{"tcp", "udp"}
	}
	return []string{p}
}

func appendPortMatchArgs(args []string, portSpec string) []string {
	if portSpec == "" {
		return args
	}
	if strings.Contains(portSpec, ",") {
		return append(args, "-m", "multiport", "--dports", portSpec)
	}
	return append(args, "--dport", portSpec)
}

func expandFirewallSources(raw *string) []string {
	entries := ParseWhitelistEntries(raw)
	if len(entries) == 0 {
		return []string{""}
	}
	return entries
}

func buildFirewallMatchBase(fw *model.FirewallRule, proto string, srcCIDR string) []string {
	var base []string
	if fw.InInterface != nil && strings.TrimSpace(*fw.InInterface) != "" {
		base = append(base, "-i", strings.TrimSpace(*fw.InInterface))
	}
	if srcCIDR != "" {
		base = append(base, "-s", srcCIDR)
	}
	if proto != "" && proto != "all" {
		base = append(base, "-p", proto)
	}
	return base
}

// BuildFirewallCommands 生成 wallfacer 防火墙控制规则（默认全部禁止 + 白名单放行 + 转发规则自动过白）：
// - inputCmds: 写入 filter/IPT_FWD_INPUT（内置 lo 与 RELATED,ESTABLISHED 防自锁保护 + 用户白名单/自定义规则 + 末尾默认 DROP 全禁）
// - preGuardCmds: 写入 nat/IPT_FWD_PREROUTING（用户转发通道自定义规则 + 末尾跳转至 IPT_FWD_DNAT 使已启用转发规则自动过白）
// - fwdGuardCmds: 写入 filter/IPT_FWD_FORWARD（用户转发通道自定义规则 + 跳转至 IPT_FWD_FWD_ALLOW 自动放行转发规则并计流 + RELATED,ESTABLISHED 回包 + 末尾默认 DROP 全禁）
func (m *Manager) BuildFirewallCommands(fwRules []*model.FirewallRule, forwardRules []*model.ForwardRule) (inputCmds, preGuardCmds, fwdGuardCmds [][]string) {
	sorted := make([]*model.FirewallRule, 0, len(fwRules))
	for _, r := range fwRules {
		if r != nil && r.Enabled {
			sorted = append(sorted, r)
		}
	}
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Priority != sorted[j].Priority {
			return sorted[i].Priority < sorted[j].Priority
		}
		return sorted[i].ID < sorted[j].ID
	})

	var inputRules, fwdRules []*model.FirewallRule
	for _, r := range sorted {
		dir := strings.ToLower(strings.TrimSpace(r.Direction))
		if dir == "input" || dir == "both" {
			inputRules = append(inputRules, r)
		}
		if dir == "forward" || dir == "both" {
			fwdRules = append(fwdRules, r)
		}
	}

	// 检查是否存在启用且配置了来源白名单的转发规则
	var wlForwardRules []*model.ForwardRule
	for _, fr := range forwardRules {
		if fr != nil && fr.Enabled && fr.ResolvedIP != nil && *fr.ResolvedIP != "" && len(ParseWhitelistEntries(fr.WhitelistIPs)) > 0 {
			wlForwardRules = append(wlForwardRules, fr)
		}
	}

	// 1. 生成 filter/IPT_FWD_INPUT：始终启用「默认全部禁止，白名单放行」策略
	// 内置防自锁：本机回环 (lo) 与已建立连接/回包 (RELATED,ESTABLISHED) 永久放行
	inputCmds = append(inputCmds,
		[]string{"-t", "filter", "-A", m.inputChain, "-i", "lo", "-m", "comment", "--comment", "ipt_fw_safe_lo", "-j", "ACCEPT"},
		[]string{"-t", "filter", "-A", m.inputChain, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-m", "comment", "--comment", "ipt_fw_safe_estab", "-j", "ACCEPT"},
	)
	for _, r := range inputRules {
		action := strings.ToUpper(strings.TrimSpace(r.Action))
		portSpec := ""
		if r.Port != nil {
			portSpec = strings.TrimSpace(*r.Port)
		}
		comment := fmt.Sprintf("ipt_fw_%d", r.ID)
		sources := expandFirewallSources(r.SourceCIDR)
		for _, proto := range expandProtocols(r.Protocol) {
			for _, src := range sources {
				cmd := []string{"-t", "filter", "-A", m.inputChain}
				cmd = append(cmd, buildFirewallMatchBase(r, proto, src)...)
				if proto == "tcp" || proto == "udp" {
					cmd = appendPortMatchArgs(cmd, portSpec)
				}
				cmd = append(cmd, "-m", "comment", "--comment", comment, "-j", action)
				inputCmds = append(inputCmds, cmd)
			}
		}
	}
	// 转发规则若配置了来源白名单，非白名单流量跳过 DNAT 后进入 INPUT，显式静默丢弃
	for _, fr := range wlForwardRules {
		listenPortStr := strconv.Itoa(fr.ListenPort)
		comment := fmt.Sprintf("ipt_fwd_wl_drop_%d", fr.ID)
		for _, proto := range expandProtocols(fr.Protocol) {
			inputCmds = append(inputCmds, []string{
				"-t", "filter", "-A", m.inputChain,
				"-p", proto, "--dport", listenPortStr,
				"-m", "comment", "--comment", comment,
				"-j", "DROP",
			})
		}
	}
	// 默认放行本机 SSH 22 端口（位于用户自定义规则之后、默认全禁之前，既防止误锁 SSH 又允许用户显式添加特例拦截规则）
	inputCmds = append(inputCmds,
		[]string{
			"-t", "filter", "-A", m.inputChain,
			"-p", "tcp", "--dport", "22",
			"-m", "comment", "--comment", "ipt_fw_safe_ssh",
			"-j", "ACCEPT",
		},
		// 本机入站默认全部禁止（未命中白名单的流量统一 DROP）
		[]string{
			"-t", "filter", "-A", m.inputChain,
			"-m", "comment", "--comment", "ipt_fw_default_deny",
			"-j", "DROP",
		},
	)

	// 2. 生成 nat/IPT_FWD_PREROUTING & filter/IPT_FWD_FORWARD 中的转发通道控制规则
	for _, r := range fwdRules {
		action := strings.ToUpper(strings.TrimSpace(r.Action))
		portSpec := ""
		if r.Port != nil {
			portSpec = strings.TrimSpace(*r.Port)
		}
		comment := fmt.Sprintf("ipt_fw_%d", r.ID)

		preTarget := "RETURN"
		fwdTarget := action
		if action == "ACCEPT" {
			preTarget = m.dnatChain
			fwdTarget = "ACCEPT"
		}

		sources := expandFirewallSources(r.SourceCIDR)
		for _, proto := range expandProtocols(r.Protocol) {
			for _, src := range sources {
				base := buildFirewallMatchBase(r, proto, src)

				// nat/IPT_FWD_PREROUTING 守卫
				preCmd := append([]string{"-t", "nat", "-A", m.preroutingChain}, base...)
				if proto == "tcp" || proto == "udp" {
					preCmd = appendPortMatchArgs(preCmd, portSpec)
				}
				preCmd = append(preCmd, "-m", "comment", "--comment", comment, "-j", preTarget)
				preGuardCmds = append(preGuardCmds, preCmd)

				// filter/IPT_FWD_FORWARD 守卫（同时支持匹配目标端口与 DNAT 前原始监听端口）
				if (proto == "tcp" || proto == "udp") && portSpec != "" {
					// 匹配 DNAT 前的原始监听端口（如控制本机转发监听端口）
					for _, item := range strings.Split(portSpec, ",") {
						item = strings.TrimSpace(item)
						if item == "" {
							continue
						}
						origCmd := append([]string{"-t", "filter", "-A", m.forwardChain}, base...)
						origCmd = append(origCmd, "-m", "conntrack", "--ctproto", proto, "--ctstate", "DNAT", "--ctorigdstport", item, "-m", "comment", "--comment", comment, "-j", fwdTarget)
						fwdGuardCmds = append(fwdGuardCmds, origCmd)
					}
					// 同时匹配目标端口
					dstCmd := append([]string{"-t", "filter", "-A", m.forwardChain}, base...)
					dstCmd = appendPortMatchArgs(dstCmd, portSpec)
					dstCmd = append(dstCmd, "-m", "comment", "--comment", comment, "-j", fwdTarget)
					fwdGuardCmds = append(fwdGuardCmds, dstCmd)
				} else {
					fwdCmd := append([]string{"-t", "filter", "-A", m.forwardChain}, base...)
					fwdCmd = append(fwdCmd, "-m", "comment", "--comment", comment, "-j", fwdTarget)
					fwdGuardCmds = append(fwdGuardCmds, fwdCmd)
				}
			}
		}
	}

	// nat/IPT_FWD_PREROUTING 末尾跳转至 IPT_FWD_DNAT：所有已启用的转发规则自动进入 DNAT 过白
	preGuardCmds = append(preGuardCmds, []string{"-t", "nat", "-A", m.preroutingChain, "-j", m.dnatChain})

	// filter/IPT_FWD_FORWARD：
	// 1. 先跳转至 IPT_FWD_FWD_ALLOW 自动放行已启用的转发规则并精确统计流量
	// 2. 拦截已失效/停用/目标变更但仍残留于 conntrack 的陈旧 DNAT 流（防止 UDP/WireGuard 长期粘滞在旧目标）
	// 3. 放行用户自定义非 DNAT 转发白名单的已建立回包
	// 4. 末尾默认全部禁止（DROP）
	fwdGuardCmds = append(fwdGuardCmds,
		[]string{"-t", "filter", "-A", m.forwardChain, "-j", m.fwdAllowChain},
		[]string{"-t", "filter", "-A", m.forwardChain, "-m", "conntrack", "--ctstate", "DNAT", "-m", "comment", "--comment", "ipt_fw_fwd_stale_dnat_drop", "-j", "DROP"},
		[]string{"-t", "filter", "-A", m.forwardChain, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-m", "comment", "--comment", "ipt_fw_fwd_estab", "-j", "ACCEPT"},
		[]string{"-t", "filter", "-A", m.forwardChain, "-m", "comment", "--comment", "ipt_fw_fwd_default_deny", "-j", "DROP"},
	)
	return inputCmds, preGuardCmds, fwdGuardCmds
}

func targetKey(proto, resolvedIP string, targetPort int) string {
	return fmt.Sprintf("%s|%s|%d", proto, resolvedIP, targetPort)
}

func countSharedTargets(rules []*model.ForwardRule) map[string]int {
	counts := make(map[string]int)
	for _, r := range rules {
		if r == nil || !r.Enabled || r.ResolvedIP == nil || *r.ResolvedIP == "" {
			continue
		}
		for _, proto := range expandProtocols(r.Protocol) {
			counts[targetKey(proto, *r.ResolvedIP, r.TargetPort)]++
		}
	}
	return counts
}

func (m *Manager) BuildRuleCommands(rule *model.ForwardRule, action string) [][]string {
	return m.buildRuleCommandsInternal(rule, action, nil, false)
}

func (m *Manager) buildRuleCommandsInternal(rule *model.ForwardRule, action string, sharedTargets map[string]int, includeMangleAcct bool) [][]string {
	if rule.ResolvedIP == nil || *rule.ResolvedIP == "" {
		return nil
	}
	resolvedIP := *rule.ResolvedIP
	snatIP := GetLocalSnatIP(resolvedIP)
	if rule.SnatIP != nil && IsIPv4Address(*rule.SnatIP) {
		snatIP = strings.TrimSpace(*rule.SnatIP)
	}

	listenPortStr := strconv.Itoa(rule.ListenPort)
	targetPortStr := strconv.Itoa(rule.TargetPort)
	commentBase := fmt.Sprintf("ipt_fwd_rule_%d", rule.ID)
	commentUp := fmt.Sprintf("ipt_fwd_up_%d", rule.ID)
	commentDown := fmt.Sprintf("ipt_fwd_down_%d", rule.ID)
	whitelist := ParseWhitelistEntries(rule.WhitelistIPs)
	var cmds [][]string

	for _, proto := range expandProtocols(rule.Protocol) {
		isSharedTarget := sharedTargets != nil && sharedTargets[targetKey(proto, resolvedIP, rule.TargetPort)] > 1

		// 1. PREROUTING DNAT（写入独立 DNAT 子链，限定 --dst-type LOCAL；若配置白名单则仅对白名单源 IP 放行 DNAT）
		if len(whitelist) > 0 {
			for _, cidr := range whitelist {
				cmds = append(cmds, []string{
					"-t", "nat", action, m.dnatChain,
					"-m", "addrtype", "--dst-type", "LOCAL",
					"-s", cidr,
					"-p", proto, "--dport", listenPortStr,
					"-m", "comment", "--comment", commentBase,
					"-j", "DNAT", "--to-destination", fmt.Sprintf("%s:%d", resolvedIP, rule.TargetPort),
				})
			}
		} else {
			cmds = append(cmds, []string{
				"-t", "nat", action, m.dnatChain,
				"-m", "addrtype", "--dst-type", "LOCAL",
				"-p", proto, "--dport", listenPortStr,
				"-m", "comment", "--comment", commentBase,
				"-j", "DNAT", "--to-destination", fmt.Sprintf("%s:%d", resolvedIP, rule.TargetPort),
			})
		}

		// 2. POSTROUTING SNAT（使用 --ctstate DNAT 避免影响本机出向；仅多规则共享同一目标时附加 --ctproto + --ctorigdstport 区分）
		snatCmd := []string{
			"-t", "nat", action, m.postroutingChain,
			"-p", proto, "-d", resolvedIP, "--dport", targetPortStr,
		}
		if isSharedTarget {
			snatCmd = append(snatCmd, "-m", "conntrack", "--ctproto", proto, "--ctstate", "DNAT", "--ctorigdstport", listenPortStr)
		} else {
			snatCmd = append(snatCmd, "-m", "conntrack", "--ctstate", "DNAT")
		}
		snatCmd = append(snatCmd, "-m", "comment", "--comment", commentBase, "-j", "SNAT", "--to-source", snatIP)
		cmds = append(cmds, snatCmd)

		// 3. FILTER FWD_ALLOW 上行白名单放行（同时可作 mangle 不可用时的兜底字节计数）
		addFwdUp := func(srcCIDR string) {
			upCmd := []string{"-t", "filter", action, m.fwdAllowChain}
			if srcCIDR != "" {
				upCmd = append(upCmd, "-s", srcCIDR)
			}
			upCmd = append(upCmd, "-p", proto, "-d", resolvedIP, "--dport", targetPortStr)
			if isSharedTarget {
				upCmd = append(upCmd, "-m", "conntrack", "--ctproto", proto, "--ctstate", "DNAT", "--ctorigdstport", listenPortStr)
			}
			upCmd = append(upCmd, "-m", "comment", "--comment", commentUp, "-j", "ACCEPT")
			cmds = append(cmds, upCmd)
		}
		if len(whitelist) > 0 {
			for _, cidr := range whitelist {
				addFwdUp(cidr)
			}
		} else {
			addFwdUp("")
		}

		// 4. FILTER FWD_ALLOW 下行回包放行
		downCmd := []string{
			"-t", "filter", action, m.fwdAllowChain,
			"-p", proto, "-s", resolvedIP, "--sport", targetPortStr,
		}
		if isSharedTarget {
			downCmd = append(downCmd, "-m", "conntrack", "--ctproto", proto, "--ctstate", "RELATED,ESTABLISHED", "--ctorigdstport", listenPortStr)
		} else {
			downCmd = append(downCmd, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED")
		}
		downCmd = append(downCmd, "-m", "comment", "--comment", commentDown, "-j", "ACCEPT")
		cmds = append(cmds, downCmd)

		// 5. MANGLE IPT_FWD_ACCT 独立流量统计（挂在 mangle/FORWARD 第 1 行并使用 -j RETURN，兼容全部 iptables-legacy / iptables-nft 与 TUN/WireGuard 点对点网卡）
		if includeMangleAcct {
			addAcctUp := func(srcCIDR string) {
				acctUp := []string{"-t", "mangle", action, m.acctChain}
				if srcCIDR != "" {
					acctUp = append(acctUp, "-s", srcCIDR)
				}
				acctUp = append(acctUp, "-p", proto, "-d", resolvedIP, "--dport", targetPortStr)
				if isSharedTarget {
					acctUp = append(acctUp, "-m", "conntrack", "--ctproto", proto, "--ctstate", "DNAT", "--ctorigdstport", listenPortStr)
				}
				acctUp = append(acctUp, "-m", "comment", "--comment", commentUp, "-j", "RETURN")
				cmds = append(cmds, acctUp)
			}
			if len(whitelist) > 0 {
				for _, cidr := range whitelist {
					addAcctUp(cidr)
				}
			} else {
				addAcctUp("")
			}

			acctDown := []string{
				"-t", "mangle", action, m.acctChain,
				"-p", proto, "-s", resolvedIP, "--sport", targetPortStr,
			}
			if isSharedTarget {
				acctDown = append(acctDown, "-m", "conntrack", "--ctproto", proto, "--ctorigdstport", listenPortStr)
			}
			acctDown = append(acctDown, "-m", "comment", "--comment", commentDown, "-j", "RETURN")
			cmds = append(cmds, acctDown)
		}
	}
	return cmds
}

// buildCompatFallbackArgs 当部分精简/旧版内核不支持 addrtype、--ctorigdstport 或 --ctstate DNAT 时，自动剥离高级匹配降级为通用兼容规则
func buildCompatFallbackArgs(args []string) ([]string, bool) {
	var out []string
	changed := false
	for i := 0; i < len(args); i++ {
		if args[i] == "-m" && i+3 < len(args) && args[i+1] == "addrtype" && args[i+2] == "--dst-type" {
			i += 3
			changed = true
			continue
		}
		if args[i] == "--ctproto" && i+1 < len(args) {
			i++
			changed = true
			continue
		}
		if args[i] == "--ctorigdstport" && i+1 < len(args) {
			i++
			changed = true
			continue
		}
		if args[i] == "--ctstate" && i+1 < len(args) && args[i+1] == "DNAT" {
			i++
			changed = true
			continue
		}
		out = append(out, args[i])
	}
	if !changed {
		return nil, false
	}
	// 如果剥离后留下孤立的 "-m conntrack"（后面紧跟 "-m" 或 "-j" 或结尾），一并清理
	var cleaned []string
	for i := 0; i < len(out); i++ {
		if out[i] == "-m" && i+1 < len(out) && out[i+1] == "conntrack" {
			if i+2 >= len(out) || out[i+2] == "-m" || out[i+2] == "-j" {
				i++
				continue
			}
		}
		cleaned = append(cleaned, out[i])
	}
	return cleaned, true
}

func (m *Manager) runRuleCompat(args []string) ([]string, error) {
	if _, err := m.runCmd(args...); err == nil {
		return args, nil
	} else {
		if fb, ok := buildCompatFallbackArgs(args); ok {
			if _, fbErr := m.runCmd(fb...); fbErr == nil {
				log.Printf("[IPTABLES-COMPAT] 规则已自动降级为兼容模式生效: iptables %s", strings.Join(fb, " "))
				return fb, nil
			}
		}
		return args, err
	}
}

// collectPendingChainDeltasLocked 在清空 FORWARD 链前结算未入库的增量流量，避免规则重载导致流量丢失
func (m *Manager) collectPendingChainDeltasLocked() map[int][2]int64 {
	if m.effectiveDryRun {
		return nil
	}
	counters := m.readRuleCounters()
	deltas := make(map[int][2]int64)
	for rid, cur := range counters {
		prev, hasPrev := m.lastChainCounters[rid]
		if !hasPrev {
			continue
		}
		dUp := cur[0] - prev[0]
		if dUp < 0 {
			dUp = cur[0]
		}
		dDown := cur[1] - prev[1]
		if dDown < 0 {
			dDown = cur[1]
		}
		if dUp > 0 || dDown > 0 {
			deltas[rid] = [2]int64{dUp, dDown}
		}
	}
	return deltas
}

func (m *Manager) SyncAllRules(rules []*model.ForwardRule) ([]string, error) {
	fwRules, _ := database.DB.ListFirewallRules()
	return m.SyncAll(rules, fwRules)
}

func (m *Manager) SyncAll(rules []*model.ForwardRule, fwRules []*model.FirewallRule) ([]string, error) {
	m.mu.Lock()
	m.EnsureIPForwardEnabled()
	m.ensureChains()

	// 在 flush 前先结算最后一段尚未采样的 iptables 字节增量
	pendingDeltas := m.collectPendingChainDeltasLocked()

	var executed []string
	flushArgs := [][]string{
		{"-t", "filter", "-F", m.inputChain},
		{"-t", "nat", "-F", m.preroutingChain},
		{"-t", "nat", "-F", m.dnatChain},
		{"-t", "nat", "-F", m.postroutingChain},
		{"-t", "filter", "-F", m.forwardChain},
		{"-t", "filter", "-F", m.fwdAllowChain},
	}
	if m.mangleAcctOK || m.effectiveDryRun {
		flushArgs = append(flushArgs, []string{"-t", "mangle", "-F", m.acctChain})
	}
	for _, args := range flushArgs {
		_, _ = m.runCmd(args...)
		executed = append(executed, "iptables "+strings.Join(args, " "))
	}

	// 1. 写入 wallfacer 防火墙控制规则（IPT_FWD_INPUT / IPT_FWD_PREROUTING 前置守卫 / IPT_FWD_FORWARD 守卫）
	inputCmds, preFwCmds, fwdFwCmds := m.BuildFirewallCommands(fwRules, rules)
	var syncErr error
	for _, args := range inputCmds {
		applied, err := m.runRuleCompat(args)
		if err != nil {
			log.Printf("[IPTABLES-FW] 写入 INPUT 防火墙规则失败 (%s): %v", strings.Join(args, " "), err)
			if syncErr == nil {
				syncErr = err
			}
			continue
		}
		executed = append(executed, "iptables "+strings.Join(applied, " "))
	}
	for _, args := range preFwCmds {
		applied, err := m.runRuleCompat(args)
		if err != nil {
			log.Printf("[IPTABLES-GUARD] 跳过无法在 nat/PREROUTING 应用的防火墙守卫规则 (%s): %v", strings.Join(args, " "), err)
			continue
		}
		executed = append(executed, "iptables "+strings.Join(applied, " "))
	}

	for _, args := range fwdFwCmds {
		applied, err := m.runRuleCompat(args)
		if err != nil {
			log.Printf("[IPTABLES-FW] 跳过无法在 filter/FORWARD 应用的防火墙规则 (%s): %v", strings.Join(args, " "), err)
			continue
		}
		executed = append(executed, "iptables "+strings.Join(applied, " "))
	}

	if !m.effectiveDryRun {
		m.lastChainCounters = make(map[int][2]int64)
	}

	sharedTargets := countSharedTargets(rules)
	includeAcct := m.mangleAcctOK || m.effectiveDryRun
	for _, r := range rules {
		if !r.Enabled || r.ResolvedIP == nil || *r.ResolvedIP == "" {
			continue
		}
		if !m.effectiveDryRun {
			// 重建后该规则在链中的计数器从 0 起算，预置基线 0 确保下一轮采样不会漏计
			m.lastChainCounters[r.ID] = [2]int64{0, 0}
		}
		for _, args := range m.buildRuleCommandsInternal(r, "-A", sharedTargets, includeAcct) {
			applied, err := m.runRuleCompat(args)
			if err != nil {
				log.Printf("[IPTABLES-SYNC] 规则 #%d (%s) 写入指令失败 (%s): %v", r.ID, r.Name, strings.Join(args, " "), err)
				if syncErr == nil {
					syncErr = err
				}
				continue
			}
			executed = append(executed, "iptables "+strings.Join(applied, " "))
		}
	}

	isLinuxLive := m.isLinux && !m.effectiveDryRun
	if m.useNativeRelay {
		m.syncNativeListenersLocked(rules)
	} else if m.effectiveDryRun {
		m.stopAllNativeListenersLocked()
	}
	m.mu.Unlock()

	if isLinuxLive {
		purgeStaleConntrackFlows(rules)
	}

	if len(pendingDeltas) > 0 {
		database.DB.AddTrafficDelta(pendingDeltas)
	}
	return executed, syncErr
}

func (m *Manager) stopAllNativeListenersLocked() {
	for rid, ln := range m.listeners {
		close(ln.stopSignal)
		if ln.tcpLn != nil {
			_ = ln.tcpLn.Close()
		}
		if ln.udpConn != nil {
			_ = ln.udpConn.Close()
		}
		delete(m.listeners, rid)
	}
}

func (m *Manager) syncNativeListenersLocked(rules []*model.ForwardRule) {
	desired := make(map[int]*model.ForwardRule)
	for _, r := range rules {
		if r.Enabled && r.ResolvedIP != nil && *r.ResolvedIP != "" {
			desired[r.ID] = r
		}
	}
	for rid, ln := range m.listeners {
		if _, ok := desired[rid]; !ok {
			close(ln.stopSignal)
			if ln.tcpLn != nil {
				_ = ln.tcpLn.Close()
			}
			if ln.udpConn != nil {
				_ = ln.udpConn.Close()
			}
			delete(m.listeners, rid)
		}
	}
	for rid, r := range desired {
		spec := fmt.Sprintf("%s:%d->%s:%d", r.Protocol, r.ListenPort, *r.ResolvedIP, r.TargetPort)
		if existing, ok := m.listeners[rid]; ok && existing.spec == spec {
			continue
		}
		if existing, ok := m.listeners[rid]; ok {
			close(existing.stopSignal)
			if existing.tcpLn != nil {
				_ = existing.tcpLn.Close()
			}
			if existing.udpConn != nil {
				_ = existing.udpConn.Close()
			}
			delete(m.listeners, rid)
		}
		m.startRuleListenerLocked(r, spec)
	}
}

func (m *Manager) startRuleListenerLocked(r *model.ForwardRule, spec string) {
	if _, ok := m.relayCounters[r.ID]; !ok {
		m.relayCounters[r.ID] = &ruleRelayCounter{}
	}
	cnt := m.relayCounters[r.ID]
	act := &activeListener{
		spec:       spec,
		stopSignal: make(chan struct{}),
	}
	targetAddr := fmt.Sprintf("%s:%d", *r.ResolvedIP, r.TargetPort)
	listenAddr := fmt.Sprintf("0.0.0.0:%d", r.ListenPort)
	boundAny := false

	for _, proto := range expandProtocols(r.Protocol) {
		if proto == "tcp" {
			ln, err := net.Listen("tcp4", listenAddr)
			if err != nil {
				log.Printf("[NATIVE-RELAY] 规则 #%d (%s) TCP 监听 %s 失败: %v", r.ID, r.Name, listenAddr, err)
				continue
			}
			boundAny = true
			act.tcpLn = ln
			go func(l net.Listener, dst string, c *ruleRelayCounter, stop <-chan struct{}) {
				for {
					conn, err := l.Accept()
					if err != nil {
						select {
						case <-stop:
							return
						default:
							continue
						}
					}
					go handleTCPConn(conn, dst, c)
				}
			}(ln, targetAddr, cnt, act.stopSignal)
		} else if proto == "udp" {
			pconn, err := net.ListenPacket("udp4", listenAddr)
			if err != nil {
				log.Printf("[NATIVE-RELAY] 规则 #%d (%s) UDP 监听 %s 失败: %v", r.ID, r.Name, listenAddr, err)
				continue
			}
			boundAny = true
			act.udpConn = pconn
			go handleUDPRelay(pconn, targetAddr, cnt, act.stopSignal)
		}
	}
	if boundAny {
		m.listeners[r.ID] = act
	}
}

func closeWriteConn(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	} else {
		_ = c.Close()
	}
}

func handleTCPConn(client net.Conn, targetAddr string, cnt *ruleRelayCounter) {
	defer client.Close()
	up, err := net.DialTimeout("tcp4", targetAddr, 8*time.Second)
	if err != nil {
		return
	}
	defer up.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&countingWriter{dst: up, add: cnt.addUp}, client)
		closeWriteConn(up)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&countingWriter{dst: client, add: cnt.addDown}, up)
		closeWriteConn(client)
	}()
	wg.Wait()
}

type udpSession struct {
	upConn     *net.UDPConn
	clientAddr net.Addr
	lastActive int64 // unix seconds
}

const (
	maxUDPSessions    = 2048
	udpSessionTimeout = 60 * time.Second
)

func handleUDPRelay(pconn net.PacketConn, targetAddr string, cnt *ruleRelayCounter, stop <-chan struct{}) {
	dstUDP, err := net.ResolveUDPAddr("udp4", targetAddr)
	if err != nil {
		log.Printf("[NATIVE-RELAY] 解析 UDP 目标地址 %s 失败: %v", targetAddr, err)
		return
	}

	var sessMu sync.Mutex
	sessions := make(map[string]*udpSession)

	cleanupSession := func(key string, sess *udpSession) {
		sessMu.Lock()
		if cur, ok := sessions[key]; ok && cur == sess {
			delete(sessions, key)
		}
		sessMu.Unlock()
		_ = sess.upConn.Close()
	}

	// 停止时回收所有活跃 UDP 上游连接
	go func() {
		<-stop
		sessMu.Lock()
		for k, s := range sessions {
			_ = s.upConn.Close()
			delete(sessions, k)
		}
		sessMu.Unlock()
	}()

	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := pconn.ReadFrom(buf)
		if err != nil {
			select {
			case <-stop:
				return
			default:
				continue
			}
		}
		if n <= 0 {
			continue
		}

		cnt.addUp(int64(n))
		key := clientAddr.String()
		nowUnix := time.Now().Unix()

		sessMu.Lock()
		sess, ok := sessions[key]
		if !ok {
			if len(sessions) >= maxUDPSessions {
				// 淘汰最久未活跃的会话以控制内存与 FD 上限
				var oldestKey string
				var oldestTime int64 = math.MaxInt64
				for k, s := range sessions {
					t := atomic.LoadInt64(&s.lastActive)
					if t < oldestTime {
						oldestTime = t
						oldestKey = k
					}
				}
				if oldestKey != "" {
					_ = sessions[oldestKey].upConn.Close()
					delete(sessions, oldestKey)
				}
			}
			upConn, dialErr := net.DialUDP("udp4", nil, dstUDP)
			if dialErr != nil {
				sessMu.Unlock()
				continue
			}
			sess = &udpSession{
				upConn:     upConn,
				clientAddr: clientAddr,
				lastActive: nowUnix,
			}
			sessions[key] = sess
			go func(k string, s *udpSession) {
				defer cleanupSession(k, s)
				resp := make([]byte, 65535)
				for {
					_ = s.upConn.SetReadDeadline(time.Now().Add(udpSessionTimeout))
					rn, rerr := s.upConn.Read(resp)
					if rerr != nil {
						return
					}
					if rn > 0 {
						atomic.StoreInt64(&s.lastActive, time.Now().Unix())
						cnt.addDown(int64(rn))
						_, _ = pconn.WriteTo(resp[:rn], s.clientAddr)
					}
				}
			}(key, sess)
		} else {
			atomic.StoreInt64(&sess.lastActive, nowUnix)
		}
		upConn := sess.upConn
		sessMu.Unlock()

		_, _ = upConn.Write(buf[:n])
	}
}

// 兼容 mangle RETURN / 无 target 列 与 filter ACCEPT 等全部 iptables-legacy / iptables-nft 输出格式
var iptCounterRe = regexp.MustCompile(`^(\d+)\s+(\d+)\s+.*?/\*\s*ipt_fwd_(up|down)_(\d+)\s*\*/`)

func parseRuleCountersOutput(out string) map[int][2]int64 {
	res := make(map[int][2]int64)
	for _, line := range strings.Split(out, "\n") {
		matches := iptCounterRe.FindStringSubmatch(strings.TrimSpace(line))
		if len(matches) == 5 {
			bytesVal, _ := strconv.ParseInt(matches[2], 10, 64)
			dir := matches[3]
			rid, _ := strconv.Atoi(matches[4])
			cur := res[rid]
			if dir == "up" {
				cur[0] += bytesVal
			} else {
				cur[1] += bytesVal
			}
			res[rid] = cur
		}
	}
	return res
}

// mergeRuleCounters 合并 mangle/IPT_FWD_ACCT 与 filter/IPT_FWD_FWD_ALLOW 两个链的字节计数，取较大值防单链失效导致 0 B/s
func mergeRuleCounters(a, b map[int][2]int64) map[int][2]int64 {
	res := make(map[int][2]int64, len(a)+len(b))
	for rid, v := range a {
		res[rid] = v
	}
	for rid, v := range b {
		cur := res[rid]
		if v[0] > cur[0] {
			cur[0] = v[0]
		}
		if v[1] > cur[1] {
			cur[1] = v[1]
		}
		res[rid] = cur
	}
	return res
}

func (m *Manager) readRuleCounters() map[int][2]int64 {
	if m.effectiveDryRun {
		res := make(map[int][2]int64)
		for rid, c := range m.relayCounters {
			res[rid] = [2]int64{c.loadUp(), c.loadDown()}
		}
		return res
	}
	var mangleRes, filterRes map[int][2]int64
	if m.mangleAcctOK {
		if out, err := m.runCmd("-t", "mangle", "-L", m.acctChain, "-n", "-v", "-x"); err == nil && out != "" {
			mangleRes = parseRuleCountersOutput(out)
		}
	}
	if out, err := m.runCmd("-t", "filter", "-L", m.fwdAllowChain, "-n", "-v", "-x"); err == nil && out != "" {
		filterRes = parseRuleCountersOutput(out)
	}
	return mergeRuleCounters(mangleRes, filterRes)
}

func (m *Manager) readHostNicBytes() (int64, int64) {
	if m.isLinux {
		if b, err := os.ReadFile("/proc/net/dev"); err == nil {
			var rxTotal, txTotal int64
			lines := strings.Split(string(b), "\n")
			for idx, line := range lines {
				if idx < 2 || !strings.Contains(line, ":") {
					continue
				}
				parts := strings.SplitN(line, ":", 2)
				iface := strings.TrimSpace(parts[0])
				if iface == "lo" {
					continue
				}
				fields := strings.Fields(parts[1])
				if len(fields) >= 9 {
					rx, _ := strconv.ParseInt(fields[0], 10, 64)
					tx, _ := strconv.ParseInt(fields[8], 10, 64)
					rxTotal += rx
					txTotal += tx
				}
			}
			return txTotal, rxTotal
		}
	}

	// macOS / BSD: netstat -ib
	if netstatBin, err := exec.LookPath("netstat"); err == nil {
		out, err := exec.Command(netstatBin, "-ib").Output()
		if err == nil {
			var inTotal, outTotal int64
			seen := make(map[string]bool)
			lines := strings.Split(string(out), "\n")
			for idx, line := range lines {
				if idx == 0 || !strings.Contains(line, "<Link#") {
					continue
				}
				fields := strings.Fields(line)
				if len(fields) >= 10 {
					iface := fields[0]
					if strings.HasPrefix(iface, "lo") || seen[iface] {
						continue
					}
					ibytes, err1 := strconv.ParseInt(fields[len(fields)-5], 10, 64)
					obytes, err2 := strconv.ParseInt(fields[len(fields)-2], 10, 64)
					if err1 == nil && err2 == nil {
						seen[iface] = true
						inTotal += ibytes
						outTotal += obytes
					}
				}
			}
			return outTotal, inTotal
		}
	}
	return 0, 0
}

func roundSpeed(bytes int64, dt float64) float64 {
	if bytes <= 0 || dt <= 0 {
		return 0
	}
	return math.Round(float64(bytes)/dt*100) / 100
}

func (m *Manager) SampleTraffic() {
	rules, err := database.DB.ListRules()
	if err != nil {
		return
	}

	m.mu.Lock()
	now := time.Now()
	dt := now.Sub(m.lastSampleTime).Seconds()
	if dt < 0.4 {
		m.mu.Unlock()
		return
	}
	m.lastSampleTime = now

	curOut, curIn := m.readHostNicBytes()
	if !m.hasHostBaseline {
		m.lastHostNetBytes = [2]int64{curOut, curIn}
		m.hasHostBaseline = true
	}
	hostDeltaUp := curOut - m.lastHostNetBytes[0]
	if hostDeltaUp < 0 {
		hostDeltaUp = 0
	}
	hostDeltaDown := curIn - m.lastHostNetBytes[1]
	if hostDeltaDown < 0 {
		hostDeltaDown = 0
	}
	m.lastHostNetBytes = [2]int64{curOut, curIn}

	m.hostUpSpeed = roundSpeed(hostDeltaUp, dt)
	m.hostDownSpeed = roundSpeed(hostDeltaDown, dt)
	m.hostUpBytes += hostDeltaUp
	m.hostDownBytes += hostDeltaDown

	counters := m.readRuleCounters()
	existingIDs := make(map[int]bool, len(rules))
	deltas := make(map[int][2]int64)
	for _, r := range rules {
		existingIDs[r.ID] = true
		if !r.Enabled || r.ResolvedIP == nil || *r.ResolvedIP == "" {
			m.ruleSpeeds[r.ID] = [2]float64{0, 0}
			continue
		}
		cur := counters[r.ID]
		prev, hasPrev := m.lastChainCounters[r.ID]
		if !hasPrev {
			prev = cur
		}
		m.lastChainCounters[r.ID] = cur

		dUp := cur[0] - prev[0]
		if dUp < 0 {
			dUp = cur[0]
		}
		dDown := cur[1] - prev[1]
		if dDown < 0 {
			dDown = cur[1]
		}

		m.ruleSpeeds[r.ID] = [2]float64{
			roundSpeed(dUp, dt),
			roundSpeed(dDown, dt),
		}
		if dUp > 0 || dDown > 0 {
			deltas[r.ID] = [2]int64{dUp, dDown}
		}
	}

	// 清理已删除规则的缓存计数，防止内存缓慢增长
	for rid := range m.ruleSpeeds {
		if !existingIDs[rid] {
			delete(m.ruleSpeeds, rid)
			delete(m.lastChainCounters, rid)
			delete(m.relayCounters, rid)
		}
	}
	m.mu.Unlock()

	if len(deltas) > 0 {
		database.DB.AddTrafficDelta(deltas)
	}
}

func (m *Manager) GetRuleSpeed(ruleID int) (float64, float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sp := m.ruleSpeeds[ruleID]
	return sp[0], sp[1]
}

// PurgeRuleConntrack 主动清理指定旧规则/已删除规则对应的陈旧 DNAT conntrack 流（解决删除规则或修改监听端口/协议后的 UDP 粘滞）
func (m *Manager) PurgeRuleConntrack(oldRule *model.ForwardRule) {
	if oldRule == nil {
		return
	}
	m.mu.Lock()
	isLinuxLive := m.isLinux && !m.effectiveDryRun
	m.mu.Unlock()
	if !isLinuxLive {
		return
	}
	cp := *oldRule
	cp.Enabled = false
	purgeStaleConntrackFlows([]*model.ForwardRule{&cp})
}

// ResetRuleCounterBaseline 在清零单条规则累计流量时同步重置内存采样基线，防止清零前的未采样增量被下一轮采样回写
func (m *Manager) ResetRuleCounterBaseline(ruleID int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ruleSpeeds[ruleID] = [2]float64{0, 0}
	if m.effectiveDryRun {
		if c, ok := m.relayCounters[ruleID]; ok {
			m.lastChainCounters[ruleID] = [2]int64{c.loadUp(), c.loadDown()}
		} else {
			m.lastChainCounters[ruleID] = [2]int64{0, 0}
		}
		return
	}
	counters := m.readRuleCounters()
	m.lastChainCounters[ruleID] = counters[ruleID]
}

// GetAllRuleSpeeds 原子获取同一采样周期内全部规则的上下行速率快照，避免多条规则或总览与明细出现跨周期不一致
func (m *Manager) GetAllRuleSpeeds() map[int][2]float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	snap := make(map[int][2]float64, len(m.ruleSpeeds))
	for k, v := range m.ruleSpeeds {
		snap[k] = v
	}
	return snap
}

func (m *Manager) GetHostTraffic() (upSpeed, downSpeed float64, upBytes, downBytes int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hostUpSpeed, m.hostDownSpeed, m.hostUpBytes, m.hostDownBytes
}

func (m *Manager) GetStatus(activeRules []*model.ForwardRule, fwRules ...[]*model.FirewallRule) map[string]interface{} {
	var allFwRules []*model.FirewallRule
	if len(fwRules) > 0 {
		allFwRules = fwRules[0]
	}
	return m.GetStatusWithOptions(activeRules, allFwRules, false)
}

func (m *Manager) GetStatusWithOptions(activeRules []*model.ForwardRule, allFwRules []*model.FirewallRule, includeLiveCounters bool) map[string]interface{} {
	m.mu.Lock()
	inChain := m.inputChain
	preChain := m.preroutingChain
	dnatChain := m.dnatChain
	postChain := m.postroutingChain
	fwdChain := m.forwardChain
	fwdAllow := m.fwdAllowChain
	acctChain := m.acctChain
	includeAcct := m.mangleAcctOK || m.effectiveDryRun
	effDryRun := m.effectiveDryRun
	isLinux := m.isLinux
	isMacOS := m.isMacOS
	m.mu.Unlock()

	nics := GetLocalNicIPs()
	defaultSnat := GetLocalSnatIP("")
	sysName := runtime.GOOS

	preview := []string{
		fmt.Sprintf("# 运行平台: %s | 防火墙策略: 默认全部禁止 (DROP) + 白名单放行 + 转发规则自动过白", sysName),
		fmt.Sprintf("# 专用链: filter/%s, nat/%s -> nat/%s, nat/%s, filter/%s -> filter/%s, mangle/%s", inChain, preChain, dnatChain, postChain, fwdChain, fwdAllow, acctChain),
		fmt.Sprintf("# 双表流量统计: mangle/%s (enabled=%v) + filter/%s 取最大值，兼容全网卡(含 TUN/WireGuard 点对点网卡)", acctChain, includeAcct, fwdAllow),
		fmt.Sprintf("# 本机默认路由 SNAT IP: %s", defaultSnat),
		"sysctl -w net.ipv4.ip_forward=1",
	}

	inputCmds, preFwCmds, fwdFwCmds := m.BuildFirewallCommands(allFwRules, activeRules)
	if len(inputCmds) > 0 || len(preFwCmds) > 0 || len(fwdFwCmds) > 0 {
		preview = append(preview, "\n# ==================== 防火墙访问控制规则（默认全禁 + 白名单放行） ====================")
		for _, args := range inputCmds {
			preview = append(preview, "iptables "+strings.Join(args, " "))
		}
		for _, args := range preFwCmds {
			preview = append(preview, "iptables "+strings.Join(args, " "))
		}
		for _, args := range fwdFwCmds {
			preview = append(preview, "iptables "+strings.Join(args, " "))
		}
	}

	sharedTargets := countSharedTargets(activeRules)
	for _, r := range activeRules {
		if !r.Enabled || r.ResolvedIP == nil || *r.ResolvedIP == "" {
			continue
		}
		snat := GetLocalSnatIP(*r.ResolvedIP)
		if r.SnatIP != nil && IsIPv4Address(*r.SnatIP) {
			snat = strings.TrimSpace(*r.SnatIP)
		}
		wlLabel := "全部来源(自动过白)"
		if r.WhitelistIPs != nil && *r.WhitelistIPs != "" {
			wlLabel = *r.WhitelistIPs
		}
		preview = append(preview, fmt.Sprintf(
			"\n# [Rule #%d] %s (%s :%d -> %s [%s]:%d, SNAT: %s, 白名单: %s)",
			r.ID, r.Name, strings.ToUpper(r.Protocol), r.ListenPort, r.TargetHost, *r.ResolvedIP, r.TargetPort, snat, wlLabel,
		))
		for _, args := range m.buildRuleCommandsInternal(r, "-A", sharedTargets, includeAcct) {
			preview = append(preview, "iptables "+strings.Join(args, " "))
		}
	}

	// 仅在预览页请求时附加 Linux 内核实时计数器快照（加锁避免与 SyncAll 并发或读到半刷新的链）
	if includeLiveCounters && isLinux && !effDryRun {
		m.mu.Lock()
		var acctOut, fwdOut, inOut string
		if includeAcct {
			if out, err := m.runCmd("-t", "mangle", "-L", acctChain, "-n", "-v"); err == nil {
				acctOut = strings.TrimSpace(out)
			}
		}
		if out, err := m.runCmd("-t", "filter", "-L", fwdAllow, "-n", "-v"); err == nil {
			fwdOut = strings.TrimSpace(out)
		}
		if out, err := m.runCmd("-t", "filter", "-L", inChain, "-n", "-v"); err == nil {
			inOut = strings.TrimSpace(out)
		}
		m.mu.Unlock()

		preview = append(preview, "\n# ==================== 内核实时命中计数器快照 ====================")
		if acctOut != "" {
			preview = append(preview, "# [mangle/"+acctChain+"]\n"+acctOut)
		}
		if fwdOut != "" {
			preview = append(preview, "\n# [filter/"+fwdAllow+"]\n"+fwdOut)
		}
		if inOut != "" {
			preview = append(preview, "\n# [filter/"+inChain+"]\n"+inOut)
		}
	}

	return map[string]interface{}{
		"dry_run":            effDryRun,
		"os_name":            sysName,
		"is_linux":           isLinux,
		"is_macos":           isMacOS,
		"ip_forward_enabled": m.CheckIPForwardStatus(),
		"default_policy":     "DROP",
		"mangle_acct_ok":     includeAcct,
		"default_snat_ip":    defaultSnat,
		"local_nics":         nics,
		"commands_preview":   strings.Join(preview, "\n"),
	}
}
