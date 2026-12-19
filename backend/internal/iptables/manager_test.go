package iptables

import (
	"reflect"
	"strings"
	"testing"

	"wallfacer-forwarder/internal/model"
)

func TestComputeForwardJumpPlan(t *testing.T) {
	// 1. 历史版本把 IPT_FWD_FORWARD 插在第 1 行，后面有管理员的 DROP 规则和 CentOS 兜底 REJECT
	specOld := strings.Join([]string{
		"-P FORWARD ACCEPT",
		"-A FORWARD -j IPT_FWD_FORWARD",
		"-A FORWARD -s 1.2.3.4/32 -j DROP",
		"-A FORWARD -i eth0 -p tcp -m tcp --dport 3306 -j DROP",
		"-A FORWARD -j REJECT --reject-with icmp-host-prohibited",
	}, "\n")
	already, insertPos, oldIndices := computeForwardJumpPlan(specOld, "IPT_FWD_FORWARD")
	if already {
		t.Fatalf("expected misplaced line-1 jump to require relocation")
	}
	// 应在现有第 4 行 (REJECT) 之前插入，并删除旧的第 1 行
	if insertPos != 4 {
		t.Fatalf("expected insertPos=4 (before catch-all REJECT), got %d", insertPos)
	}
	if !reflect.DeepEqual(oldIndices, []int{1}) {
		t.Fatalf("expected oldIndices=[1], got %v", oldIndices)
	}

	// 2. 已经处于正确位置（位于具体 DROP 之后、兜底 REJECT 之前）-> 无需改动
	specGood := strings.Join([]string{
		"-P FORWARD ACCEPT",
		"-A FORWARD -s 1.2.3.4/32 -j DROP",
		"-A FORWARD -i eth0 -p tcp -m tcp --dport 3306 -j DROP",
		"-A FORWARD -j IPT_FWD_FORWARD",
		"-A FORWARD -j REJECT --reject-with icmp-host-prohibited",
	}, "\n")
	already, insertPos, oldIndices = computeForwardJumpPlan(specGood, "IPT_FWD_FORWARD")
	if !already || insertPos != 0 || len(oldIndices) != 0 {
		t.Fatalf("expected alreadyCorrect=true, got already=%v insertPos=%d old=%v", already, insertPos, oldIndices)
	}

	// 3. Docker 宿主机（无兜底 REJECT，有 DOCKER-USER）-> 应追加到末尾（insertPos=0），绝不抢在 DOCKER-USER 前面
	specDocker := strings.Join([]string{
		"-P FORWARD DROP",
		"-A FORWARD -j DOCKER-USER",
		"-A FORWARD -j DOCKER-ISOLATION-STAGE-1",
		"-A FORWARD -o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
	}, "\n")
	already, insertPos, oldIndices = computeForwardJumpPlan(specDocker, "IPT_FWD_FORWARD")
	if already || insertPos != 0 || len(oldIndices) != 0 {
		t.Fatalf("expected append at end for docker host, got already=%v insertPos=%d old=%v", already, insertPos, oldIndices)
	}

	// 4. UFW 宿主机 -> 排在 ufw-before-forward / ufw-after-forward 之后、ufw-reject-forward 之前
	specUFW := strings.Join([]string{
		"-P FORWARD DROP",
		"-A FORWARD -j ufw-before-logging-forward",
		"-A FORWARD -j ufw-before-forward",
		"-A FORWARD -j ufw-after-forward",
		"-A FORWARD -j ufw-after-logging-forward",
		"-A FORWARD -j ufw-reject-forward",
		"-A FORWARD -j ufw-track-forward",
	}, "\n")
	already, insertPos, oldIndices = computeForwardJumpPlan(specUFW, "IPT_FWD_FORWARD")
	if already || insertPos != 5 || len(oldIndices) != 0 {
		t.Fatalf("expected insertPos=5 (before ufw-reject-forward), got already=%v insertPos=%d old=%v", already, insertPos, oldIndices)
	}
}

func TestBuildInputGuardCommands(t *testing.T) {
	// 1. 管理员配置了内网白名单 + 对外禁止访问端口 + 封禁外部 IP
	inputSpec := strings.Join([]string{
		"-P INPUT ACCEPT",
		"-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-A INPUT -i lo -j ACCEPT",
		"-A INPUT -s 10.0.0.0/8 -p tcp -m tcp --dport 10080 -j ACCEPT",
		"-A INPUT -p tcp -m tcp --dport 10080 -j DROP",
		"-A INPUT -s 5.6.7.8/32 -j REJECT --reject-with icmp-port-unreachable",
		"-A INPUT -i eth0 -p tcp -m multiport --dports 3306,6379 -j DROP",
	}, "\n")

	cmds := buildInputGuardCommands(inputSpec, "", "IPT_FWD_INPUT", "IPT_FWD_PREROUTING", "IPT_FWD_DNAT", false)
	var lines []string
	for _, c := range cmds {
		lines = append(lines, strings.Join(c, " "))
	}
	got := strings.Join(lines, "\n")

	wantLines := []string{
		"-t nat -A IPT_FWD_PREROUTING -s 10.0.0.0/8 -p tcp -m tcp --dport 10080 -j IPT_FWD_DNAT",
		"-t nat -A IPT_FWD_PREROUTING -p tcp -m tcp --dport 10080 -j RETURN",
		"-t nat -A IPT_FWD_PREROUTING -s 5.6.7.8/32 -j RETURN",
		"-t nat -A IPT_FWD_PREROUTING -i eth0 -p tcp -m multiport --dports 3306,6379 -j RETURN",
		"-t nat -A IPT_FWD_PREROUTING -j IPT_FWD_DNAT",
	}
	want := strings.Join(wantLines, "\n")
	if got != want {
		t.Fatalf("unexpected guard commands:\ngot:\n%s\n\nwant:\n%s", got, want)
	}

	// 2. CentOS 默认末尾兜底 REJECT：respectInputPolicy=false 时不阻断正常转发
	centosSpec := strings.Join([]string{
		"-P INPUT ACCEPT",
		"-A INPUT -j IPT_FWD_INPUT",
		"-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT",
		"-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT",
		"-A INPUT -j REJECT --reject-with icmp-host-prohibited",
	}, "\n")
	cmdsDefault := buildInputGuardCommands(centosSpec, "", "IPT_FWD_INPUT", "IPT_FWD_PREROUTING", "IPT_FWD_DNAT", false)
	if len(cmdsDefault) != 1 || strings.Join(cmdsDefault[0], " ") != "-t nat -A IPT_FWD_PREROUTING -j IPT_FWD_DNAT" {
		t.Fatalf("expected fallback jump only when no specific block rules, got %v", cmdsDefault)
	}

	// 3. respectInputPolicy=true 时严格遵守默认拒绝，仅显式 ACCEPT 规则跳转 DNAT
	cmdsStrict := buildInputGuardCommands(centosSpec, "", "IPT_FWD_INPUT", "IPT_FWD_PREROUTING", "IPT_FWD_DNAT", true)
	if len(cmdsStrict) != 1 || strings.Join(cmdsStrict[0], " ") != "-t nat -A IPT_FWD_PREROUTING -p tcp -m tcp --dport 22 -j IPT_FWD_DNAT" {
		t.Fatalf("expected strict mode to allow only explicit ACCEPT rules, got %v", cmdsStrict)
	}

	// 4. UFW ufw-user-input 中的对外禁止规则也能被同步拦截
	ufwInput := "-A ufw-user-input -i eth0 -p tcp -m tcp --dport 10080 -j DROP"
	cmdsUFW := buildInputGuardCommands("-P INPUT DROP\n-A INPUT -j ufw-before-input", ufwInput, "IPT_FWD_INPUT", "IPT_FWD_PREROUTING", "IPT_FWD_DNAT", false)
	if len(cmdsUFW) != 2 || !strings.Contains(strings.Join(cmdsUFW[0], " "), "--dport 10080 -j RETURN") {
		t.Fatalf("expected UFW deny rule mirrored as RETURN, got %v", cmdsUFW)
	}
}

func TestBuildFirewallAndWhitelistCommands(t *testing.T) {
	m := &Manager{
		inputChain:       "IPT_FWD_INPUT",
		preroutingChain:  "IPT_FWD_PREROUTING",
		dnatChain:        "IPT_FWD_DNAT",
		postroutingChain: "IPT_FWD_POSTROUTING",
		forwardChain:     "IPT_FWD_FORWARD",
		fwdAllowChain:    "IPT_FWD_FWD_ALLOW",
	}

	port3306 := "3306"
	srcOffice := "10.0.0.0/8"
	ifaceEth0 := "eth0"
	fwRules := []*model.FirewallRule{
		{ID: 1, Name: "禁止外网3306", Action: "DROP", Direction: "input", Protocol: "tcp", Port: &port3306, InInterface: &ifaceEth0, Priority: 100, Enabled: true},
		{ID: 2, Name: "办公网放行3306", Action: "ACCEPT", Direction: "input", Protocol: "tcp", Port: &port3306, SourceCIDR: &srcOffice, Priority: 10, Enabled: true},
		{ID: 3, Name: "全局封禁恶意IP", Action: "DROP", Direction: "both", Protocol: "all", SourceCIDR: ptrStr("9.9.9.9"), Priority: 50, Enabled: true},
	}
	fwdRules := []*model.ForwardRule{
		{ID: 7, Name: "白名单转发", Protocol: "tcp", ListenPort: 10080, TargetHost: "1.2.3.4", TargetPort: 443, ResolvedIP: ptrStr("1.2.3.4"), WhitelistIPs: ptrStr("10.0.0.0/8,1.1.1.1"), Enabled: true},
	}

	inCmds, preCmds, fwdCmds := m.BuildFirewallCommands(fwRules, fwdRules)
	var inLines, preLines, fwdLines []string
	for _, c := range inCmds {
		inLines = append(inLines, strings.Join(c, " "))
	}
	for _, c := range preCmds {
		preLines = append(preLines, strings.Join(c, " "))
	}
	for _, c := range fwdCmds {
		fwdLines = append(fwdLines, strings.Join(c, " "))
	}
	inJoined := strings.Join(inLines, "\n")
	preJoined := strings.Join(preLines, "\n")
	fwdJoined := strings.Join(fwdLines, "\n")

	// 验证内置防自锁规则位于最前
	if !strings.Contains(inLines[0], "-i lo") || !strings.Contains(inLines[1], "RELATED,ESTABLISHED") {
		t.Fatalf("missing anti-lockout rules at top of IPT_FWD_INPUT:\n%s", inJoined)
	}
	// 验证优先级 10 (ACCEPT) 排在优先级 100 (DROP) 之前
	idxAccept := strings.Index(inJoined, "ipt_fw_2")
	idxDrop := strings.Index(inJoined, "ipt_fw_1")
	if idxAccept < 0 || idxDrop < 0 || idxAccept > idxDrop {
		t.Fatalf("priority order wrong in IPT_FWD_INPUT:\n%s", inJoined)
	}
	// 验证转发白名单非白名单源丢弃规则与末尾默认全部禁止 (DROP) 规则已生成
	if !strings.Contains(inJoined, "--dport 10080 -m comment --comment ipt_fwd_wl_drop_7 -j DROP") {
		t.Fatalf("missing forward whitelist non-matching DROP in IPT_FWD_INPUT:\n%s", inJoined)
	}
	if !strings.HasSuffix(inJoined, "-t filter -A IPT_FWD_INPUT -m comment --comment ipt_fw_default_deny -j DROP") {
		t.Fatalf("missing default-deny DROP at end of IPT_FWD_INPUT:\n%s", inJoined)
	}
	// 验证全局封禁在 PREROUTING 执行 RETURN 且末尾跳转 IPT_FWD_DNAT 自动过白转发规则
	if !strings.Contains(preJoined, "-s 9.9.9.9 -m comment --comment ipt_fw_3 -j RETURN") ||
		!strings.HasSuffix(preJoined, "-t nat -A IPT_FWD_PREROUTING -j IPT_FWD_DNAT") {
		t.Fatalf("unexpected PREROUTING guard chain:\n%s", preJoined)
	}
	// 验证 FORWARD 链：全局封禁 DROP -> 跳转 IPT_FWD_FWD_ALLOW 自动过白转发规则 -> RELATED,ESTABLISHED -> 默认全部禁止 DROP
	if !strings.Contains(fwdJoined, "-s 9.9.9.9 -m comment --comment ipt_fw_3 -j DROP") ||
		!strings.Contains(fwdJoined, "-t filter -A IPT_FWD_FORWARD -j IPT_FWD_FWD_ALLOW") ||
		!strings.HasSuffix(fwdJoined, "-t filter -A IPT_FWD_FORWARD -m comment --comment ipt_fw_fwd_default_deny -j DROP") {
		t.Fatalf("unexpected FORWARD guard chain:\n%s", fwdJoined)
	}

	// 验证即使防火墙规则为空，IPT_FWD_INPUT 依然内置放行 lo、ESTABLISHED、SSH 22 端口并末尾默认全部禁止 (DROP)
	emptyIn, emptyPre, emptyFwd := m.BuildFirewallCommands(nil, nil)
	if len(emptyIn) != 4 ||
		!strings.Contains(strings.Join(emptyIn[2], " "), "--dport 22 -m comment --comment ipt_fw_safe_ssh -j ACCEPT") ||
		!strings.Contains(strings.Join(emptyIn[3], " "), "ipt_fw_default_deny -j DROP") {
		t.Fatalf("empty firewall rules should allow TCP 22 and enforce INPUT default-deny: %v", emptyIn)
	}
	if len(emptyPre) != 1 || strings.Join(emptyPre[0], " ") != "-t nat -A IPT_FWD_PREROUTING -j IPT_FWD_DNAT" {
		t.Fatalf("empty firewall rules should jump PREROUTING to DNAT: %v", emptyPre)
	}
	if len(emptyFwd) != 4 ||
		!strings.Contains(strings.Join(emptyFwd[1], " "), "ipt_fw_fwd_stale_dnat_drop -j DROP") ||
		!strings.Contains(strings.Join(emptyFwd[3], " "), "ipt_fw_fwd_default_deny -j DROP") {
		t.Fatalf("empty firewall rules should drop stale DNAT and enforce FORWARD default-deny: %v", emptyFwd)
	}

	// 验证转发规则白名单 DNAT & FWD_ALLOW
	ruleCmds := m.BuildRuleCommands(fwdRules[0], "-A")
	var rLines []string
	for _, c := range ruleCmds {
		rLines = append(rLines, strings.Join(c, " "))
	}
	rJoined := strings.Join(rLines, "\n")
	if !strings.Contains(rJoined, "-s 10.0.0.0/8 -p tcp --dport 10080") || !strings.Contains(rJoined, "-s 1.1.1.1 -p tcp --dport 10080") {
		t.Fatalf("missing per-CIDR whitelist DNAT rules:\n%s", rJoined)
	}
	if !strings.Contains(rJoined, "-t filter -A IPT_FWD_FWD_ALLOW -s 10.0.0.0/8") {
		t.Fatalf("missing FWD_ALLOW upload whitelist rule:\n%s", rJoined)
	}
}

func ptrStr(s string) *string { return &s }

func TestMangleAcctCtprotoAndCompatFallback(t *testing.T) {
	m := &Manager{
		inputChain:       "IPT_FWD_INPUT",
		preroutingChain:  "IPT_FWD_PREROUTING",
		dnatChain:        "IPT_FWD_DNAT",
		postroutingChain: "IPT_FWD_POSTROUTING",
		forwardChain:     "IPT_FWD_FORWARD",
		fwdAllowChain:    "IPT_FWD_FWD_ALLOW",
		acctChain:        "IPT_FWD_ACCT",
	}

	// 1. 独立目标（如 WireGuard 走 aaitr569 网卡）：不使用 --ctorigdstport，并生成 mangle/IPT_FWD_ACCT 计数规则
	wgRule := &model.ForwardRule{
		ID: 1, Name: "Verizon-wireguard", Protocol: "tcp+udp", ListenPort: 19147,
		TargetHost: "10.64.11.2", TargetPort: 19147, ResolvedIP: ptrStr("10.64.11.2"), Enabled: true,
	}
	shared := countSharedTargets([]*model.ForwardRule{wgRule})
	cmds := m.buildRuleCommandsInternal(wgRule, "-A", shared, true)
	var lines []string
	for _, c := range cmds {
		lines = append(lines, strings.Join(c, " "))
	}
	joined := strings.Join(lines, "\n")
	if strings.Contains(joined, "--ctorigdstport") {
		t.Fatalf("unique target should not require --ctorigdstport:\n%s", joined)
	}
	if !strings.Contains(joined, "-t mangle -A IPT_FWD_ACCT -p udp -d 10.64.11.2 --dport 19147 -m comment --comment ipt_fwd_up_1 -j RETURN") ||
		!strings.Contains(joined, "-t mangle -A IPT_FWD_ACCT -p udp -s 10.64.11.2 --sport 19147 -m comment --comment ipt_fwd_down_1 -j RETURN") {
		t.Fatalf("missing mangle accounting rules for TUN/WireGuard rule:\n%s", joined)
	}

	// 2. 多规则共享同一目标时，必须携带 --ctproto <proto> 与 --ctorigdstport
	sharedRuleA := &model.ForwardRule{
		ID: 10, Name: "SharedA", Protocol: "tcp", ListenPort: 10001,
		TargetHost: "1.2.3.4", TargetPort: 443, ResolvedIP: ptrStr("1.2.3.4"), Enabled: true,
	}
	sharedRuleB := &model.ForwardRule{
		ID: 11, Name: "SharedB", Protocol: "tcp", ListenPort: 10002,
		TargetHost: "1.2.3.4", TargetPort: 443, ResolvedIP: ptrStr("1.2.3.4"), Enabled: true,
	}
	shared2 := countSharedTargets([]*model.ForwardRule{sharedRuleA, sharedRuleB})
	cmdsShared := m.buildRuleCommandsInternal(sharedRuleA, "-A", shared2, true)
	var sLines []string
	for _, c := range cmdsShared {
		sLines = append(sLines, strings.Join(c, " "))
	}
	sJoined := strings.Join(sLines, "\n")
	if !strings.Contains(sJoined, "-m conntrack --ctproto tcp --ctstate DNAT --ctorigdstport 10001") {
		t.Fatalf("shared target missing --ctproto tcp alongside --ctorigdstport:\n%s", sJoined)
	}

	// 3. 验证 iptCounterRe 同时解析 mangle RETURN / 无 target 列 和 filter ACCEPT，并验证双表计数器合并取最大值
	sampleMangle := strings.Join([]string{
		"Chain IPT_FWD_ACCT (1 references)",
		"    pkts      bytes target     prot opt in     out     source               destination",
		"   781230 319246296 RETURN     udp  --  *      *       0.0.0.0/0            10.64.11.2           udp dpt:19147 /* ipt_fwd_up_1 */",
		"   797748 325142188            udp  --  *      *       10.64.11.2           0.0.0.0/0            udp spt:19147 /* ipt_fwd_down_1 */",
	}, "\n")
	sampleFilter := strings.Join([]string{
		"Chain IPT_FWD_FWD_ALLOW (1 references)",
		"    pkts      bytes target     prot opt in     out     source               destination",
		"     1000    500000 ACCEPT     tcp  --  *      *       0.0.0.0/0            103.175.99.166       tcp dpt:8127 /* ipt_fwd_up_3 */",
		"     2000    900000 ACCEPT     tcp  --  *      *       103.175.99.166       0.0.0.0/0            tcp spt:8127 /* ipt_fwd_down_3 */",
	}, "\n")
	merged := mergeRuleCounters(parseRuleCountersOutput(sampleMangle), parseRuleCountersOutput(sampleFilter))
	if merged[1] != [2]int64{319246296, 325142188} {
		t.Fatalf("unexpected rule #1 merged counters: %v", merged[1])
	}
	if merged[3] != [2]int64{500000, 900000} {
		t.Fatalf("unexpected rule #3 merged counters: %v", merged[3])
	}

	// 4. 验证兼容降级函数能正确剥离 addrtype 与 --ctproto/--ctorigdstport
	fb, ok := buildCompatFallbackArgs([]string{"-t", "mangle", "-A", "IPT_FWD_ACCT", "-p", "tcp", "-s", "1.2.3.4", "--sport", "443", "-m", "conntrack", "--ctproto", "tcp", "--ctorigdstport", "10001", "-m", "comment", "--comment", "ipt_fwd_down_10"})
	if !ok {
		t.Fatalf("expected fallback args")
	}
	if strings.Contains(strings.Join(fb, " "), "conntrack") || strings.Contains(strings.Join(fb, " "), "ctorigdstport") {
		t.Fatalf("fallback did not cleanly strip orphan conntrack: %v", fb)
	}
}

func TestStaleConntrackDetectionAndNetlinkMsg(t *testing.T) {
	// 复现真实场景：规则 #1 (19147) 目标已由 108.202.51.163 改为 10.64.11.2 (SNAT 10.64.11.1)，
	// 但 conntrack 中仍残留 WireGuard 旧 UDP [ASSURED] 条目，同时存在本机 80/51820 连接和另一条健康转发连接
	procSample := strings.Join([]string{
		"ipv4     2 tcp      6 431997 ESTABLISHED src=108.202.51.163 dst=10.77.17.180 sport=51797 dport=80 src=10.77.17.180 dst=108.202.51.163 sport=80 dport=51797 [ASSURED] mark=0 zone=0 use=2",
		"ipv4     2 udp      17 119 src=10.100.129.115 dst=10.77.17.180 sport=13232 dport=19147 src=108.202.51.163 dst=10.77.17.180 sport=19147 dport=13232 [ASSURED] mark=0 zone=0 use=2",
		"ipv4     2 udp      17 119 src=108.202.51.163 dst=10.77.17.180 sport=36637 dport=51820 src=10.77.17.180 dst=108.202.51.163 sport=51820 dport=36637 [ASSURED] mark=0 zone=0 use=2",
		"ipv4     2 tcp      6 300 ESTABLISHED src=1.2.3.4 dst=10.77.17.180 sport=44444 dport=33345 src=108.202.51.163 dst=10.77.17.180 sport=21345 dport=44444 [ASSURED] mark=0 zone=0 use=2",
	}, "\n")

	entries := parseProcConntrack(procSample)
	if len(entries) != 4 {
		t.Fatalf("expected 4 parsed conntrack entries, got %d", len(entries))
	}

	rules := []*model.ForwardRule{
		{
			ID: 1, Name: "Verizon-wireguard", Protocol: "tcp+udp", ListenPort: 19147,
			TargetHost: "10.64.11.2", TargetPort: 19147, ResolvedIP: ptrStr("10.64.11.2"), SnatIP: ptrStr("10.64.11.1"), Enabled: true,
		},
		{
			ID: 2, Name: "Verizon-ss", Protocol: "tcp+udp", ListenPort: 33345,
			TargetHost: "108.202.51.163", TargetPort: 21345, ResolvedIP: ptrStr("108.202.51.163"), SnatIP: ptrStr("10.77.17.180"), Enabled: true,
		},
	}

	stale := findStaleConntrackEntries(entries, rules, func(string) string { return "10.77.17.180" })
	if len(stale) != 1 {
		t.Fatalf("expected exactly 1 stale entry (old WireGuard 19147), got %d: %+v", len(stale), stale)
	}
	if stale[0].OrigDport != 19147 || stale[0].ReplySrc != "108.202.51.163" {
		t.Fatalf("unexpected stale entry selected: %+v", stale[0])
	}

	msg, ok := buildConntrackDeleteNetlinkMsg(stale[0], 1)
	if !ok || len(msg) < 40 || len(msg)%4 != 0 {
		t.Fatalf("invalid netlink delete message: ok=%v len=%d", ok, len(msg))
	}
}

func TestMultiSourceCIDRFirewallCommands(t *testing.T) {
	// 1. 校验多 IP/CIDR 规范化（支持中英文逗号、分号、空格、换行及去重）
	norm, err := NormalizeSourceCIDRs("10.100.129.115/32，172.31.12.49\n10.42.3.163/32; 10.100.129.115/32 10.0.0.5/24")
	if err != nil || norm == nil {
		t.Fatalf("unexpected error normalizing multi source CIDRs: norm=%v err=%v", norm, err)
	}
	wantNorm := "10.100.129.115/32,172.31.12.49,10.42.3.163/32,10.0.0.0/24"
	if *norm != wantNorm {
		t.Fatalf("got normalized=%q want=%q", *norm, wantNorm)
	}

	// 包含 0.0.0.0/0 或 any 时视为全部来源（nil）
	if anyRes, err := NormalizeSourceCIDRs("10.0.0.1, 0.0.0.0/0"); err != nil || anyRes != nil {
		t.Fatalf("expected nil for 0.0.0.0/0 wildcard, got %v err=%v", anyRes, err)
	}

	// 2. 校验非法 IP 会被拒绝
	if _, err := NormalizeSourceCIDRs("10.100.129.115, 999.1.1.1"); err == nil {
		t.Fatalf("expected error for invalid IP in multi-source list")
	}

	// 3. 校验多来源 IP 在 input & both 方向下会展开为多条独立 iptables -s 规则
	m := &Manager{
		inputChain:       "IPT_FWD_INPUT",
		preroutingChain:  "IPT_FWD_PREROUTING",
		dnatChain:        "IPT_FWD_DNAT",
		postroutingChain: "IPT_FWD_POSTROUTING",
		forwardChain:     "IPT_FWD_FORWARD",
		fwdAllowChain:    "IPT_FWD_FWD_ALLOW",
	}
	fwRules := []*model.FirewallRule{
		{
			ID: 9, Name: "多节点内网放行", Action: "ACCEPT", Direction: "both", Protocol: "all",
			SourceCIDR: norm, Priority: 10, Enabled: true,
		},
	}
	inCmds, preCmds, fwdCmds := m.BuildFirewallCommands(fwRules, nil)
	join := func(cmds [][]string) string {
		var lines []string
		for _, c := range cmds {
			lines = append(lines, strings.Join(c, " "))
		}
		return strings.Join(lines, "\n")
	}
	inJoined, preJoined, fwdJoined := join(inCmds), join(preCmds), join(fwdCmds)
	for _, ip := range []string{"10.100.129.115/32", "172.31.12.49", "10.42.3.163/32", "10.0.0.0/24"} {
		if !strings.Contains(inJoined, "-s "+ip+" -m comment --comment ipt_fw_9 -j ACCEPT") {
			t.Fatalf("missing INPUT rule for %s:\n%s", ip, inJoined)
		}
		if !strings.Contains(preJoined, "-s "+ip+" -m comment --comment ipt_fw_9 -j IPT_FWD_DNAT") {
			t.Fatalf("missing PREROUTING rule for %s:\n%s", ip, preJoined)
		}
		if !strings.Contains(fwdJoined, "-s "+ip+" -m comment --comment ipt_fw_9 -j ACCEPT") {
			t.Fatalf("missing FORWARD rule for %s:\n%s", ip, fwdJoined)
		}
	}
}
