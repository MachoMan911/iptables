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

func IsIPv4Address(host string) bool {
	ip := net.ParseIP(strings.TrimSpace(host))
	return ip != nil && ip.To4() != nil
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
	preroutingChain  string
	postroutingChain string
	forwardChain     string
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

// ReloadConfig 根据已加载的 config.yaml 刷新链前缀与运行模式（必须在 main() 调用 config.Load 之后调用）
func (m *Manager) ReloadConfig() {
	snap := config.Snapshot()
	prefix := strings.TrimSpace(snap.Iptables.ChainPrefix)
	if prefix == "" {
		prefix = "IPT_FWD"
	}
	iptBin, _ := exec.LookPath("iptables")
	sysOS := runtime.GOOS
	isLinux := sysOS == "linux"
	isMac := sysOS == "darwin"
	cfgDryRun := snap.Iptables.DryRun
	effDryRun := cfgDryRun || !isLinux || iptBin == "" || os.Geteuid() != 0
	// 仅在未显式配置 dry_run: true 且无法直接调用 Linux iptables 时启用原生转发器
	nativeRelay := !cfgDryRun && effDryRun

	m.mu.Lock()
	defer m.mu.Unlock()
	m.preroutingChain = prefix + "_PREROUTING"
	m.postroutingChain = prefix + "_POSTROUTING"
	m.forwardChain = prefix + "_FORWARD"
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
	cmd := exec.Command(m.iptablesBin, args...)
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

func (m *Manager) ensureChains() {
	if m.effectiveDryRun {
		return
	}
	_, _ = m.runCmd("-t", "nat", "-N", m.preroutingChain)
	_, _ = m.runCmd("-t", "nat", "-N", m.postroutingChain)
	_, _ = m.runCmd("-t", "filter", "-N", m.forwardChain)

	if _, err := m.runCmd("-t", "nat", "-C", "PREROUTING", "-j", m.preroutingChain); err != nil {
		_, _ = m.runCmd("-t", "nat", "-A", "PREROUTING", "-j", m.preroutingChain)
	}
	if _, err := m.runCmd("-t", "nat", "-C", "POSTROUTING", "-j", m.postroutingChain); err != nil {
		_, _ = m.runCmd("-t", "nat", "-A", "POSTROUTING", "-j", m.postroutingChain)
	}
	if _, err := m.runCmd("-t", "filter", "-C", "FORWARD", "-j", m.forwardChain); err != nil {
		_, _ = m.runCmd("-t", "filter", "-I", "FORWARD", "1", "-j", m.forwardChain)
	}
}

func expandProtocols(proto string) []string {
	p := strings.ToLower(strings.TrimSpace(proto))
	if p == "tcp+udp" {
		return []string{"tcp", "udp"}
	}
	return []string{p}
}

func (m *Manager) BuildRuleCommands(rule *model.ForwardRule, action string) [][]string {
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
	var cmds [][]string

	for _, proto := range expandProtocols(rule.Protocol) {
		// 1. PREROUTING DNAT
		cmds = append(cmds, []string{
			"-t", "nat", action, m.preroutingChain,
			"-p", proto, "--dport", listenPortStr,
			"-m", "comment", "--comment", commentBase,
			"-j", "DNAT", "--to-destination", fmt.Sprintf("%s:%d", resolvedIP, rule.TargetPort),
		})
		// 2. POSTROUTING SNAT（使用 conntrack --ctstate DNAT --ctorigdstport 精准限定仅转发流量且区分同目标多规则）
		cmds = append(cmds, []string{
			"-t", "nat", action, m.postroutingChain,
			"-p", proto, "-d", resolvedIP, "--dport", targetPortStr,
			"-m", "conntrack", "--ctstate", "DNAT", "--ctorigdstport", listenPortStr,
			"-m", "comment", "--comment", commentBase,
			"-j", "SNAT", "--to-source", snatIP,
		})
		// 3. FILTER FORWARD 上行放行与字节计数
		cmds = append(cmds, []string{
			"-t", "filter", action, m.forwardChain,
			"-p", proto, "-d", resolvedIP, "--dport", targetPortStr,
			"-m", "conntrack", "--ctstate", "DNAT", "--ctorigdstport", listenPortStr,
			"-m", "comment", "--comment", commentUp,
			"-j", "ACCEPT",
		})
		// 4. FILTER FORWARD 下行放行与字节计数
		cmds = append(cmds, []string{
			"-t", "filter", action, m.forwardChain,
			"-p", proto, "-s", resolvedIP, "--sport", targetPortStr,
			"-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "--ctorigdstport", listenPortStr,
			"-m", "comment", "--comment", commentDown,
			"-j", "ACCEPT",
		})
	}
	return cmds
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
	m.mu.Lock()
	m.EnsureIPForwardEnabled()
	m.ensureChains()

	// 在 flush 前先结算最后一段尚未采样的 iptables 字节增量
	pendingDeltas := m.collectPendingChainDeltasLocked()

	var executed []string
	flushArgs := [][]string{
		{"-t", "nat", "-F", m.preroutingChain},
		{"-t", "nat", "-F", m.postroutingChain},
		{"-t", "filter", "-F", m.forwardChain},
	}
	for _, args := range flushArgs {
		_, _ = m.runCmd(args...)
		executed = append(executed, "iptables "+strings.Join(args, " "))
	}

	if !m.effectiveDryRun {
		m.lastChainCounters = make(map[int][2]int64)
	}

	var syncErr error
	for _, r := range rules {
		if !r.Enabled || r.ResolvedIP == nil || *r.ResolvedIP == "" {
			continue
		}
		if !m.effectiveDryRun {
			// 重建后该规则在链中的计数器从 0 起算，预置基线 0 确保下一轮采样不会漏计
			m.lastChainCounters[r.ID] = [2]int64{0, 0}
		}
		for _, args := range m.BuildRuleCommands(r, "-A") {
			if _, err := m.runCmd(args...); err != nil {
				syncErr = err
				break
			}
			executed = append(executed, "iptables "+strings.Join(args, " "))
		}
		if syncErr != nil {
			break
		}
	}

	if m.useNativeRelay {
		m.syncNativeListenersLocked(rules)
	} else if m.effectiveDryRun {
		m.stopAllNativeListenersLocked()
	}
	m.mu.Unlock()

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

var iptCounterRe = regexp.MustCompile(`^(\d+)\s+(\d+)\s+ACCEPT\b.*?/\*\s*ipt_fwd_(up|down)_(\d+)\s*\*/`)

func (m *Manager) readRuleCounters() map[int][2]int64 {
	res := make(map[int][2]int64)
	if m.effectiveDryRun {
		for rid, c := range m.relayCounters {
			res[rid] = [2]int64{c.loadUp(), c.loadDown()}
		}
		return res
	}
	out, err := m.runCmd("-t", "filter", "-L", m.forwardChain, "-n", "-v", "-x")
	if err != nil || out == "" {
		return res
	}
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

func (m *Manager) GetHostTraffic() (upSpeed, downSpeed float64, upBytes, downBytes int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hostUpSpeed, m.hostDownSpeed, m.hostUpBytes, m.hostDownBytes
}

func (m *Manager) GetStatus(activeRules []*model.ForwardRule) map[string]interface{} {
	m.mu.Lock()
	preChain := m.preroutingChain
	postChain := m.postroutingChain
	fwdChain := m.forwardChain
	effDryRun := m.effectiveDryRun
	isLinux := m.isLinux
	isMacOS := m.isMacOS
	m.mu.Unlock()

	nics := GetLocalNicIPs()
	defaultSnat := GetLocalSnatIP("")
	sysName := runtime.GOOS

	preview := []string{
		fmt.Sprintf("# 运行平台: %s | 专用链: nat/%s, nat/%s, filter/%s", sysName, preChain, postChain, fwdChain),
		fmt.Sprintf("# 本机网卡默认 SNAT 源 IP: %s", defaultSnat),
		"sysctl -w net.ipv4.ip_forward=1",
	}

	for _, r := range activeRules {
		if !r.Enabled || r.ResolvedIP == nil || *r.ResolvedIP == "" {
			continue
		}
		snat := defaultSnat
		if r.SnatIP != nil && *r.SnatIP != "" {
			snat = *r.SnatIP
		}
		preview = append(preview, fmt.Sprintf(
			"\n# [Rule #%d] %s (%s :%d -> %s [%s]:%d, SNAT: %s)",
			r.ID, r.Name, strings.ToUpper(r.Protocol), r.ListenPort, r.TargetHost, *r.ResolvedIP, r.TargetPort, snat,
		))
		for _, args := range m.BuildRuleCommands(r, "-A") {
			preview = append(preview, "iptables "+strings.Join(args, " "))
		}
	}

	return map[string]interface{}{
		"dry_run":            effDryRun,
		"os_name":            sysName,
		"is_linux":           isLinux,
		"is_macos":           isMacOS,
		"ip_forward_enabled": m.CheckIPForwardStatus(),
		"default_snat_ip":    defaultSnat,
		"local_nics":         nics,
		"commands_preview":   strings.Join(preview, "\n"),
	}
}
