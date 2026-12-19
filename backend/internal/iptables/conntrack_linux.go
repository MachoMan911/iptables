//go:build linux

package iptables

import (
	"log"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"wallfacer-forwarder/internal/model"
)

// purgeStaleConntrackFlows 清理与当前规则不再匹配的陈旧 DNAT 连接追踪条目（解决 UDP/WireGuard 修改目标 IP、SNAT 或 DDNS 切换后流量仍停留在旧目标的问题）
func purgeStaleConntrackFlows(rules []*model.ForwardRule) int {
	raw, err := os.ReadFile("/proc/net/nf_conntrack")
	if err != nil || len(raw) == 0 {
		return 0
	}
	entries := parseProcConntrack(string(raw))
	if len(entries) == 0 {
		return 0
	}
	stale := findStaleConntrackEntries(entries, rules, GetLocalSnatIP)
	if len(stale) == 0 {
		return 0
	}

	purged := purgeViaNetlink(stale)
	if purged == 0 {
		purged = purgeViaConntrackCLI(stale)
	}
	if purged > 0 {
		log.Printf("[CONNTRACK] 已自动清理 %d 条陈旧 DNAT 连接追踪记录，转发流量已立即切换至最新目标与 SNAT", purged)
	}
	return purged
}

func purgeViaNetlink(stale []conntrackEntry) int {
	const netlinkNetfilter = 12
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW, netlinkNetfilter)
	if err != nil {
		return 0
	}
	defer syscall.Close(fd)

	// 绑定并设置读超时，防止任何情况下阻塞
	tv := syscall.Timeval{Sec: 1, Usec: 0}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	_ = syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK})

	kernelAddr := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Pid: 0}
	bo := hostByteOrder()
	respBuf := make([]byte, 4096)
	purged := 0

	for i, e := range stale {
		msg, ok := buildConntrackDeleteNetlinkMsg(e, uint32(i+1))
		if !ok {
			continue
		}
		if err := syscall.Sendto(fd, msg, 0, kernelAddr); err != nil {
			continue
		}
		n, _, err := syscall.Recvfrom(fd, respBuf, 0)
		if err != nil || n < 20 {
			continue
		}
		// NLMSG_ERROR (type=2) 的第 16..20 字节为 int32 errno，0 表示删除成功
		nlType := bo.Uint16(respBuf[4:6])
		if nlType == 2 {
			errCode := int32(bo.Uint32(respBuf[16:20]))
			if errCode == 0 {
				purged++
			}
		}
	}
	return purged
}

func purgeViaConntrackCLI(stale []conntrackEntry) int {
	bin, err := exec.LookPath("conntrack")
	if err != nil || bin == "" {
		for _, cand := range []string{"/usr/sbin/conntrack", "/sbin/conntrack", "/usr/bin/conntrack"} {
			if st, serr := os.Stat(cand); serr == nil && !st.IsDir() {
				bin = cand
				break
			}
		}
	}
	if bin == "" {
		return 0
	}
	purged := 0
	for _, e := range stale {
		cmd := exec.Command(
			bin, "-D",
			"-p", e.Proto,
			"-s", e.OrigSrc,
			"-d", e.OrigDst,
			"--sport", strconv.Itoa(int(e.OrigSport)),
			"--dport", strconv.Itoa(int(e.OrigDport)),
		)
		if err := cmd.Run(); err == nil {
			purged++
		}
	}
	return purged
}
