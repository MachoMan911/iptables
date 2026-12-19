package iptables

import (
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"unsafe"

	"wallfacer-forwarder/internal/model"
)

type conntrackEntry struct {
	Proto      string // "tcp" or "udp"
	ProtoNum   uint8  // 6 or 17
	OrigSrc    string
	OrigDst    string
	OrigSport  uint16
	OrigDport  uint16
	ReplySrc   string
	ReplyDst   string
	ReplySport uint16
	ReplyDport uint16
}

func (e conntrackEntry) isDNAT() bool {
	return e.OrigDst != "" && e.ReplySrc != "" && e.OrigDst != e.ReplySrc
}

// parseProcConntrack 解析 /proc/net/nf_conntrack 中的 IPv4 TCP/UDP 记录
func parseProcConntrack(content string) []conntrackEntry {
	var out []conntrackEntry
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(line, "ipv4 ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 12 {
			continue
		}
		proto := strings.ToLower(fields[2])
		var protoNum uint8
		switch proto {
		case "tcp":
			protoNum = 6
		case "udp":
			protoNum = 17
		default:
			continue
		}

		var e conntrackEntry
		e.Proto = proto
		e.ProtoNum = protoNum
		var srcCount, dstCount, sportCount, dportCount int

		for _, f := range fields[4:] {
			switch {
			case strings.HasPrefix(f, "src="):
				val := strings.TrimPrefix(f, "src=")
				if srcCount == 0 {
					e.OrigSrc = val
				} else if srcCount == 1 {
					e.ReplySrc = val
				}
				srcCount++
			case strings.HasPrefix(f, "dst="):
				val := strings.TrimPrefix(f, "dst=")
				if dstCount == 0 {
					e.OrigDst = val
				} else if dstCount == 1 {
					e.ReplyDst = val
				}
				dstCount++
			case strings.HasPrefix(f, "sport="):
				if p, err := strconv.Atoi(strings.TrimPrefix(f, "sport=")); err == nil && p > 0 && p <= 65535 {
					if sportCount == 0 {
						e.OrigSport = uint16(p)
					} else if sportCount == 1 {
						e.ReplySport = uint16(p)
					}
				}
				sportCount++
			case strings.HasPrefix(f, "dport="):
				if p, err := strconv.Atoi(strings.TrimPrefix(f, "dport=")); err == nil && p > 0 && p <= 65535 {
					if dportCount == 0 {
						e.OrigDport = uint16(p)
					} else if dportCount == 1 {
						e.ReplyDport = uint16(p)
					}
				}
				dportCount++
			}
		}

		if e.OrigSrc != "" && e.OrigDst != "" && e.OrigSport > 0 && e.OrigDport > 0 &&
			e.ReplySrc != "" && e.ReplyDst != "" && e.ReplySport > 0 && e.ReplyDport > 0 {
			out = append(out, e)
		}
	}
	return out
}

type activeForwardSpec struct {
	resolvedIP string
	targetPort uint16
	snatIP     string
}

type listenProtoKey struct {
	proto string
	port  uint16
}

// findStaleConntrackEntries 识别需要清理的陈旧 DNAT 连接追踪条目：
// 1. 监听端口属于已启用转发规则，但当前 conntrack 中的目标 IP/目标端口/SNAT IP 与最新规则不一致（例如修改目标 IP、修改 SNAT、DDNS IP 变更后的 UDP/WireGuard 长连接）
// 2. 监听端口属于已停用转发规则，且 conntrack 仍在把流量转发到该规则的目标 IP/端口
// 3. 绝不误杀已匹配最新规则的正常活跃连接，也不误杀非 DNAT 的本机连接（如 SSH/HTTP）
func findStaleConntrackEntries(entries []conntrackEntry, rules []*model.ForwardRule, resolveSnat func(targetIP string) string) []conntrackEntry {
	enabledByKey := make(map[listenProtoKey][]activeForwardSpec)
	disabledByKey := make(map[listenProtoKey][]activeForwardSpec)

	for _, r := range rules {
		if r == nil || r.ListenPort < 1 || r.ListenPort > 65535 {
			continue
		}
		if r.ResolvedIP == nil || *r.ResolvedIP == "" {
			continue
		}
		resolved := strings.TrimSpace(*r.ResolvedIP)
		snat := ""
		if r.SnatIP != nil && IsIPv4Address(*r.SnatIP) {
			snat = strings.TrimSpace(*r.SnatIP)
		} else if resolveSnat != nil {
			snat = resolveSnat(resolved)
		}
		spec := activeForwardSpec{
			resolvedIP: resolved,
			targetPort: uint16(r.TargetPort),
			snatIP:     snat,
		}
		for _, p := range expandProtocols(r.Protocol) {
			key := listenProtoKey{proto: p, port: uint16(r.ListenPort)}
			if r.Enabled {
				enabledByKey[key] = append(enabledByKey[key], spec)
			} else {
				disabledByKey[key] = append(disabledByKey[key], spec)
			}
		}
	}

	var stale []conntrackEntry
	for _, e := range entries {
		if !e.isDNAT() {
			continue
		}
		key := listenProtoKey{proto: e.Proto, port: e.OrigDport}
		if specs, ok := enabledByKey[key]; ok {
			matchedCurrent := false
			for _, sp := range specs {
				if e.ReplySrc == sp.resolvedIP && e.ReplySport == sp.targetPort &&
					(sp.snatIP == "" || e.ReplyDst == sp.snatIP) {
					matchedCurrent = true
					break
				}
			}
			if !matchedCurrent {
				stale = append(stale, e)
			}
			continue
		}
		if specs, ok := disabledByKey[key]; ok {
			for _, sp := range specs {
				if e.ReplySrc == sp.resolvedIP && e.ReplySport == sp.targetPort {
					stale = append(stale, e)
					break
				}
			}
		}
	}
	return stale
}

func hostByteOrder() binary.ByteOrder {
	var i uint16 = 0x0102
	if *(*byte)(unsafe.Pointer(&i)) == 0x02 {
		return binary.LittleEndian
	}
	return binary.BigEndian
}

func appendNLAttr(buf []byte, bo binary.ByteOrder, attrType uint16, payload []byte) []byte {
	nlaLen := 4 + len(payload)
	paddedLen := (nlaLen + 3) &^ 3
	start := len(buf)
	buf = append(buf, make([]byte, paddedLen)...)
	bo.PutUint16(buf[start:start+2], uint16(nlaLen))
	bo.PutUint16(buf[start+2:start+4], attrType)
	copy(buf[start+4:start+nlaLen], payload)
	return buf
}

// buildConntrackDeleteNetlinkMsg 构造 Linux NETLINK_NETFILTER (IPCTNL_MSG_CT_DELETE) 删除报文
func buildConntrackDeleteNetlinkMsg(e conntrackEntry, seq uint32) ([]byte, bool) {
	srcIP := net.ParseIP(e.OrigSrc).To4()
	dstIP := net.ParseIP(e.OrigDst).To4()
	if srcIP == nil || dstIP == nil || e.ProtoNum == 0 {
		return nil, false
	}

	const (
		nfnlSubsysCTNetlink = 1
		ipctnlMsgCTDelete   = 2
		nlmFRequest         = 0x0001
		nlmFAck             = 0x0004
		afInet              = 2
		nfNetlinkV0         = 0
		nlaFNested          = 0x8000
		ctaTupleOrig        = 1
		ctaTupleIP          = 1
		ctaTupleProto       = 2
		ctaIPv4Src          = 1
		ctaIPv4Dst          = 2
		ctaProtoNum         = 1
		ctaProtoSrcPort     = 2
		ctaProtoDstPort     = 3
	)

	bo := hostByteOrder()

	var ipAttrs []byte
	ipAttrs = appendNLAttr(ipAttrs, bo, ctaIPv4Src, srcIP)
	ipAttrs = appendNLAttr(ipAttrs, bo, ctaIPv4Dst, dstIP)

	var sportBE [2]byte
	var dportBE [2]byte
	binary.BigEndian.PutUint16(sportBE[:], e.OrigSport)
	binary.BigEndian.PutUint16(dportBE[:], e.OrigDport)

	var protoAttrs []byte
	protoAttrs = appendNLAttr(protoAttrs, bo, ctaProtoNum, []byte{e.ProtoNum})
	protoAttrs = appendNLAttr(protoAttrs, bo, ctaProtoSrcPort, sportBE[:])
	protoAttrs = appendNLAttr(protoAttrs, bo, ctaProtoDstPort, dportBE[:])

	var tupleAttrs []byte
	tupleAttrs = appendNLAttr(tupleAttrs, bo, nlaFNested|ctaTupleIP, ipAttrs)
	tupleAttrs = appendNLAttr(tupleAttrs, bo, nlaFNested|ctaTupleProto, protoAttrs)

	var body []byte
	// nfgenmsg: family=AF_INET, version=0, res_id=0
	body = append(body, afInet, nfNetlinkV0, 0, 0)
	body = appendNLAttr(body, bo, nlaFNested|ctaTupleOrig, tupleAttrs)

	totalLen := 16 + len(body)
	msg := make([]byte, totalLen)
	bo.PutUint32(msg[0:4], uint32(totalLen))
	bo.PutUint16(msg[4:6], (nfnlSubsysCTNetlink<<8)|ipctnlMsgCTDelete)
	bo.PutUint16(msg[6:8], nlmFRequest|nlmFAck)
	bo.PutUint32(msg[8:12], seq)
	bo.PutUint32(msg[12:16], 0)
	copy(msg[16:], body)
	return msg, true
}
