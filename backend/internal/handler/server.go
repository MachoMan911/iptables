package handler

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"wallfacer-forwarder/internal/auth"
	"wallfacer-forwarder/internal/config"
	"wallfacer-forwarder/internal/database"
	"wallfacer-forwarder/internal/dns"
	"wallfacer-forwarder/internal/iptables"
	"wallfacer-forwarder/internal/model"
)

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, detail string) {
	writeJSON(w, status, map[string]string{"detail": detail})
}

func withCORS(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next(w, r)
	}
}

func requireAuth(next func(w http.ResponseWriter, r *http.Request, user *model.User)) http.HandlerFunc {
	return withCORS(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if !strings.HasPrefix(authHeader, "Bearer ") {
			writeError(w, http.StatusUnauthorized, "未登录或登录凭证缺失，请先登录")
			return
		}
		token := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		username, tokenPV, err := auth.VerifyAccessTokenWithClaims(token)
		if err != nil {
			writeError(w, http.StatusUnauthorized, err.Error())
			return
		}
		user, err := database.DB.GetUserByUsername(username)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "用户不存在")
			return
		}
		expectedPV := auth.PasswordVersion(user.PasswordHash)
		if tokenPV != "" && subtle.ConstantTimeCompare([]byte(tokenPV), []byte(expectedPV)) != 1 {
			writeError(w, http.StatusUnauthorized, "密码已变更，登录凭证已失效，请重新登录")
			return
		}
		next(w, r, user)
	})
}

func enrichRule(r *model.ForwardRule) *model.ForwardRule {
	r.TotalBytes = r.UpBytes + r.DownBytes
	if r.Enabled {
		uSp, dSp := iptables.Mgr.GetRuleSpeed(r.ID)
		r.UpSpeed = uSp
		r.DownSpeed = dSp
	} else {
		r.UpSpeed = 0
		r.DownSpeed = 0
	}
	return r
}

func validateRuleMutation(req *model.RuleMutationRequest) (name, proto, targetHost string, snatIP *string, err error) {
	name = strings.TrimSpace(req.Name)
	if name == "" {
		return "", "", "", nil, fmt.Errorf("规则名称不能为空")
	}
	if len([]rune(name)) > 128 {
		return "", "", "", nil, fmt.Errorf("规则名称长度不能超过 128 个字符")
	}
	proto = strings.ToLower(strings.TrimSpace(req.Protocol))
	if proto != "tcp" && proto != "udp" && proto != "tcp+udp" {
		return "", "", "", nil, fmt.Errorf("协议仅支持 tcp, udp 或 tcp+udp")
	}
	if req.ListenPort < 1 || req.ListenPort > 65535 {
		return "", "", "", nil, fmt.Errorf("本机监听端口必须在 1 ~ 65535 之间")
	}
	if req.TargetPort < 1 || req.TargetPort > 65535 {
		return "", "", "", nil, fmt.Errorf("目标端口必须在 1 ~ 65535 之间")
	}
	targetHost = strings.TrimSpace(req.TargetHost)
	if targetHost == "" {
		return "", "", "", nil, fmt.Errorf("目标域名或 IPv4 地址不能为空")
	}
	if len(targetHost) > 255 {
		return "", "", "", nil, fmt.Errorf("目标地址长度不能超过 255 个字符")
	}
	if req.SnatIP != nil {
		trimmedSnat := strings.TrimSpace(*req.SnatIP)
		if trimmedSnat != "" {
			if !iptables.IsIPv4Address(trimmedSnat) {
				return "", "", "", nil, fmt.Errorf("回程 SNAT 本机网卡 IP 格式不合法")
			}
			snatIP = &trimmedSnat
		}
	}
	return name, proto, targetHost, snatIP, nil
}

func checkPortConflict(listenPort int, protocol string, excludeID int) error {
	rules, err := database.DB.ListRules()
	if err != nil {
		return err
	}
	reqTCP := protocol == "tcp" || protocol == "tcp+udp"
	reqUDP := protocol == "udp" || protocol == "tcp+udp"

	for _, r := range rules {
		if r.ID == excludeID || r.ListenPort != listenPort {
			continue
		}
		rTCP := r.Protocol == "tcp" || r.Protocol == "tcp+udp"
		rUDP := r.Protocol == "udp" || r.Protocol == "tcp+udp"
		if (reqTCP && rTCP) || (reqUDP && rUDP) {
			return fmt.Errorf("本机监听端口 %d (%s) 与已有规则 [%s] 冲突", listenPort, protocol, r.Name)
		}
	}
	return nil
}

func NewRouter() http.Handler {
	mux := http.NewServeMux()

	// 0. 健康检查接口（供 Nginx / systemd / 探活使用）
	mux.HandleFunc("/api/health", withCORS(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "ok",
			"service": "wallfacer-api",
		})
	}))

	// 1. 等保三级挑战码接口
	mux.HandleFunc("/api/auth/challenge", withCORS(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		writeJSON(w, http.StatusOK, auth.IssueChallenge())
	}))

	// 2. 等保三级登录接口 (账号+密码整体 RSA-2048 密文传输)
	mux.HandleFunc("/api/auth/login", withCORS(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		var req model.LoginRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "请求参数格式错误")
			return
		}
		if err := auth.ConsumeChallenge(req.Nonce); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		username, plainPassword, err := auth.DecryptLoginCredentials(req.EncryptedCredentials, req.Nonce)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		snap := config.Snapshot()
		maxAttempts := snap.Auth.MaxFailedAttempts
		lockMinutes := snap.Auth.LockoutMinutes

		user, err := database.DB.GetUserByUsername(username)
		if err != nil {
			// 统一错误文案，避免暴露账号是否存在（防止账号枚举）
			writeError(w, http.StatusUnauthorized, fmt.Sprintf("用户名或密码错误（连续失败 %d 次将锁定 %d 分钟）", maxAttempts, lockMinutes))
			return
		}

		now := time.Now()
		if user.LockedUntil != nil && user.LockedUntil.After(now) {
			remainMin := int(user.LockedUntil.Sub(now).Minutes()) + 1
			writeError(w, http.StatusLocked, fmt.Sprintf("由于连续登录失败次数过多，账号已锁定，请 %d 分钟后再试", remainMin))
			return
		}

		if !auth.VerifyPassword(plainPassword, user.PasswordHash) {
			locked, recErr := database.DB.RecordLoginFailure(user.ID, maxAttempts, lockMinutes)
			if recErr != nil {
				log.Printf("记录登录失败次数失败: %v", recErr)
			}
			if locked {
				writeError(w, http.StatusLocked, fmt.Sprintf("连续登录失败达 %d 次，已触发等保三级保护锁定 %d 分钟", maxAttempts, lockMinutes))
				return
			}
			writeError(w, http.StatusUnauthorized, fmt.Sprintf("用户名或密码错误（连续失败 %d 次将锁定 %d 分钟）", maxAttempts, lockMinutes))
			return
		}

		user.FailedAttempts = 0
		user.LockedUntil = nil
		user.LastLoginAt = &now
		if err := database.DB.UpdateUser(user); err != nil {
			log.Printf("更新用户登录状态失败: %v", err)
		}

		token, _ := auth.CreateAccessToken(user.Username, user.PasswordHash)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"access_token":            token,
			"token_type":              "bearer",
			"username":                user.Username,
			"session_timeout_minutes": snap.Auth.SessionTimeoutMinutes,
			"last_login_at":           user.LastLoginAt,
			"password_changed_at":     user.PasswordChangedAt,
		})
	}))

	// 3. 当前用户信息（不返回 password_hash）
	mux.HandleFunc("/api/auth/me", requireAuth(func(w http.ResponseWriter, r *http.Request, user *model.User) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		writeJSON(w, http.StatusOK, user.ToProfile())
	}))

	// 4. 修改密码（等保三级强口令校验，修改成功后自动签发新 Token 并使旧 Token 立即失效）
	mux.HandleFunc("/api/auth/password", requireAuth(func(w http.ResponseWriter, r *http.Request, user *model.User) {
		if r.Method != http.MethodPut {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		var req model.PasswordChangeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "请求参数无效")
			return
		}
		if err := auth.ConsumeChallenge(req.Nonce); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		oldPwd, err := auth.DecryptPasswordCipher(req.EncryptedOldPassword, req.Nonce)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		newPwd, err := auth.DecryptPasswordCipher(req.EncryptedNewPassword, req.Nonce)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if !auth.VerifyPassword(oldPwd, user.PasswordHash) {
			writeError(w, http.StatusBadRequest, "原密码不正确")
			return
		}
		if oldPwd == newPwd {
			writeError(w, http.StatusBadRequest, "新密码不能与原密码相同（等保三级要求）")
			return
		}
		if err := auth.ValidateGrade3Password(newPwd, user.Username); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		user.PasswordHash = auth.HashPassword(newPwd, "")
		user.PasswordChangedAt = time.Now()
		if err := database.DB.UpdateUser(user); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("保存新密码失败: %v", err))
			return
		}
		newToken, _ := auth.CreateAccessToken(user.Username, user.PasswordHash)
		writeJSON(w, http.StatusOK, map[string]string{
			"message":      "密码修改成功（已满足等保三级口令策略，其他旧会话已自动失效）",
			"access_token": newToken,
		})
	}))

	// 5. 测试数据库连接状态接口（数据库配置在 config.yaml 中 DIY，前端不展示库名及连接信息）
	mux.HandleFunc("/api/db/test", requireAuth(func(w http.ResponseWriter, r *http.Request, user *model.User) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		connected, latencyMs, msg := database.DB.TestConnection()
		if connected {
			if rules, err := database.DB.ListRules(); err == nil {
				if _, err := iptables.Mgr.SyncAllRules(rules); err != nil {
					log.Printf("切换数据库后同步转发规则失败: %v", err)
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"connected":  connected,
			"latency_ms": latencyMs,
			"message":    msg,
		})
	}))

	// 6. 系统状态接口
	mux.HandleFunc("/api/status", requireAuth(func(w http.ResponseWriter, r *http.Request, user *model.User) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		rules, err := database.DB.ListRules()
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("读取规则列表失败: %v", err))
			return
		}
		totalRules := len(rules)
		enabledRules := 0
		domainRules := 0
		var activeList []*model.ForwardRule
		var totalUpBytes, totalDownBytes int64
		var totalUpSpeed, totalDownSpeed float64

		for _, rule := range rules {
			totalUpBytes += rule.UpBytes
			totalDownBytes += rule.DownBytes
			if rule.IsDomain {
				domainRules++
			}
			if rule.Enabled {
				enabledRules++
				activeList = append(activeList, rule)
				uSp, dSp := iptables.Mgr.GetRuleSpeed(rule.ID)
				totalUpSpeed += uSp
				totalDownSpeed += dSp
			}
		}

		iptStatus := iptables.Mgr.GetStatus(activeList)
		hostUpSpeed, hostDownSpeed, hostUpBytes, hostDownBytes := iptables.Mgr.GetHostTraffic()
		dnsRunning, dnsInterval, dnsLastRun := dns.GlobalWatcher.Status()

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"total_rules":   totalRules,
			"enabled_rules": enabledRules,
			"domain_rules":  domainRules,
			"db_connected":  database.DB.IsMySQLConnected(),
			"traffic": map[string]interface{}{
				"total_up_bytes":   totalUpBytes,
				"total_down_bytes": totalDownBytes,
				"total_bytes":      totalUpBytes + totalDownBytes,
				"total_up_speed":   totalUpSpeed,
				"total_down_speed": totalDownSpeed,
				"host_up_speed":    hostUpSpeed,
				"host_down_speed":  hostDownSpeed,
				"host_up_bytes":    hostUpBytes,
				"host_down_bytes":  hostDownBytes,
			},
			"dns_watcher": map[string]interface{}{
				"is_running":       dnsRunning,
				"interval_seconds": dnsInterval,
				"last_run_at":      dnsLastRun,
			},
			"iptables": iptStatus,
		})
	}))

	// 7. DNS 监控接口
	mux.HandleFunc("/api/dns/interval", requireAuth(func(w http.ResponseWriter, r *http.Request, user *model.User) {
		if r.Method != http.MethodPut {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		var req model.DnsIntervalRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.IntervalSeconds < 5 || req.IntervalSeconds > 86400 {
			writeError(w, http.StatusBadRequest, "检测间隔必须在 5 ~ 86400 秒之间")
			return
		}
		dns.GlobalWatcher.SetInterval(req.IntervalSeconds)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"message":          fmt.Sprintf("域名检测周期已更新为 %d 秒并立即生效", req.IntervalSeconds),
			"interval_seconds": req.IntervalSeconds,
		})
	}))

	mux.HandleFunc("/api/dns/check-now", requireAuth(func(w http.ResponseWriter, r *http.Request, user *model.User) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		res := dns.GlobalWatcher.CheckAllDomains()
		writeJSON(w, http.StatusOK, res)
	}))

	mux.HandleFunc("/api/dns/logs", requireAuth(func(w http.ResponseWriter, r *http.Request, user *model.User) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		logs, err := database.DB.ListDnsLogs(50)
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("查询域名变更日志失败: %v", err))
			return
		}
		if logs == nil {
			logs = []*model.DnsChangeLog{}
		}
		writeJSON(w, http.StatusOK, logs)
	}))

	// 8. 规则同步与列表/新增
	mux.HandleFunc("/api/rules/sync", requireAuth(func(w http.ResponseWriter, r *http.Request, user *model.User) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		rules, err := database.DB.ListRules()
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("读取规则失败: %v", err))
			return
		}
		executed, err := iptables.Mgr.SyncAllRules(rules)
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("同步转发规则失败: %v", err))
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"message":                 fmt.Sprintf("成功同步规则到转发引擎 (共执行 %d 条指令)", len(executed)),
			"executed_commands_count": len(executed),
		})
	}))

	mux.HandleFunc("/api/rules", requireAuth(func(w http.ResponseWriter, r *http.Request, user *model.User) {
		if r.Method == http.MethodGet {
			rules, err := database.DB.ListRules()
			if err != nil {
				writeError(w, http.StatusInternalServerError, fmt.Sprintf("读取规则失败: %v", err))
				return
			}
			out := make([]*model.ForwardRule, 0, len(rules))
			for _, rule := range rules {
				out = append(out, enrichRule(rule))
			}
			writeJSON(w, http.StatusOK, out)
			return
		}
		if r.Method == http.MethodPost {
			var req model.RuleMutationRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeError(w, http.StatusBadRequest, "参数错误")
				return
			}
			name, proto, targetHost, snatIP, err := validateRuleMutation(&req)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			if err := checkPortConflict(req.ListenPort, proto, 0); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}

			isDomain := !iptables.IsIPv4Address(targetHost)
			now := time.Now()
			var resolvedIP *string
			var lastErr *string
			var lastChecked, lastChanged *time.Time

			if ip, err := iptables.ResolveHostIPv4(targetHost); err == nil {
				resolvedIP = &ip
				lastChanged = &now
			} else {
				eStr := err.Error()
				lastErr = &eStr
			}
			if isDomain {
				lastChecked = &now
			}

			rule := &model.ForwardRule{
				Name:          name,
				Protocol:      proto,
				ListenPort:    req.ListenPort,
				TargetHost:    targetHost,
				TargetPort:    req.TargetPort,
				IsDomain:      isDomain,
				ResolvedIP:    resolvedIP,
				SnatIP:        snatIP,
				Enabled:       req.Enabled,
				LastCheckedAt: lastChecked,
				LastChangedAt: lastChanged,
				LastError:     lastErr,
			}
			created, err := database.DB.CreateRule(rule)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			if isDomain && resolvedIP != nil {
				_ = database.DB.AddDnsLog(&model.DnsChangeLog{
					RuleID:    created.ID,
					RuleName:  created.Name,
					Domain:    created.TargetHost,
					OldIP:     nil,
					NewIP:     *resolvedIP,
					CreatedAt: now,
				})
			}
			if allRules, err := database.DB.ListRules(); err == nil {
				if _, err := iptables.Mgr.SyncAllRules(allRules); err != nil {
					writeError(w, http.StatusInternalServerError, fmt.Sprintf("规则已保存但写入转发引擎失败: %v", err))
					return
				}
			}
			writeJSON(w, http.StatusOK, enrichRule(created))
			return
		}
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}))

	// 9. 单条规则操作: /api/rules/{id}, /api/rules/{id}/toggle, /api/rules/{id}/reset-traffic, /api/rules/{id}/resolve
	mux.HandleFunc("/api/rules/", requireAuth(func(w http.ResponseWriter, r *http.Request, user *model.User) {
		trimmed := strings.TrimPrefix(r.URL.Path, "/api/rules/")
		parts := strings.Split(strings.Trim(trimmed, "/"), "/")
		if len(parts) == 0 || parts[0] == "" {
			writeError(w, http.StatusNotFound, "Not found")
			return
		}
		ruleID, err := strconv.Atoi(parts[0])
		if err != nil {
			writeError(w, http.StatusBadRequest, "规则 ID 无效")
			return
		}

		rule, err := database.DB.GetRule(ruleID)
		if err != nil {
			writeError(w, http.StatusNotFound, "规则不存在")
			return
		}

		// /api/rules/{id}/toggle
		if len(parts) == 2 && parts[1] == "toggle" && r.Method == http.MethodPost {
			rule.Enabled = !rule.Enabled
			if rule.Enabled && (rule.ResolvedIP == nil || *rule.ResolvedIP == "") {
				if ip, err := iptables.ResolveHostIPv4(rule.TargetHost); err == nil {
					rule.ResolvedIP = &ip
					rule.LastError = nil
				} else {
					errStr := err.Error()
					rule.LastError = &errStr
				}
			}
			if err := database.DB.ToggleRule(rule.ID, rule.Enabled, rule.ResolvedIP, rule.LastError); err != nil {
				writeError(w, http.StatusInternalServerError, fmt.Sprintf("更新规则状态失败: %v", err))
				return
			}
			if allRules, err := database.DB.ListRules(); err == nil {
				if _, err := iptables.Mgr.SyncAllRules(allRules); err != nil {
					writeError(w, http.StatusInternalServerError, fmt.Sprintf("同步转发引擎失败: %v", err))
					return
				}
			}
			writeJSON(w, http.StatusOK, enrichRule(rule))
			return
		}

		// /api/rules/{id}/reset-traffic
		if len(parts) == 2 && parts[1] == "reset-traffic" && r.Method == http.MethodPost {
			if err := database.DB.ResetRuleTraffic(rule.ID); err != nil {
				writeError(w, http.StatusInternalServerError, fmt.Sprintf("清零流量失败: %v", err))
				return
			}
			rule.UpBytes = 0
			rule.DownBytes = 0
			writeJSON(w, http.StatusOK, enrichRule(rule))
			return
		}

		// /api/rules/{id}/resolve (单条规则刷新域名解析并用解析出的 IP 覆盖配置)
		if len(parts) == 2 && parts[1] == "resolve" && r.Method == http.MethodPost {
			now := time.Now()
			oldIP := ""
			if rule.ResolvedIP != nil {
				oldIP = *rule.ResolvedIP
			}
			newIP, err := iptables.ResolveHostIPv4(rule.TargetHost)
			rule.LastCheckedAt = &now
			if err != nil {
				errStr := err.Error()
				rule.LastError = &errStr
				_ = database.DB.UpdateRuleDNS(rule.ID, rule.ResolvedIP, &now, nil, &errStr)
				writeError(w, http.StatusBadRequest, errStr)
				return
			}
			rule.LastError = nil
			rule.ResolvedIP = &newIP
			var lastChanged *time.Time
			ipChanged := oldIP != newIP
			if ipChanged {
				lastChanged = &now
				rule.LastChangedAt = &now
				if rule.IsDomain {
					var oldPtr *string
					if oldIP != "" {
						oldPtr = &oldIP
					}
					_ = database.DB.AddDnsLog(&model.DnsChangeLog{
						RuleID:    rule.ID,
						RuleName:  rule.Name,
						Domain:    rule.TargetHost,
						OldIP:     oldPtr,
						NewIP:     newIP,
						CreatedAt: now,
					})
				}
			}
			if err := database.DB.UpdateRuleDNS(rule.ID, &newIP, &now, lastChanged, nil); err != nil {
				writeError(w, http.StatusInternalServerError, fmt.Sprintf("保存解析结果失败: %v", err))
				return
			}
			if rule.Enabled && ipChanged {
				if allRules, err := database.DB.ListRules(); err == nil {
					if _, err := iptables.Mgr.SyncAllRules(allRules); err != nil {
						writeError(w, http.StatusInternalServerError, fmt.Sprintf("已更新解析结果但同步转发引擎失败: %v", err))
						return
					}
				}
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"message":     fmt.Sprintf("已刷新解析 [%s] -> %s 并覆盖生效配置", rule.TargetHost, newIP),
				"resolved_ip": newIP,
				"rule":        enrichRule(rule),
			})
			return
		}

		// PUT /api/rules/{id}
		if len(parts) == 1 && r.Method == http.MethodPut {
			var req model.RuleMutationRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeError(w, http.StatusBadRequest, "参数错误")
				return
			}
			name, proto, targetHost, snatIP, err := validateRuleMutation(&req)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			if err := checkPortConflict(req.ListenPort, proto, ruleID); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			isDomain := !iptables.IsIPv4Address(targetHost)
			now := time.Now()
			oldIP := ""
			if rule.ResolvedIP != nil {
				oldIP = *rule.ResolvedIP
			}

			var resolvedIP *string
			var lastErr *string
			if ip, err := iptables.ResolveHostIPv4(targetHost); err == nil {
				resolvedIP = &ip
			} else {
				eStr := err.Error()
				lastErr = &eStr
			}

			rule.Name = name
			rule.Protocol = proto
			rule.ListenPort = req.ListenPort
			rule.TargetHost = targetHost
			rule.TargetPort = req.TargetPort
			rule.IsDomain = isDomain
			rule.ResolvedIP = resolvedIP
			rule.SnatIP = snatIP
			rule.Enabled = req.Enabled
			if isDomain {
				rule.LastCheckedAt = &now
			}
			if resolvedIP != nil && *resolvedIP != oldIP {
				rule.LastChangedAt = &now
				if isDomain {
					var oldPtr *string
					if oldIP != "" {
						oldPtr = &oldIP
					}
					_ = database.DB.AddDnsLog(&model.DnsChangeLog{
						RuleID:    rule.ID,
						RuleName:  rule.Name,
						Domain:    rule.TargetHost,
						OldIP:     oldPtr,
						NewIP:     *resolvedIP,
						CreatedAt: now,
					})
				}
			}
			rule.LastError = lastErr
			if err := database.DB.UpdateRule(rule); err != nil {
				writeError(w, http.StatusInternalServerError, fmt.Sprintf("更新规则失败: %v", err))
				return
			}

			if allRules, err := database.DB.ListRules(); err == nil {
				if _, err := iptables.Mgr.SyncAllRules(allRules); err != nil {
					writeError(w, http.StatusInternalServerError, fmt.Sprintf("规则已更新但同步转发引擎失败: %v", err))
					return
				}
			}
			writeJSON(w, http.StatusOK, enrichRule(rule))
			return
		}

		// DELETE /api/rules/{id}
		if len(parts) == 1 && r.Method == http.MethodDelete {
			if err := database.DB.DeleteRule(ruleID); err != nil {
				writeError(w, http.StatusInternalServerError, fmt.Sprintf("删除规则失败: %v", err))
				return
			}
			if allRules, err := database.DB.ListRules(); err == nil {
				if _, err := iptables.Mgr.SyncAllRules(allRules); err != nil {
					writeError(w, http.StatusInternalServerError, fmt.Sprintf("规则已删除但同步转发引擎失败: %v", err))
					return
				}
			}
			writeJSON(w, http.StatusOK, map[string]string{"message": "规则已删除并从转发引擎中移除"})
			return
		}

		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}))

	// 纯 API 服务模式：不托管前端静态页面（Vue 前端由 Nginx 独立托管并将 /api/ 反向代理至本服务）
	mux.HandleFunc("/", withCORS(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "本服务仅提供 /api/* 接口调度，Vue 前端页面请通过 Nginx 访问")
	}))

	return mux
}
