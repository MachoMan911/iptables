package handler

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"wallfacer-forwarder/internal/auth"
	"wallfacer-forwarder/internal/config"
	"wallfacer-forwarder/internal/database"
	"wallfacer-forwarder/internal/dns"
	"wallfacer-forwarder/internal/iptables"
	"wallfacer-forwarder/internal/model"
)

func encryptForTest(t *testing.T, payload interface{}, rsaN, rsaE string) string {
	t.Helper()
	n := new(big.Int)
	n.SetString(rsaN, 16)
	e := new(big.Int)
	e.SetString(rsaE, 16)
	pub := &rsa.PublicKey{N: n, E: int(e.Int64())}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	ct, err := rsa.EncryptPKCS1v15(rand.Reader, pub, raw)
	if err != nil {
		t.Fatalf("rsa encrypt: %v", err)
	}
	return hex.EncodeToString(ct)
}

func setupTestEnv(t *testing.T) http.Handler {
	t.Helper()
	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "config.yaml")
	cfgYAML := `server:
  host: "127.0.0.1"
  port: 18080
  jwt_secret: "test-jwt-secret-key"
  jwt_expire_hours: 2
mysql:
  host: "127.0.0.1"
  port: 1
  user: "root"
  password: "bad"
  database: "wallfacer_test_db"
  charset: "utf8mb4"
auth:
  initial_admin_user: "admin"
  initial_admin_password: "Admin@2026!"
  max_failed_attempts: 5
  lockout_minutes: 15
  session_timeout_minutes: 30
dns_watcher:
  interval_seconds: 60
iptables:
  auto_enable_ip_forward: false
  chain_prefix: "CUSTOM_FWD"
  dry_run: true
`
	if err := os.WriteFile(cfgFile, []byte(cfgYAML), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := config.Load(cfgFile); err != nil {
		t.Fatalf("load config: %v", err)
	}
	iptables.Mgr.ReloadConfig()
	if err := database.DB.Init(); err != nil {
		t.Fatalf("init db: %v", err)
	}
	return NewRouter()
}

func getChallenge(t *testing.T, h http.Handler) map[string]string {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/auth/challenge", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("challenge status=%d body=%s", rec.Code, rec.Body.String())
	}
	var ch map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &ch); err != nil {
		t.Fatalf("unmarshal challenge: %v", err)
	}
	return ch
}

func loginTestUser(t *testing.T, h http.Handler, username, password string) (int, map[string]interface{}) {
	t.Helper()
	ch := getChallenge(t, h)
	ct := encryptForTest(t, map[string]interface{}{
		"username": username,
		"password": password,
		"nonce":    ch["nonce"],
	}, ch["rsa_n"], ch["rsa_e"])
	body, _ := json.Marshal(map[string]string{
		"encrypted_credentials": ct,
		"nonce":                 ch["nonce"],
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(body))
	h.ServeHTTP(rec, req)
	var out map[string]interface{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestAuthSecurityAndPasswordRevocation(t *testing.T) {
	h := setupTestEnv(t)

	// 1. 登录不存在账号 vs 密码错误，返回文案应一致，防止账号枚举
	code1, resp1 := loginTestUser(t, h, "nonexistent", "Wrong@1234!")
	code2, resp2 := loginTestUser(t, h, "admin", "Wrong@1234!")
	if code1 != http.StatusUnauthorized || code2 != http.StatusUnauthorized {
		t.Fatalf("expected 401 for both, got %d and %d", code1, code2)
	}
	if resp1["detail"] != resp2["detail"] {
		t.Fatalf("username enumeration detected: %v vs %v", resp1["detail"], resp2["detail"])
	}

	// 2. 正常登录
	code, loginResp := loginTestUser(t, h, "admin", "Admin@2026!")
	if code != http.StatusOK {
		t.Fatalf("login failed: %d %v", code, loginResp)
	}
	oldToken, _ := loginResp["access_token"].(string)
	if oldToken == "" {
		t.Fatalf("missing access_token")
	}

	// 3. /api/auth/me 不得泄露 password_hash
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+oldToken)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/auth/me status=%d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "password_hash") || strings.Contains(rec.Body.String(), "pbkdf2_sha256") {
		t.Fatalf("/api/auth/me leaked password_hash: %s", rec.Body.String())
	}

	// 4. 修改密码后返回新 Token，旧 Token 立即失效
	ch := getChallenge(t, h)
	newPwd := "Wallfacer@2027!"
	pwdBody, _ := json.Marshal(map[string]string{
		"encrypted_old_password": encryptForTest(t, map[string]string{"password": "Admin@2026!", "nonce": ch["nonce"]}, ch["rsa_n"], ch["rsa_e"]),
		"encrypted_new_password": encryptForTest(t, map[string]string{"password": newPwd, "nonce": ch["nonce"]}, ch["rsa_n"], ch["rsa_e"]),
		"nonce":                  ch["nonce"],
	})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/api/auth/password", bytes.NewReader(pwdBody))
	req.Header.Set("Authorization", "Bearer "+oldToken)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("password change failed: %d %s", rec.Code, rec.Body.String())
	}
	var pwdResp map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &pwdResp)
	newToken := pwdResp["access_token"]
	if newToken == "" {
		t.Fatalf("expected fresh access_token after password change")
	}

	// 旧 Token 应被拒绝
	recOld := httptest.NewRecorder()
	reqOld := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	reqOld.Header.Set("Authorization", "Bearer "+oldToken)
	h.ServeHTTP(recOld, reqOld)
	if recOld.Code != http.StatusUnauthorized {
		t.Fatalf("expected old token 401 after password change, got %d", recOld.Code)
	}

	// 新 Token 应正常通过
	recNew := httptest.NewRecorder()
	reqNew := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	reqNew.Header.Set("Authorization", "Bearer "+newToken)
	h.ServeHTTP(recNew, reqNew)
	if recNew.Code != http.StatusOK {
		t.Fatalf("expected new token 200, got %d", recNew.Code)
	}

	// 5. 确认纯 API 服务模式：访问根路径不托管 Vue 静态文件，且 /api/health 正常响应
	recRoot := httptest.NewRecorder()
	h.ServeHTTP(recRoot, httptest.NewRequest(http.MethodGet, "/", nil))
	if recRoot.Code != http.StatusNotFound {
		t.Fatalf("expected GET / 404 in pure API mode, got %d %s", recRoot.Code, recRoot.Body.String())
	}
	recHealth := httptest.NewRecorder()
	h.ServeHTTP(recHealth, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if recHealth.Code != http.StatusOK {
		t.Fatalf("expected GET /api/health 200, got %d %s", recHealth.Code, recHealth.Body.String())
	}

	// 校验中文等非 ASCII 字符口令长度判断
	if err := auth.ValidateGrade3Password("Aa1！测试", "admin"); err == nil {
		t.Fatalf("expected 6-rune password with multibyte chars to fail length check")
	}
}

func TestRuleValidationTrafficPreservationAndIptablesCommands(t *testing.T) {
	h := setupTestEnv(t)
	_, loginResp := loginTestUser(t, h, "admin", "Admin@2026!")
	token := loginResp["access_token"].(string)

	// 1. 校验非法端口/协议被拒绝
	badPayloads := []map[string]interface{}{
		{"name": "", "protocol": "tcp", "listen_port": 10001, "target_host": "1.1.1.1", "target_port": 443, "enabled": true},
		{"name": "bad-port", "protocol": "tcp", "listen_port": 70000, "target_host": "1.1.1.1", "target_port": 443, "enabled": true},
		{"name": "bad-proto", "protocol": "icmp", "listen_port": 10001, "target_host": "1.1.1.1", "target_port": 443, "enabled": true},
		{"name": "bad-snat", "protocol": "tcp", "listen_port": 10001, "target_host": "1.1.1.1", "target_port": 443, "snat_ip": "not-an-ip", "enabled": true},
	}
	for _, p := range badPayloads {
		b, _ := json.Marshal(p)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/rules", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+token)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for payload %v, got %d %s", p, rec.Code, rec.Body.String())
		}
	}

	// 2. 创建合法规则（自动 SNAT = null）
	createBody, _ := json.Marshal(map[string]interface{}{
		"name":        "rule-1",
		"protocol":    "tcp",
		"listen_port": 10001,
		"target_host": "1.2.3.4",
		"target_port": 443,
		"snat_ip":     nil,
		"enabled":     true,
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/rules", bytes.NewReader(createBody))
	req.Header.Set("Authorization", "Bearer "+token)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create rule failed: %d %s", rec.Code, rec.Body.String())
	}
	var created model.ForwardRule
	_ = json.Unmarshal(rec.Body.Bytes(), &created)

	// 3. PUT 也必须拒绝非法 protocol
	badPut, _ := json.Marshal(map[string]interface{}{
		"name":        "rule-1",
		"protocol":    "invalid-proto",
		"listen_port": 10001,
		"target_host": "1.2.3.4",
		"target_port": 443,
		"enabled":     true,
	})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/api/rules/1", bytes.NewReader(badPut))
	req.Header.Set("Authorization", "Bearer "+token)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected PUT invalid protocol 400, got %d", rec.Code)
	}

	// 4. 累加流量后执行 UpdateRuleDNS 与 UpdateRule，流量不得被覆盖清零
	database.DB.AddTrafficDelta(map[int][2]int64{created.ID: {1234, 5678}})
	now := time.Now()
	ip := "1.2.3.4"
	if err := database.DB.UpdateRuleDNS(created.ID, &ip, &now, nil, nil); err != nil {
		t.Fatalf("UpdateRuleDNS failed: %v", err)
	}
	afterDNS, err := database.DB.GetRule(created.ID)
	if err != nil || afterDNS.UpBytes != 1234 || afterDNS.DownBytes != 5678 {
		t.Fatalf("traffic clobbered by UpdateRuleDNS: got up=%d down=%d err=%v", afterDNS.UpBytes, afterDNS.DownBytes, err)
	}

	// 5. 校验自定义 chain_prefix、--dst-type LOCAL 与 --ctstate DNAT 已生效
	cmds := iptables.Mgr.BuildRuleCommands(afterDNS, "-A")
	joined := ""
	for _, c := range cmds {
		joined += strings.Join(c, " ") + "\n"
	}
	if !strings.Contains(joined, "CUSTOM_FWD_DNAT") || !strings.Contains(joined, "CUSTOM_FWD_POSTROUTING") || !strings.Contains(joined, "CUSTOM_FWD_FWD_ALLOW") {
		t.Fatalf("custom chain prefix not applied: %s", joined)
	}
	if !strings.Contains(joined, "--dst-type LOCAL") {
		t.Fatalf("PREROUTING DNAT missing --dst-type LOCAL: %s", joined)
	}
	if !strings.Contains(joined, "--ctstate DNAT") {
		t.Fatalf("POSTROUTING SNAT missing --ctstate DNAT: %s", joined)
	}
}

func TestConcurrencyNoDataRace(t *testing.T) {
	h := setupTestEnv(t)
	_, loginResp := loginTestUser(t, h, "admin", "Admin@2026!")
	token := loginResp["access_token"].(string)

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
				req.Header.Set("Authorization", "Bearer "+token)
				h.ServeHTTP(rec, req)
				iptables.Mgr.SampleTraffic()
				dns.GlobalWatcher.SetInterval(30 + idx)
				_ = dns.GlobalWatcher.CheckAllDomains()
			}
		}(i)
	}
	wg.Wait()
}

func TestFirewallRulesCRUDAndValidation(t *testing.T) {
	h := setupTestEnv(t)
	_, loginResp := loginTestUser(t, h, "admin", "Admin@2026!")
	token := loginResp["access_token"].(string)

	// 1. 校验非法防火墙规则被拒绝
	badCases := []map[string]interface{}{
		{"name": "", "action": "DROP", "direction": "input", "protocol": "tcp", "port": "3306", "priority": 100, "enabled": true},
		{"name": "bad-action", "action": "ALLOW", "direction": "input", "protocol": "tcp", "priority": 100, "enabled": true},
		{"name": "port-on-all", "action": "DROP", "direction": "input", "protocol": "all", "port": "3306", "priority": 100, "enabled": true},
		{"name": "bad-cidr", "action": "DROP", "direction": "input", "protocol": "tcp", "source_cidr": "999.1.1.1", "priority": 100, "enabled": true},
	}
	for _, bc := range badCases {
		b, _ := json.Marshal(bc)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/firewall/rules", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+token)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %v, got %d %s", bc, rec.Code, rec.Body.String())
		}
	}

	// 2. 启动后应已自动预置 SSH 与 Web 面板防自锁默认白名单（2 条）
	recInit := httptest.NewRecorder()
	reqInit := httptest.NewRequest(http.MethodGet, "/api/firewall/rules", nil)
	reqInit.Header.Set("Authorization", "Bearer "+token)
	h.ServeHTTP(recInit, reqInit)
	var initList []model.FirewallRule
	_ = json.Unmarshal(recInit.Body.Bytes(), &initList)
	if len(initList) != 2 || initList[0].Action != "ACCEPT" || initList[1].Action != "ACCEPT" {
		t.Fatalf("expected 2 auto-seeded default ACCEPT whitelist rules, got %+v", initList)
	}

	// 3. 新增 2 条防火墙规则（特例封禁 priority=5，低优先级放行 priority=100）
	createFW := func(payload map[string]interface{}) model.FirewallRule {
		b, _ := json.Marshal(payload)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/firewall/rules", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+token)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("create firewall rule failed: %d %s", rec.Code, rec.Body.String())
		}
		var out model.FirewallRule
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}

	rDrop := createFW(map[string]interface{}{
		"name": "特例拉黑恶意IP", "action": "DROP", "direction": "both", "protocol": "all", "source_cidr": "9.9.9.9", "priority": 5, "enabled": true,
	})
	rAllow := createFW(map[string]interface{}{
		"name": "放行办公网3306", "action": "ACCEPT", "direction": "input", "protocol": "tcp", "port": "3306", "source_cidr": "10.0.0.0/8, 172.31.12.49\n10.42.3.163/32", "priority": 100, "enabled": true,
	})
	if rAllow.SourceCIDR == nil || *rAllow.SourceCIDR != "10.0.0.0/8,172.31.12.49,10.42.3.163/32" {
		t.Fatalf("expected normalized multi-IP source_cidr, got %v", rAllow.SourceCIDR)
	}

	// 4. 列表应按 priority 升序返回（priority=5 最先，100 最后）
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/firewall/rules", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("list firewall rules failed: %d", rec.Code)
	}
	var list []model.FirewallRule
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list) != 4 || list[0].ID != rDrop.ID || list[len(list)-1].ID != rAllow.ID {
		t.Fatalf("expected priority-sorted list with drop(5) first and allow(100) last, got %+v", list)
	}

	// 5. Toggle & Delete 正常生效
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/firewall/rules/1/toggle", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("toggle firewall rule failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodDelete, "/api/firewall/rules/1", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete firewall rule failed: %d %s", rec.Code, rec.Body.String())
	}
}
