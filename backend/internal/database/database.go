package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-sql-driver/mysql"

	"wallfacer-forwarder/internal/auth"
	"wallfacer-forwarder/internal/config"
	"wallfacer-forwarder/internal/model"
)

// buildMySQLDSN 使用官方 mysql.Config 构造 DSN，避免 url.QueryEscape 将密码中的 @、# 等特殊字符转义成 %40、%23 导致认证失败
func buildMySQLDSN(cfg config.MySQLConfig, dbName string, timeout time.Duration) string {
	mc := mysql.NewConfig()
	mc.User = cfg.User
	mc.Passwd = cfg.Password
	mc.Net = "tcp"
	mc.Addr = fmt.Sprintf("%s:%d", cfg.Host, cfg.Port)
	mc.DBName = dbName
	mc.Timeout = timeout
	mc.ReadTimeout = 10 * time.Second
	mc.WriteTimeout = 10 * time.Second
	mc.ParseTime = true
	mc.Loc = time.Local
	mc.AllowNativePasswords = true
	if cfg.Charset != "" {
		mc.Params = map[string]string{"charset": cfg.Charset}
	}
	return mc.FormatDSN()
}

type Store struct {
	mu               sync.RWMutex
	db               *sql.DB
	isMySQL          bool
	activeMode       string
	fallbackPath     string
	memUsers         []*model.User
	memRules         []*model.ForwardRule
	memLogs          []*model.DnsChangeLog
	memFirewallRules []*model.FirewallRule
	nextRuleID       int
	nextLogID        int
	nextFirewallID   int
}

var DB = &Store{
	fallbackPath:   "local_store.json",
	nextRuleID:     1,
	nextLogID:      1,
	nextFirewallID: 1,
}

type localPersistData struct {
	Users          []*model.User         `json:"users"`
	Rules          []*model.ForwardRule  `json:"rules"`
	Logs           []*model.DnsChangeLog `json:"logs"`
	FirewallRules  []*model.FirewallRule `json:"firewall_rules"`
	NextRuleID     int                   `json:"next_rule_id"`
	NextLogID      int                   `json:"next_log_id"`
	NextFirewallID int                   `json:"next_firewall_id"`
}

func (s *Store) Init() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.initLocked()
}

func (s *Store) ReconnectWithNewConfig(newCfg config.MySQLConfig) error {
	if err := config.UpdateMySQLConfig(newCfg); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db != nil {
		_ = s.db.Close()
		s.db = nil
	}
	return s.initLocked()
}

func (s *Store) initLocked() error {
	snap := config.Snapshot()
	cfg := snap.MySQL
	if err := config.ValidateDatabaseName(cfg.Database); err != nil {
		return err
	}
	if err := config.ValidateCharset(cfg.Charset); err != nil {
		return err
	}

	// 1. 尝试连接 MySQL 实例并自动创建自定义名称的数据库
	rootDSN := buildMySQLDSN(cfg, "", 3*time.Second)
	if rootDB, err := sql.Open("mysql", rootDSN); err == nil {
		if pingErr := rootDB.Ping(); pingErr == nil {
			createSQL := fmt.Sprintf(
				"CREATE DATABASE IF NOT EXISTS `%s` DEFAULT CHARACTER SET %s COLLATE %s_unicode_ci;",
				cfg.Database, cfg.Charset, cfg.Charset,
			)
			_, _ = rootDB.Exec(createSQL)
		} else {
			log.Printf("MySQL 实例连接提示 (%s:%d): %v", cfg.Host, cfg.Port, pingErr)
		}
		_ = rootDB.Close()
	}

	// 2. 直接连接至自定义数据库并自动初始化表结构（兼容仅授权单库权限的业务账号）
	dbDSN := buildMySQLDSN(cfg, cfg.Database, 5*time.Second)
	if conn, err := sql.Open("mysql", dbDSN); err == nil {
		conn.SetMaxOpenConns(20)
		conn.SetMaxIdleConns(10)
		conn.SetConnMaxLifetime(time.Hour)
		if err := conn.Ping(); err == nil {
			if err := migrateMySQLTablesOn(conn, snap); err != nil {
				log.Printf("MySQL 表结构初始化失败，将回退至本地存储: %v", err)
				_ = conn.Close()
			} else {
				s.db = conn
				s.isMySQL = true
				s.activeMode = fmt.Sprintf("MySQL (%s:%d/%s)", cfg.Host, cfg.Port, cfg.Database)
				log.Printf("已成功连接 MySQL 自定义数据库 [%s] 并完成表结构初始化", cfg.Database)
				return nil
			}
		} else {
			log.Printf("连接自定义数据库 [%s] 失败: %v", cfg.Database, err)
			_ = conn.Close()
		}
	}

	// 3. 若本地未启动 MySQL 或初始化失败，回退至本地持久化存储以保证可用
	s.db = nil
	s.isMySQL = false
	s.activeMode = fmt.Sprintf("本地预览模式 (自定义库名: %s，待 MySQL %s:%d 就绪后自动接入)", cfg.Database, cfg.Host, cfg.Port)
	s.loadFallbackLocked(snap)
	return nil
}

var (
	sshdPortRe    = regexp.MustCompile(`(?i)^\s*Port\s+(\d+)\b`)
	nginxListenRe = regexp.MustCompile(`(?i)^\s*listen\s+(?:\[::\]:|(?:\d{1,3}\.){3}\d{1,3}:)?(\d+)\b`)
	nginxIncRe    = regexp.MustCompile(`(?i)^\s*include\s+([^;\s]+)\s*;`)
)

func detectSSHWhitelistPort() string {
	portsMap := make(map[int]bool)
	if runtime.GOOS == "linux" {
		files := []string{"/etc/ssh/sshd_config"}
		if extra, err := filepath.Glob("/etc/ssh/sshd_config.d/*.conf"); err == nil {
			files = append(files, extra...)
		}
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(data), "\n") {
				trimmed := strings.TrimSpace(line)
				if trimmed == "" || strings.HasPrefix(trimmed, "#") {
					continue
				}
				if m := sshdPortRe.FindStringSubmatch(trimmed); len(m) == 2 {
					if p, err := strconv.Atoi(m[1]); err == nil && p >= 1 && p <= 65535 {
						portsMap[p] = true
					}
				}
			}
		}
	}
	if len(portsMap) == 0 {
		return "22"
	}
	var ports []int
	for p := range portsMap {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	var strs []string
	for _, p := range ports {
		strs = append(strs, strconv.Itoa(p))
		if len(strs) >= 10 {
			break
		}
	}
	return strings.Join(strs, ",")
}

func detectWebPanelWhitelistPorts(serverPort int) string {
	portsMap := map[int]bool{80: true, 443: true}
	matchedVhost := false

	if runtime.GOOS == "linux" {
		confDirs := []string{
			"/etc/nginx/conf.d",
			"/etc/nginx/sites-enabled",
			"/www/server/panel/vhost/nginx",
			"/usr/local/nginx/conf/vhost",
			"/usr/local/nginx/conf/conf.d",
		}
		proxyNeedle1 := fmt.Sprintf("127.0.0.1:%d", serverPort)
		proxyNeedle2 := fmt.Sprintf("localhost:%d", serverPort)

		matchesService := func(content string) bool {
			lower := strings.ToLower(content)
			return strings.Contains(lower, "wallfacer") ||
				(serverPort > 0 && (strings.Contains(content, proxyNeedle1) || strings.Contains(content, proxyNeedle2)))
		}

		for _, dir := range confDirs {
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, ent := range entries {
				if ent.IsDir() {
					continue
				}
				cfPath := filepath.Join(dir, ent.Name())
				raw, err := os.ReadFile(cfPath)
				if err != nil {
					continue
				}
				content := string(raw)
				hit := matchesService(content)
				if !hit {
					for _, line := range strings.Split(content, "\n") {
						if m := nginxIncRe.FindStringSubmatch(line); len(m) == 2 && strings.Contains(strings.ToLower(m[1]), "proxy") {
							incFiles, _ := filepath.Glob(m[1])
							for _, incF := range incFiles {
								if incRaw, err := os.ReadFile(incF); err == nil && matchesService(string(incRaw)) {
									hit = true
									break
								}
							}
						}
						if hit {
							break
						}
					}
				}
				if hit {
					matchedVhost = true
					for _, line := range strings.Split(content, "\n") {
						trimmed := strings.TrimSpace(line)
						if trimmed == "" || strings.HasPrefix(trimmed, "#") {
							continue
						}
						if m := nginxListenRe.FindStringSubmatch(trimmed); len(m) == 2 {
							if p, err := strconv.Atoi(m[1]); err == nil && p >= 1 && p <= 65535 {
								portsMap[p] = true
							}
						}
					}
				}
			}
		}
	}

	if !matchedVhost && serverPort >= 1 && serverPort <= 65535 {
		portsMap[serverPort] = true
	}

	var ports []int
	for p := range portsMap {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	var strs []string
	for _, p := range ports {
		strs = append(strs, strconv.Itoa(p))
		if len(strs) >= 15 {
			break
		}
	}
	return strings.Join(strs, ",")
}

func buildDefaultWhitelistRules(serverPort int) []*model.FirewallRule {
	sshPort := detectSSHWhitelistPort()
	webPorts := detectWebPanelWhitelistPorts(serverPort)
	now := time.Now()
	return []*model.FirewallRule{
		{
			Name:      "默认白名单-SSH 远程管理",
			Action:    "ACCEPT",
			Direction: "input",
			Protocol:  "tcp",
			Port:      &sshPort,
			Priority:  10,
			Enabled:   true,
			CreatedAt: now,
			UpdatedAt: now,
		},
		{
			Name:      "默认白名单-Web 管理面板",
			Action:    "ACCEPT",
			Direction: "input",
			Protocol:  "tcp",
			Port:      &webPorts,
			Priority:  10,
			Enabled:   true,
			CreatedAt: now,
			UpdatedAt: now,
		},
	}
}

func migrateMySQLTablesOn(db *sql.DB, snap config.ConfigSnapshot) error {
	authCfg := snap.Auth
	tableSQLs := []string{
		`CREATE TABLE IF NOT EXISTS users (
			id INT AUTO_INCREMENT PRIMARY KEY,
			username VARCHAR(64) NOT NULL UNIQUE,
			password_hash VARCHAR(255) NOT NULL,
			failed_attempts INT NOT NULL DEFAULT 0,
			locked_until DATETIME DEFAULT NULL,
			password_changed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			last_login_at DATETIME DEFAULT NULL,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS forward_rules (
			id INT AUTO_INCREMENT PRIMARY KEY,
			name VARCHAR(128) NOT NULL,
			protocol VARCHAR(16) NOT NULL DEFAULT 'tcp+udp',
			listen_port INT NOT NULL,
			target_host VARCHAR(255) NOT NULL,
			target_port INT NOT NULL,
			is_domain TINYINT(1) NOT NULL DEFAULT 0,
			resolved_ip VARCHAR(64) DEFAULT NULL,
			snat_ip VARCHAR(64) DEFAULT NULL,
			whitelist_ips VARCHAR(512) DEFAULT NULL,
			up_bytes BIGINT NOT NULL DEFAULT 0,
			down_bytes BIGINT NOT NULL DEFAULT 0,
			enabled TINYINT(1) NOT NULL DEFAULT 1,
			last_checked_at DATETIME DEFAULT NULL,
			last_changed_at DATETIME DEFAULT NULL,
			last_error VARCHAR(512) DEFAULT NULL,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
			UNIQUE KEY uk_listen_port_proto (listen_port, protocol)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS dns_change_logs (
			id INT AUTO_INCREMENT PRIMARY KEY,
			rule_id INT NOT NULL,
			rule_name VARCHAR(128) NOT NULL,
			domain VARCHAR(255) NOT NULL,
			old_ip VARCHAR(64) DEFAULT NULL,
			new_ip VARCHAR(64) NOT NULL,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			INDEX idx_rule_id (rule_id),
			INDEX idx_created_at (created_at)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS firewall_rules (
			id INT AUTO_INCREMENT PRIMARY KEY,
			name VARCHAR(128) NOT NULL,
			action VARCHAR(16) NOT NULL DEFAULT 'ACCEPT',
			direction VARCHAR(16) NOT NULL DEFAULT 'input',
			protocol VARCHAR(16) NOT NULL DEFAULT 'tcp',
			port VARCHAR(128) DEFAULT NULL,
			source_cidr VARCHAR(1024) DEFAULT NULL,
			in_interface VARCHAR(32) DEFAULT NULL,
			priority INT NOT NULL DEFAULT 10,
			enabled TINYINT(1) NOT NULL DEFAULT 1,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
			INDEX idx_priority_id (priority, id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,
	}

	for _, q := range tableSQLs {
		if _, err := db.Exec(q); err != nil {
			return err
		}
	}

	// 平滑升级已有数据库：若 forward_rules 缺少 whitelist_ips 列则自动补齐
	var colCount int
	if err := db.QueryRow(
		`SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'forward_rules' AND COLUMN_NAME = 'whitelist_ips'`,
	).Scan(&colCount); err == nil && colCount == 0 {
		if _, err := db.Exec(`ALTER TABLE forward_rules ADD COLUMN whitelist_ips VARCHAR(512) DEFAULT NULL AFTER snat_ip`); err != nil {
			return err
		}
	}

	// 平滑升级已有数据库：若 firewall_rules.source_cidr 长度小于 1024，自动扩容以支持多 IP/CIDR
	var srcMaxLen sql.NullInt64
	if err := db.QueryRow(
		`SELECT CHARACTER_MAXIMUM_LENGTH FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'firewall_rules' AND COLUMN_NAME = 'source_cidr'`,
	).Scan(&srcMaxLen); err == nil && srcMaxLen.Valid && srcMaxLen.Int64 < 1024 {
		if _, err := db.Exec(`ALTER TABLE firewall_rules MODIFY COLUMN source_cidr VARCHAR(1024) DEFAULT NULL`); err != nil {
			return err
		}
		log.Printf("已自动将 firewall_rules.source_cidr 扩容至 VARCHAR(1024) 以支持多 IP/CIDR")
	}

	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM users").Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		hash := auth.HashPassword(authCfg.InitialAdminPassword, "")
		if _, err := db.Exec(
			"INSERT INTO users (username, password_hash, failed_attempts) VALUES (?, ?, 0)",
			authCfg.InitialAdminUser, hash,
		); err != nil {
			return err
		}
	}
	// 重启程序自动清零所有账号的登录失败计数与锁定状态
	_, _ = db.Exec("UPDATE users SET failed_attempts = 0, locked_until = NULL")

	// 默认全部禁止 + 白名单放行模式：首次初始化防火墙规则表为空时，自动写入 SSH 与 Web 面板基础白名单防止锁死
	var fwCount int
	if err := db.QueryRow("SELECT COUNT(*) FROM firewall_rules").Scan(&fwCount); err == nil && fwCount == 0 {
		for _, r := range buildDefaultWhitelistRules(snap.Server.Port) {
			_, _ = db.Exec(
				`INSERT INTO firewall_rules (name, action, direction, protocol, port, source_cidr, in_interface, priority, enabled)
				 VALUES (?, ?, ?, ?, ?, NULL, NULL, ?, ?)`,
				r.Name, r.Action, r.Direction, r.Protocol, r.Port, r.Priority, r.Enabled,
			)
		}
		log.Printf("防火墙处于默认全禁+白名单放行模式，已自动初始化 SSH/Web 基础管理白名单（可在后台自由编辑或限定来源 IP）")
	}
	return nil
}

func (s *Store) loadFallbackLocked(snap config.ConfigSnapshot) {
	s.memUsers = nil
	s.memRules = nil
	s.memLogs = nil
	s.memFirewallRules = nil
	s.nextRuleID = 1
	s.nextLogID = 1
	s.nextFirewallID = 1
	s.fallbackPath = "local_store.json"
	if snap.ConfigPath != "" {
		dir := filepath.Dir(snap.ConfigPath)
		if dir != "" && dir != "." {
			s.fallbackPath = filepath.Join(dir, "local_store.json")
		}
	}
	if data, err := os.ReadFile(s.fallbackPath); err == nil {
		var p localPersistData
		if json.Unmarshal(data, &p) == nil {
			s.memUsers = p.Users
			s.memRules = p.Rules
			s.memLogs = p.Logs
			s.memFirewallRules = p.FirewallRules
			if p.NextRuleID > 0 {
				s.nextRuleID = p.NextRuleID
			}
			if p.NextLogID > 0 {
				s.nextLogID = p.NextLogID
			}
			if p.NextFirewallID > 0 {
				s.nextFirewallID = p.NextFirewallID
			}
		}
	}
	needSave := false
	for _, u := range s.memUsers {
		if u.PasswordHash == "" {
			u.PasswordHash = auth.HashPassword(snap.Auth.InitialAdminPassword, "")
			needSave = true
		}
		// 重启程序自动清零登录失败锁定状态
		if u.FailedAttempts != 0 || u.LockedUntil != nil {
			u.FailedAttempts = 0
			u.LockedUntil = nil
			needSave = true
		}
	}
	if len(s.memUsers) == 0 {
		now := time.Now()
		s.memUsers = []*model.User{
			{
				ID:                1,
				Username:          snap.Auth.InitialAdminUser,
				PasswordHash:      auth.HashPassword(snap.Auth.InitialAdminPassword, ""),
				FailedAttempts:    0,
				PasswordChangedAt: now,
				CreatedAt:         now,
				UpdatedAt:         now,
			},
		}
		needSave = true
	}
	if len(s.memFirewallRules) == 0 {
		for _, r := range buildDefaultWhitelistRules(snap.Server.Port) {
			r.ID = s.nextFirewallID
			s.nextFirewallID++
			s.memFirewallRules = append(s.memFirewallRules, r)
		}
		needSave = true
	}
	if needSave {
		s.saveFallbackLocked()
	}
}

// TestConnection 重新加载 config.yaml 并测试数据库连接是否正常（不在前端暴露数据库名称或连接串信息）
func (s *Store) TestConnection() (bool, int64, string) {
	snapBefore := config.Snapshot()
	if err := config.Load(snapBefore.ConfigPath); err != nil {
		log.Printf("测试数据库连接时加载配置失败: %v", err)
		return false, 0, "配置文件格式或数据库名不合法，请检查 config.yaml"
	}
	snap := config.Snapshot()
	cfg := snap.MySQL
	start := time.Now()
	if err := config.ValidateDatabaseName(cfg.Database); err != nil {
		return false, 0, "配置文件中的数据库名格式不合法"
	}
	if err := config.ValidateCharset(cfg.Charset); err != nil {
		return false, 0, "配置文件中的字符集格式不合法"
	}

	rootDSN := buildMySQLDSN(cfg, "", 3*time.Second)
	if rootDB, err := sql.Open("mysql", rootDSN); err == nil {
		if err := rootDB.Ping(); err == nil {
			createSQL := fmt.Sprintf(
				"CREATE DATABASE IF NOT EXISTS `%s` DEFAULT CHARACTER SET %s COLLATE %s_unicode_ci;",
				cfg.Database, cfg.Charset, cfg.Charset,
			)
			_, _ = rootDB.Exec(createSQL)
		}
		_ = rootDB.Close()
	}

	dbDSN := buildMySQLDSN(cfg, cfg.Database, 5*time.Second)
	conn, err := sql.Open("mysql", dbDSN)
	if err != nil {
		return false, time.Since(start).Milliseconds(), "数据库连接失败（驱动初始化异常）"
	}
	if err := conn.Ping(); err != nil {
		_ = conn.Close()
		log.Printf("测试数据库连接未通过: %v", err)
		if s.IsMySQLConnected() {
			return false, time.Since(start).Milliseconds(), "数据库连接测试未通过：无法连接至配置文件指定的 MySQL 服务（当前继续保持原有 MySQL 连接）"
		}
		return false, time.Since(start).Milliseconds(), "数据库连接测试未通过：无法连接至配置文件指定的 MySQL 服务（当前使用本地存储回退）"
	}
	if err := migrateMySQLTablesOn(conn, snap); err != nil {
		_ = conn.Close()
		log.Printf("测试数据库连接时表结构初始化失败: %v", err)
		return false, time.Since(start).Milliseconds(), "已连通 MySQL 服务，但表结构初始化或权限校验失败，请检查数据库账号权限"
	}
	latency := time.Since(start).Milliseconds()

	s.mu.Lock()
	if s.db != nil {
		_ = s.db.Close()
	}
	conn.SetMaxOpenConns(20)
	conn.SetMaxIdleConns(10)
	conn.SetConnMaxLifetime(time.Hour)
	s.db = conn
	s.isMySQL = true
	s.activeMode = fmt.Sprintf("MySQL (%s:%d/%s)", cfg.Host, cfg.Port, cfg.Database)
	s.mu.Unlock()

	return true, latency, fmt.Sprintf("数据库连接测试成功 (响应耗时 %d ms)", latency)
}

func (s *Store) saveFallbackLocked() {
	p := localPersistData{
		Users:          s.memUsers,
		Rules:          s.memRules,
		Logs:           s.memLogs,
		FirewallRules:  s.memFirewallRules,
		NextRuleID:     s.nextRuleID,
		NextLogID:      s.nextLogID,
		NextFirewallID: s.nextFirewallID,
	}
	if out, err := json.MarshalIndent(p, "", "  "); err == nil {
		_ = os.WriteFile(s.fallbackPath, out, 0600)
	}
}

func (s *Store) ActiveMode() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.activeMode
}

func (s *Store) IsMySQLConnected() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.isMySQL
}

// ==================== 用户操作 ====================

func (s *Store) GetUserByUsername(username string) (*model.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.isMySQL {
		u := &model.User{}
		var lockedUntil, lastLogin sql.NullTime
		err := s.db.QueryRow(
			`SELECT id, username, password_hash, failed_attempts, locked_until, password_changed_at, last_login_at, created_at, updated_at
			 FROM users WHERE username = ? LIMIT 1`, username,
		).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.FailedAttempts, &lockedUntil, &u.PasswordChangedAt, &lastLogin, &u.CreatedAt, &u.UpdatedAt)
		if err != nil {
			return nil, err
		}
		if lockedUntil.Valid {
			u.LockedUntil = &lockedUntil.Time
		}
		if lastLogin.Valid {
			u.LastLoginAt = &lastLogin.Time
		}
		return u, nil
	}

	for _, u := range s.memUsers {
		if u.Username == username {
			cp := *u
			return &cp, nil
		}
	}
	return nil, errors.New("用户不存在")
}

func (s *Store) UpdateUser(u *model.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	u.UpdatedAt = time.Now()
	if s.isMySQL {
		_, err := s.db.Exec(
			`UPDATE users SET password_hash=?, failed_attempts=?, locked_until=?, password_changed_at=?, last_login_at=?, updated_at=? WHERE id=?`,
			u.PasswordHash, u.FailedAttempts, u.LockedUntil, u.PasswordChangedAt, u.LastLoginAt, u.UpdatedAt, u.ID,
		)
		return err
	}

	for i, existing := range s.memUsers {
		if existing.ID == u.ID {
			cp := *u
			s.memUsers[i] = &cp
			s.saveFallbackLocked()
			return nil
		}
	}
	return errors.New("用户不存在")
}

// RecordLoginFailure 串行记录登录失败次数并在达到阈值时锁定账号，防止并发爆破绕过锁定
func (s *Store) RecordLoginFailure(userID int, maxAttempts int, lockMinutes int) (locked bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	if lockMinutes <= 0 {
		lockMinutes = 15
	}
	now := time.Now()

	if s.isMySQL {
		var failed int
		if err := s.db.QueryRow("SELECT failed_attempts FROM users WHERE id = ? LIMIT 1", userID).Scan(&failed); err != nil {
			return false, err
		}
		failed++
		if failed >= maxAttempts {
			lockUntil := now.Add(time.Duration(lockMinutes) * time.Minute)
			_, err := s.db.Exec(
				"UPDATE users SET failed_attempts = 0, locked_until = ?, updated_at = ? WHERE id = ?",
				lockUntil, now, userID,
			)
			return true, err
		}
		_, err := s.db.Exec(
			"UPDATE users SET failed_attempts = ?, updated_at = ? WHERE id = ?",
			failed, now, userID,
		)
		return false, err
	}

	for _, existing := range s.memUsers {
		if existing.ID == userID {
			existing.FailedAttempts++
			existing.UpdatedAt = now
			if existing.FailedAttempts >= maxAttempts {
				lockUntil := now.Add(time.Duration(lockMinutes) * time.Minute)
				existing.LockedUntil = &lockUntil
				existing.FailedAttempts = 0
				s.saveFallbackLocked()
				return true, nil
			}
			s.saveFallbackLocked()
			return false, nil
		}
	}
	return false, errors.New("用户不存在")
}

// ==================== 转发规则操作 ====================

func scanRuleRow(scanner interface{ Scan(dest ...interface{}) error }) (*model.ForwardRule, error) {
	r := &model.ForwardRule{}
	var resolvedIP, snatIP, whitelistIPs, lastErr sql.NullString
	var lastChecked, lastChanged sql.NullTime
	if err := scanner.Scan(
		&r.ID, &r.Name, &r.Protocol, &r.ListenPort, &r.TargetHost, &r.TargetPort, &r.IsDomain,
		&resolvedIP, &snatIP, &whitelistIPs, &r.UpBytes, &r.DownBytes, &r.Enabled, &lastChecked, &lastChanged, &lastErr, &r.CreatedAt, &r.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if resolvedIP.Valid {
		r.ResolvedIP = &resolvedIP.String
	}
	if snatIP.Valid {
		r.SnatIP = &snatIP.String
	}
	if whitelistIPs.Valid {
		r.WhitelistIPs = &whitelistIPs.String
	}
	if lastChecked.Valid {
		r.LastCheckedAt = &lastChecked.Time
	}
	if lastChanged.Valid {
		r.LastChangedAt = &lastChanged.Time
	}
	if lastErr.Valid {
		r.LastError = &lastErr.String
	}
	r.TotalBytes = r.UpBytes + r.DownBytes
	return r, nil
}

func (s *Store) ListRules() ([]*model.ForwardRule, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.isMySQL {
		rows, err := s.db.Query(
			`SELECT id, name, protocol, listen_port, target_host, target_port, is_domain,
			 resolved_ip, snat_ip, whitelist_ips, up_bytes, down_bytes, enabled, last_checked_at, last_changed_at, last_error, created_at, updated_at
			 FROM forward_rules ORDER BY id DESC`,
		)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var list []*model.ForwardRule
		for rows.Next() {
			r, err := scanRuleRow(rows)
			if err != nil {
				return nil, err
			}
			list = append(list, r)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return list, nil
	}

	res := make([]*model.ForwardRule, 0, len(s.memRules))
	for i := len(s.memRules) - 1; i >= 0; i-- {
		cp := *s.memRules[i]
		cp.TotalBytes = cp.UpBytes + cp.DownBytes
		res = append(res, &cp)
	}
	return res, nil
}

func (s *Store) GetRule(id int) (*model.ForwardRule, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.isMySQL {
		row := s.db.QueryRow(
			`SELECT id, name, protocol, listen_port, target_host, target_port, is_domain,
			 resolved_ip, snat_ip, whitelist_ips, up_bytes, down_bytes, enabled, last_checked_at, last_changed_at, last_error, created_at, updated_at
			 FROM forward_rules WHERE id = ? LIMIT 1`, id,
		)
		r, err := scanRuleRow(row)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, errors.New("规则不存在")
			}
			return nil, err
		}
		return r, nil
	}

	for _, r := range s.memRules {
		if r.ID == id {
			cp := *r
			cp.TotalBytes = cp.UpBytes + cp.DownBytes
			return &cp, nil
		}
	}
	return nil, errors.New("规则不存在")
}

func (s *Store) CreateRule(r *model.ForwardRule) (*model.ForwardRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	r.CreatedAt = now
	r.UpdatedAt = now

	if s.isMySQL {
		res, err := s.db.Exec(
			`INSERT INTO forward_rules
			 (name, protocol, listen_port, target_host, target_port, is_domain, resolved_ip, snat_ip, whitelist_ips, up_bytes, down_bytes, enabled, last_checked_at, last_changed_at, last_error, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.Name, r.Protocol, r.ListenPort, r.TargetHost, r.TargetPort, r.IsDomain,
			r.ResolvedIP, r.SnatIP, r.WhitelistIPs, r.UpBytes, r.DownBytes, r.Enabled, r.LastCheckedAt, r.LastChangedAt, r.LastError, r.CreatedAt, r.UpdatedAt,
		)
		if err != nil {
			return nil, err
		}
		lastID, _ := res.LastInsertId()
		r.ID = int(lastID)
		return r, nil
	}

	r.ID = s.nextRuleID
	s.nextRuleID++
	cp := *r
	s.memRules = append(s.memRules, &cp)
	s.saveFallbackLocked()
	return r, nil
}

// UpdateRule 更新规则配置字段，不覆盖并发累加的 up_bytes/down_bytes
func (s *Store) UpdateRule(r *model.ForwardRule) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	r.UpdatedAt = time.Now()
	if s.isMySQL {
		_, err := s.db.Exec(
			`UPDATE forward_rules SET
			 name=?, protocol=?, listen_port=?, target_host=?, target_port=?, is_domain=?,
			 resolved_ip=?, snat_ip=?, whitelist_ips=?, enabled=?, last_checked_at=?, last_changed_at=?, last_error=?, updated_at=?
			 WHERE id=?`,
			r.Name, r.Protocol, r.ListenPort, r.TargetHost, r.TargetPort, r.IsDomain,
			r.ResolvedIP, r.SnatIP, r.WhitelistIPs, r.Enabled, r.LastCheckedAt, r.LastChangedAt, r.LastError, r.UpdatedAt, r.ID,
		)
		return err
	}

	for i, existing := range s.memRules {
		if existing.ID == r.ID {
			cp := *r
			cp.UpBytes = existing.UpBytes
			cp.DownBytes = existing.DownBytes
			cp.TotalBytes = cp.UpBytes + cp.DownBytes
			s.memRules[i] = &cp
			r.UpBytes = cp.UpBytes
			r.DownBytes = cp.DownBytes
			r.TotalBytes = cp.TotalBytes
			s.saveFallbackLocked()
			return nil
		}
	}
	return errors.New("规则不存在")
}

// UpdateRuleDNS 仅更新域名解析相关字段，避免覆盖并发统计的流量或配置修改
func (s *Store) UpdateRuleDNS(id int, resolvedIP *string, lastChecked *time.Time, lastChanged *time.Time, lastError *string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	if s.isMySQL {
		if lastChanged != nil {
			_, err := s.db.Exec(
				`UPDATE forward_rules SET resolved_ip=?, last_checked_at=?, last_changed_at=?, last_error=?, updated_at=? WHERE id=?`,
				resolvedIP, lastChecked, lastChanged, lastError, now, id,
			)
			return err
		}
		_, err := s.db.Exec(
			`UPDATE forward_rules SET resolved_ip=?, last_checked_at=?, last_error=?, updated_at=? WHERE id=?`,
			resolvedIP, lastChecked, lastError, now, id,
		)
		return err
	}

	for _, existing := range s.memRules {
		if existing.ID == id {
			existing.ResolvedIP = resolvedIP
			existing.LastCheckedAt = lastChecked
			if lastChanged != nil {
				existing.LastChangedAt = lastChanged
			}
			existing.LastError = lastError
			existing.UpdatedAt = now
			s.saveFallbackLocked()
			return nil
		}
	}
	return errors.New("规则不存在")
}

// ToggleRule 原子切换规则启停状态（并可更新解析结果），不影响累计流量
func (s *Store) ToggleRule(id int, enabled bool, resolvedIP *string, lastError *string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	if s.isMySQL {
		_, err := s.db.Exec(
			`UPDATE forward_rules SET enabled=?, resolved_ip=?, last_error=?, updated_at=? WHERE id=?`,
			enabled, resolvedIP, lastError, now, id,
		)
		return err
	}

	for _, existing := range s.memRules {
		if existing.ID == id {
			existing.Enabled = enabled
			existing.ResolvedIP = resolvedIP
			existing.LastError = lastError
			existing.UpdatedAt = now
			s.saveFallbackLocked()
			return nil
		}
	}
	return errors.New("规则不存在")
}

// ResetRuleTraffic 原子清零指定规则的累计上下行流量
func (s *Store) ResetRuleTraffic(id int) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	if s.isMySQL {
		_, err := s.db.Exec(
			`UPDATE forward_rules SET up_bytes=0, down_bytes=0, updated_at=? WHERE id=?`,
			now, id,
		)
		return err
	}

	for _, existing := range s.memRules {
		if existing.ID == id {
			existing.UpBytes = 0
			existing.DownBytes = 0
			existing.TotalBytes = 0
			existing.UpdatedAt = now
			s.saveFallbackLocked()
			return nil
		}
	}
	return errors.New("规则不存在")
}

func (s *Store) DeleteRule(id int) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.isMySQL {
		_, err := s.db.Exec("DELETE FROM forward_rules WHERE id = ?", id)
		return err
	}

	for i, existing := range s.memRules {
		if existing.ID == id {
			s.memRules = append(s.memRules[:i], s.memRules[i+1:]...)
			s.saveFallbackLocked()
			return nil
		}
	}
	return errors.New("规则不存在")
}

func (s *Store) AddTrafficDelta(deltas map[int][2]int64) {
	if len(deltas) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.isMySQL {
		for rid, d := range deltas {
			if d[0] > 0 || d[1] > 0 {
				_, _ = s.db.Exec(
					"UPDATE forward_rules SET up_bytes = up_bytes + ?, down_bytes = down_bytes + ? WHERE id = ?",
					d[0], d[1], rid,
				)
			}
		}
		return
	}

	dirty := false
	for _, r := range s.memRules {
		if d, ok := deltas[r.ID]; ok && (d[0] > 0 || d[1] > 0) {
			r.UpBytes += d[0]
			r.DownBytes += d[1]
			dirty = true
		}
	}
	if dirty {
		s.saveFallbackLocked()
	}
}

// ==================== 域名变更日志操作 ====================

func (s *Store) AddDnsLog(entry *model.DnsChangeLog) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now()
	}
	if s.isMySQL {
		_, err := s.db.Exec(
			"INSERT INTO dns_change_logs (rule_id, rule_name, domain, old_ip, new_ip, created_at) VALUES (?, ?, ?, ?, ?, ?)",
			entry.RuleID, entry.RuleName, entry.Domain, entry.OldIP, entry.NewIP, entry.CreatedAt,
		)
		return err
	}

	entry.ID = s.nextLogID
	s.nextLogID++
	cp := *entry
	s.memLogs = append(s.memLogs, &cp)
	s.saveFallbackLocked()
	return nil
}

func (s *Store) ListDnsLogs(limit int) ([]*model.DnsChangeLog, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if s.isMySQL {
		rows, err := s.db.Query(
			"SELECT id, rule_id, rule_name, domain, old_ip, new_ip, created_at FROM dns_change_logs ORDER BY id DESC LIMIT ?",
			limit,
		)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var list []*model.DnsChangeLog
		for rows.Next() {
			l := &model.DnsChangeLog{}
			var oldIP sql.NullString
			if err := rows.Scan(&l.ID, &l.RuleID, &l.RuleName, &l.Domain, &oldIP, &l.NewIP, &l.CreatedAt); err != nil {
				return nil, err
			}
			if oldIP.Valid {
				l.OldIP = &oldIP.String
			}
			list = append(list, l)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return list, nil
	}

	res := make([]*model.DnsChangeLog, 0, len(s.memLogs))
	for i := len(s.memLogs) - 1; i >= 0 && len(res) < limit; i-- {
		cp := *s.memLogs[i]
		res = append(res, &cp)
	}
	return res, nil
}

// ==================== 防火墙规则操作 ====================

func scanFirewallRow(scanner interface{ Scan(dest ...interface{}) error }) (*model.FirewallRule, error) {
	r := &model.FirewallRule{}
	var port, sourceCIDR, inIface sql.NullString
	if err := scanner.Scan(
		&r.ID, &r.Name, &r.Action, &r.Direction, &r.Protocol,
		&port, &sourceCIDR, &inIface, &r.Priority, &r.Enabled, &r.CreatedAt, &r.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if port.Valid {
		r.Port = &port.String
	}
	if sourceCIDR.Valid {
		r.SourceCIDR = &sourceCIDR.String
	}
	if inIface.Valid {
		r.InInterface = &inIface.String
	}
	return r, nil
}

func (s *Store) ListFirewallRules() ([]*model.FirewallRule, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.isMySQL {
		rows, err := s.db.Query(
			`SELECT id, name, action, direction, protocol, port, source_cidr, in_interface, priority, enabled, created_at, updated_at
			 FROM firewall_rules ORDER BY priority ASC, id ASC`,
		)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var list []*model.FirewallRule
		for rows.Next() {
			r, err := scanFirewallRow(rows)
			if err != nil {
				return nil, err
			}
			list = append(list, r)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return list, nil
	}

	res := make([]*model.FirewallRule, 0, len(s.memFirewallRules))
	for _, r := range s.memFirewallRules {
		cp := *r
		res = append(res, &cp)
	}
	sort.Slice(res, func(i, j int) bool {
		if res[i].Priority != res[j].Priority {
			return res[i].Priority < res[j].Priority
		}
		return res[i].ID < res[j].ID
	})
	return res, nil
}

func (s *Store) GetFirewallRule(id int) (*model.FirewallRule, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.isMySQL {
		row := s.db.QueryRow(
			`SELECT id, name, action, direction, protocol, port, source_cidr, in_interface, priority, enabled, created_at, updated_at
			 FROM firewall_rules WHERE id = ? LIMIT 1`, id,
		)
		r, err := scanFirewallRow(row)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, errors.New("防火墙规则不存在")
			}
			return nil, err
		}
		return r, nil
	}

	for _, r := range s.memFirewallRules {
		if r.ID == id {
			cp := *r
			return &cp, nil
		}
	}
	return nil, errors.New("防火墙规则不存在")
}

func (s *Store) CreateFirewallRule(r *model.FirewallRule) (*model.FirewallRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	r.CreatedAt = now
	r.UpdatedAt = now

	if s.isMySQL {
		res, err := s.db.Exec(
			`INSERT INTO firewall_rules
			 (name, action, direction, protocol, port, source_cidr, in_interface, priority, enabled, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.Name, r.Action, r.Direction, r.Protocol, r.Port, r.SourceCIDR, r.InInterface, r.Priority, r.Enabled, r.CreatedAt, r.UpdatedAt,
		)
		if err != nil {
			return nil, err
		}
		lastID, _ := res.LastInsertId()
		r.ID = int(lastID)
		return r, nil
	}

	r.ID = s.nextFirewallID
	s.nextFirewallID++
	cp := *r
	s.memFirewallRules = append(s.memFirewallRules, &cp)
	s.saveFallbackLocked()
	return r, nil
}

func (s *Store) UpdateFirewallRule(r *model.FirewallRule) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	r.UpdatedAt = time.Now()
	if s.isMySQL {
		_, err := s.db.Exec(
			`UPDATE firewall_rules SET
			 name=?, action=?, direction=?, protocol=?, port=?, source_cidr=?, in_interface=?, priority=?, enabled=?, updated_at=?
			 WHERE id=?`,
			r.Name, r.Action, r.Direction, r.Protocol, r.Port, r.SourceCIDR, r.InInterface, r.Priority, r.Enabled, r.UpdatedAt, r.ID,
		)
		return err
	}

	for i, existing := range s.memFirewallRules {
		if existing.ID == r.ID {
			cp := *r
			s.memFirewallRules[i] = &cp
			s.saveFallbackLocked()
			return nil
		}
	}
	return errors.New("防火墙规则不存在")
}

func (s *Store) ToggleFirewallRule(id int, enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	if s.isMySQL {
		_, err := s.db.Exec("UPDATE firewall_rules SET enabled=?, updated_at=? WHERE id=?", enabled, now, id)
		return err
	}

	for _, existing := range s.memFirewallRules {
		if existing.ID == id {
			existing.Enabled = enabled
			existing.UpdatedAt = now
			s.saveFallbackLocked()
			return nil
		}
	}
	return errors.New("防火墙规则不存在")
}

func (s *Store) DeleteFirewallRule(id int) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.isMySQL {
		_, err := s.db.Exec("DELETE FROM firewall_rules WHERE id = ?", id)
		return err
	}

	for i, existing := range s.memFirewallRules {
		if existing.ID == id {
			s.memFirewallRules = append(s.memFirewallRules[:i], s.memFirewallRules[i+1:]...)
			s.saveFallbackLocked()
			return nil
		}
	}
	return errors.New("防火墙规则不存在")
}

