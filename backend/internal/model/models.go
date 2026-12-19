package model

import "time"

type User struct {
	ID                int        `json:"id"`
	Username          string     `json:"username"`
	PasswordHash      string     `json:"password_hash"`
	FailedAttempts    int        `json:"failed_attempts"`
	LockedUntil       *time.Time `json:"locked_until"`
	PasswordChangedAt time.Time  `json:"password_changed_at"`
	LastLoginAt       *time.Time `json:"last_login_at"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// UserProfile 对外返回的安全用户信息（不包含密码哈希）
type UserProfile struct {
	ID                int        `json:"id"`
	Username          string     `json:"username"`
	FailedAttempts    int        `json:"failed_attempts"`
	LockedUntil       *time.Time `json:"locked_until"`
	PasswordChangedAt time.Time  `json:"password_changed_at"`
	LastLoginAt       *time.Time `json:"last_login_at"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

func (u *User) ToProfile() *UserProfile {
	if u == nil {
		return nil
	}
	return &UserProfile{
		ID:                u.ID,
		Username:          u.Username,
		FailedAttempts:    u.FailedAttempts,
		LockedUntil:       u.LockedUntil,
		PasswordChangedAt: u.PasswordChangedAt,
		LastLoginAt:       u.LastLoginAt,
		CreatedAt:         u.CreatedAt,
		UpdatedAt:         u.UpdatedAt,
	}
}

type ForwardRule struct {
	ID            int        `json:"id"`
	Name          string     `json:"name"`
	Protocol      string     `json:"protocol"`
	ListenPort    int        `json:"listen_port"`
	TargetHost    string     `json:"target_host"`
	TargetPort    int        `json:"target_port"`
	IsDomain      bool       `json:"is_domain"`
	ResolvedIP      *string    `json:"resolved_ip"`
	SnatIP          *string    `json:"snat_ip"`
	EffectiveSnatIP string     `json:"effective_snat_ip"`
	WhitelistIPs    *string    `json:"whitelist_ips"`
	UpBytes       int64      `json:"up_bytes"`
	DownBytes     int64      `json:"down_bytes"`
	TotalBytes    int64      `json:"total_bytes"`
	UpSpeed       float64    `json:"up_speed"`
	DownSpeed     float64    `json:"down_speed"`
	Enabled       bool       `json:"enabled"`
	LastCheckedAt *time.Time `json:"last_checked_at"`
	LastChangedAt *time.Time `json:"last_changed_at"`
	LastError     *string    `json:"last_error"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

type DnsChangeLog struct {
	ID        int       `json:"id"`
	RuleID    int       `json:"rule_id"`
	RuleName  string    `json:"rule_name"`
	Domain    string    `json:"domain"`
	OldIP     *string   `json:"old_ip"`
	NewIP     string    `json:"new_ip"`
	CreatedAt time.Time `json:"created_at"`
}

type LoginRequest struct {
	EncryptedCredentials string `json:"encrypted_credentials"`
	Nonce                string `json:"nonce"`
}

type PasswordChangeRequest struct {
	EncryptedOldPassword string `json:"encrypted_old_password"`
	EncryptedNewPassword string `json:"encrypted_new_password"`
	Nonce                string `json:"nonce"`
}

type RuleMutationRequest struct {
	Name         string  `json:"name"`
	Protocol     string  `json:"protocol"`
	ListenPort   int     `json:"listen_port"`
	TargetHost   string  `json:"target_host"`
	TargetPort   int     `json:"target_port"`
	SnatIP       *string `json:"snat_ip"`
	WhitelistIPs *string `json:"whitelist_ips"`
	Enabled      bool    `json:"enabled"`
}

type FirewallRule struct {
	ID          int       `json:"id"`
	Name        string    `json:"name"`
	Action      string    `json:"action"`       // DROP, REJECT, ACCEPT
	Direction   string    `json:"direction"`    // input, forward, both
	Protocol    string    `json:"protocol"`     // tcp, udp, tcp+udp, icmp, all
	Port        *string   `json:"port"`         // e.g. "3306", "8000:8080", "80,443", or nil (all)
	SourceCIDR  *string   `json:"source_cidr"`  // e.g. "1.2.3.4", "10.0.0.0/8", or nil (0.0.0.0/0)
	InInterface *string   `json:"in_interface"` // e.g. "eth0", or nil (all)
	Priority    int       `json:"priority"`     // lower value = higher priority
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type FirewallRuleMutationRequest struct {
	Name        string  `json:"name"`
	Action      string  `json:"action"`
	Direction   string  `json:"direction"`
	Protocol    string  `json:"protocol"`
	Port        *string `json:"port"`
	SourceCIDR  *string `json:"source_cidr"`
	InInterface *string `json:"in_interface"`
	Priority    int     `json:"priority"`
	Enabled     bool    `json:"enabled"`
}

type DnsIntervalRequest struct {
	IntervalSeconds int `json:"interval_seconds"`
}

type DBConfigUpdateRequest struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	Database string `json:"database"`
}

