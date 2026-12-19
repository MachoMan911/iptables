-- ============================================================================
-- 面壁者转发 (Wallfacer Forwarder) - MySQL 表结构初始化脚本
-- 说明：
-- 1. 本脚本不绑定固定数据库名，支持任意自定义数据库名（例如 wallfacer_forwarder）。
-- 2. 手动导入方式：
--    mysql -u root -p -e "CREATE DATABASE IF NOT EXISTS \`自定义数据库名\` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
--    mysql -u root -p 自定义数据库名 < init.sql
-- 3. Go 后端启动或在页面修改数据库配置时，也会根据您自定义的数据库名自动执行建库与建表。
-- ============================================================================

SET NAMES utf8mb4;
SET FOREIGN_KEY_CHECKS = 0;

-- 1. 系统认证用户表（满足网络安全等级保护三级身份鉴别要求）
CREATE TABLE IF NOT EXISTS `users` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `username` VARCHAR(64) NOT NULL UNIQUE COMMENT '管理员用户名',
    `password_hash` VARCHAR(255) NOT NULL COMMENT 'PBKDF2-HMAC-SHA256 加盐密码哈希',
    `failed_attempts` INT NOT NULL DEFAULT 0 COMMENT '连续登录失败次数（等保三级防暴力破解）',
    `locked_until` DATETIME DEFAULT NULL COMMENT '账号锁定截止时间',
    `password_changed_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '最近一次密码修改时间',
    `last_login_at` DATETIME DEFAULT NULL COMMENT '最近一次成功登录时间',
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='等保三级系统认证用户表';

-- 2. 端口与域名转发规则表（含上下行累计流量与本机网卡 SNAT 源 IP）
CREATE TABLE IF NOT EXISTS `forward_rules` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `name` VARCHAR(128) NOT NULL COMMENT '规则名称/备注',
    `protocol` VARCHAR(16) NOT NULL DEFAULT 'tcp+udp' COMMENT '协议类型: tcp, udp, tcp+udp',
    `listen_port` INT NOT NULL COMMENT '本机监听端口',
    `target_host` VARCHAR(255) NOT NULL COMMENT '目标地址（支持域名或IPv4地址）',
    `target_port` INT NOT NULL COMMENT '目标端口',
    `is_domain` TINYINT(1) NOT NULL DEFAULT 0 COMMENT '目标是否为域名: 1是, 0否',
    `resolved_ip` VARCHAR(64) DEFAULT NULL COMMENT '当前解析生效的目标IPv4地址',
    `snat_ip` VARCHAR(64) DEFAULT NULL COMMENT '本机网卡回程SNAT源IP',
    `whitelist_ips` VARCHAR(512) DEFAULT NULL COMMENT '允许访问该转发端口的来源IP/CIDR白名单(逗号分隔,留空允许全部)',
    `up_bytes` BIGINT NOT NULL DEFAULT 0 COMMENT '累计上行流量字节数',
    `down_bytes` BIGINT NOT NULL DEFAULT 0 COMMENT '累计下行流量字节数',
    `enabled` TINYINT(1) NOT NULL DEFAULT 1 COMMENT '是否启用: 1启用, 0停用',
    `last_checked_at` DATETIME DEFAULT NULL COMMENT '最近一次域名解析检测时间',
    `last_changed_at` DATETIME DEFAULT NULL COMMENT '最近一次域名IP变更时间',
    `last_error` VARCHAR(512) DEFAULT NULL COMMENT '最近一次解析或iptables执行错误信息',
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY `uk_listen_port_proto` (`listen_port`, `protocol`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='iptables端口与域名转发规则表';

-- 3. 域名解析 IP 变更与自动同步日志表
CREATE TABLE IF NOT EXISTS `dns_change_logs` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `rule_id` INT NOT NULL COMMENT '关联规则ID',
    `rule_name` VARCHAR(128) NOT NULL COMMENT '规则名称',
    `domain` VARCHAR(255) NOT NULL COMMENT '目标域名',
    `old_ip` VARCHAR(64) DEFAULT NULL COMMENT '变更前IP',
    `new_ip` VARCHAR(64) NOT NULL COMMENT '变更后新IP',
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX `idx_rule_id` (`rule_id`),
    INDEX `idx_created_at` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='域名IP变更及自动更新日志表';

-- 4. 防火墙访问控制规则表（默认全部禁止 + 白名单放行，接管本机入站 INPUT 与转发通道 FORWARD）
CREATE TABLE IF NOT EXISTS `firewall_rules` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `name` VARCHAR(128) NOT NULL COMMENT '规则名称/备注',
    `action` VARCHAR(16) NOT NULL DEFAULT 'ACCEPT' COMMENT '动作: ACCEPT(白名单放行), DROP(禁止), REJECT(拒绝)',
    `direction` VARCHAR(16) NOT NULL DEFAULT 'input' COMMENT '作用范围: input(本机入站), forward(转发通道), both(全局)',
    `protocol` VARCHAR(16) NOT NULL DEFAULT 'tcp' COMMENT '协议: tcp, udp, tcp+udp, icmp, all',
    `port` VARCHAR(128) DEFAULT NULL COMMENT '目标端口(支持单端口/范围8000:8080/多端口80,443,留空表示全部端口)',
    `source_cidr` VARCHAR(1024) DEFAULT NULL COMMENT '来源IP或CIDR网段(支持多个,逗号分隔;留空表示0.0.0.0/0全部来源)',
    `in_interface` VARCHAR(32) DEFAULT NULL COMMENT '入站网卡(如eth0,留空表示全部网卡)',
    `priority` INT NOT NULL DEFAULT 10 COMMENT '匹配优先级(数字越小越优先,如黑名单特例5,白名单10)',
    `enabled` TINYINT(1) NOT NULL DEFAULT 1 COMMENT '是否启用: 1启用, 0停用',
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX `idx_priority_id` (`priority`, `id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='iptables防火墙访问控制规则表';

SET FOREIGN_KEY_CHECKS = 1;
