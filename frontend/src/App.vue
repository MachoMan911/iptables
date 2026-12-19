<template>
  <!-- ==================== 登录视图 ==================== -->
  <div v-if="!isLoggedIn" class="login-wrapper">
    <div class="login-card">
      <div class="login-title">
        <span class="brand-dot"></span>
        <span>面壁者转发</span>
      </div>
      <div class="login-subtitle">
        等保三级安全认证 (RSA-2048 加密传输 · 防重放 · 防爆破锁定)
      </div>
      <form autocomplete="off" @submit.prevent="handleLogin">
        <div class="form-group">
          <label class="form-label">管理员账号</label>
          <input
            v-model="loginForm.username"
            type="text"
            class="form-control"
            placeholder="请输入管理员账号"
            autocomplete="off"
            autocapitalize="off"
            spellcheck="false"
            @copy.prevent
            @cut.prevent
            required
          />
        </div>
        <div class="form-group">
          <label class="form-label">登录密码</label>
          <input
            v-model="loginForm.password"
            type="password"
            class="form-control"
            placeholder="请输入登录密码"
            autocomplete="new-password"
            @copy.prevent
            @cut.prevent
            @contextmenu.prevent
            required
          />
          <div class="form-hint">账号与密码均经 RSA-2048 + 一次性挑战码整体加密传输，全程零明文暴露</div>
        </div>
        <div v-if="loginError" style="color: #f87171; font-size: 13px; margin-bottom: 12px;">
          {{ loginError }}
        </div>
        <button type="submit" class="btn btn-block" :disabled="loggingIn">
          {{ loggingIn ? "安全验证中..." : "安全登录" }}
        </button>
      </form>
    </div>
  </div>

  <!-- ==================== 管理后台主视图 (Vue 3) ==================== -->
  <div v-else>
    <nav class="navbar">
      <div class="nav-brand">
        <span class="brand-dot"></span>
        <span>面壁者转发</span>
        <span class="badge badge-green">等保三级加固</span>
        <span class="badge badge-blue">Go + Vue 3</span>
      </div>
      <div class="nav-actions">
        <span class="user-pill">管理员: <strong>{{ currentUser }}</strong></span>
        <button class="btn btn-outline btn-sm" :disabled="testingDb" @click="testDbConnection">
          {{ testingDb ? "检测中..." : "测试数据库连接" }}
        </button>
        <button class="btn btn-outline btn-sm" @click="showPasswordModal = true">修改密码</button>
        <button class="btn btn-danger btn-sm" @click="handleLogout(true)">退出登录</button>
      </div>
    </nav>

    <div class="container">
      <!-- 顶部 4 张等高对齐状态卡片 -->
      <div class="stats-grid">
        <!-- 卡片 1：转发规则统计 -->
        <div class="stat-card">
          <div>
            <div class="stat-header">
              <span class="stat-title">转发规则统计</span>
              <span class="badge badge-blue">实时生效</span>
            </div>
            <div class="stat-main">
              <span class="stat-number">{{ ruleSummary.enabled_rules }} / {{ ruleSummary.total_rules }}</span>
              <span class="stat-unit">已启用 / 总规则</span>
            </div>
          </div>
          <div class="stat-footer">
            <span class="stat-footer-text">
              防火墙规则: <strong style="color:var(--text);">{{ firewallSummary.enabled }} / {{ firewallSummary.total }}</strong>
            </span>
            <button class="btn btn-outline btn-sm" style="padding: 3px 9px;" :disabled="testingDb" @click="testDbConnection">
              {{ testingDb ? "检测中..." : "测试数据库连接" }}
            </button>
          </div>
        </div>

        <!-- 卡片 2：动态域名监控 -->
        <div class="stat-card">
          <div>
            <div class="stat-header">
              <span class="stat-title">动态域名监控 (DDNS)</span>
              <span class="badge" :class="status.dns_watcher.is_running ? 'badge-green' : 'badge-yellow'">
                {{ status.dns_watcher.is_running ? "运行中" : "已停止" }}
              </span>
            </div>
            <div class="stat-main">
              <span class="stat-number">{{ ruleSummary.domain_rules }}</span>
              <span class="stat-unit">条动态域名规则</span>
            </div>
          </div>
          <div class="stat-footer">
            <span class="stat-footer-text">
              检测周期: <strong style="color:var(--text);">{{ status.dns_watcher.interval_seconds }}</strong> 秒
            </span>
            <div style="display:flex; align-items:center; gap:6px;">
              <button class="btn btn-outline btn-sm" style="padding: 3px 9px;" :disabled="checkingDns" @click="triggerDnsCheckNow">
                {{ checkingDns ? "刷新中..." : "刷新解析" }}
              </button>
              <button class="btn btn-outline btn-sm" style="padding: 3px 9px;" @click="openIntervalModal">调整周期</button>
            </div>
          </div>
        </div>

        <!-- 卡片 3：跨平台转发引擎状态 -->
        <div class="stat-card">
          <div>
            <div class="stat-header">
              <span class="stat-title">跨平台转发引擎</span>
              <span class="badge" :class="status.iptables.ip_forward_enabled ? 'badge-green' : 'badge-red'">
                {{ status.iptables.ip_forward_enabled ? "已开启" : "未开启" }}
              </span>
            </div>
            <div class="stat-main">
              <span
                class="stat-number"
                style="font-size: 22px;"
                :style="{ color: status.iptables.ip_forward_enabled ? '#34d399' : '#f87171' }"
              >
                {{ status.iptables.ip_forward_enabled ? "内核转发已开启" : "内核转发未开启" }}
              </span>
            </div>
          </div>
          <div class="stat-footer">
            <span class="stat-footer-text">
              最近检测: {{ formatTime(status.dns_watcher.last_run_at) }}
            </span>
          </div>
        </div>

        <!-- 卡片 4：实时速率与总流量 -->
        <div class="stat-card">
          <div>
            <div class="stat-header">
              <span class="stat-title">实时速率 &amp; 累计流量</span>
              <span class="badge badge-purple">实时采样</span>
            </div>
            <div class="stat-main mono" style="font-size: 17px; font-weight: 700; gap: 10px;">
              <span style="color:#34d399;">↑ {{ formatSpeed(trafficSummary.total_up_speed) }}</span>
              <span style="color:#334155;">|</span>
              <span style="color:#60a5fa;">↓ {{ formatSpeed(trafficSummary.total_down_speed) }}</span>
            </div>
          </div>
          <div class="stat-footer">
            <span class="stat-footer-text mono">
              总计: {{ formatBytes(trafficSummary.total_bytes) }} (↑ {{ formatBytes(trafficSummary.total_up_bytes) }} / ↓ {{ formatBytes(trafficSummary.total_down_bytes) }})
            </span>
          </div>
        </div>
      </div>

      <!-- 工具栏 -->
      <div class="toolbar">
        <div class="tabs">
          <button class="tab-btn" :class="{ active: activeTab === 'rules' }" @click="switchTab('rules')">转发规则管理</button>
          <button class="tab-btn" :class="{ active: activeTab === 'firewall' }" @click="switchTab('firewall')">防火墙规则控制</button>
          <button class="tab-btn" :class="{ active: activeTab === 'logs' }" @click="switchTab('logs')">域名 IP 变更日志</button>
          <button class="tab-btn" :class="{ active: activeTab === 'preview' }" @click="switchTab('preview')">底层 iptables 规则预览</button>
        </div>

        <div class="action-group">
          <button class="btn btn-outline" :disabled="checkingDns" @click="triggerDnsCheckNow">
            {{ checkingDns ? "检测中..." : "立即检测域名 IP" }}
          </button>
          <button class="btn btn-outline" :disabled="syncingIptables" @click="forceSyncIptables">
            {{ syncingIptables ? "同步中..." : "强制重写 iptables" }}
          </button>
          <button class="btn btn-outline" @click="openFirewallModal()">+ 新增白名单规则</button>
          <button class="btn" @click="openRuleModal()">+ 新增转发规则</button>
        </div>
      </div>

      <!-- Tab 1: 转发规则列表 -->
      <div v-show="activeTab === 'rules'" class="card">
        <div class="table-responsive">
          <table class="responsive-table">
            <thead>
              <tr>
                <th>规则名称 / 协议</th>
                <th>本机监听 &rarr; 目标地址</th>
                <th>当前生效 IP &amp; 本机 SNAT</th>
                <th>实时上下行速度</th>
                <th>累计流量使用情况</th>
                <th>域名监控状态</th>
                <th style="text-align: right;">操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-if="rules.length === 0" class="empty-row">
                <td colspan="7" class="empty-state">暂无转发规则，点击右上角「+ 新增转发规则」开始配置</td>
              </tr>
              <tr v-for="r in rules" :key="r.id">
                <td data-label="规则名称 / 协议">
                  <div class="cell-content">
                    <div style="display:flex;align-items:center;gap:6px;margin-bottom:4px;white-space:nowrap;">
                      <span class="mono" style="color:var(--text-muted);font-size:12px;">#{{ r.id }}</span>
                      <strong style="font-size:13.5px;">{{ r.name }}</strong>
                    </div>
                    <span class="badge badge-blue mono">{{ r.protocol.toUpperCase() }}</span>
                  </div>
                </td>
                <td data-label="本机监听 → 目标">
                  <div class="cell-content">
                    <div class="mono" style="font-size:13px;font-weight:600;white-space:nowrap;">
                      <span style="color:#60a5fa;">0.0.0.0:{{ r.listen_port }}</span>
                      <span style="color:var(--text-muted);margin:0 5px;">&rarr;</span>
                      <span>{{ r.target_host }}:{{ r.target_port }}</span>
                    </div>
                    <div style="margin-top:4px;">
                      <span v-if="r.is_domain" class="badge badge-purple">域名动态解析</span>
                      <span v-else class="badge badge-green">静态 IP</span>
                    </div>
                  </div>
                </td>
                <td data-label="生效 IP & SNAT">
                  <div class="cell-content">
                    <div style="white-space:nowrap;">
                      目标:
                      <span v-if="r.resolved_ip" class="mono" style="color:#34d399;font-weight:600;">
                        {{ r.resolved_ip }}:{{ r.target_port }}
                      </span>
                      <span v-else class="badge badge-red">解析失败</span>
                    </div>
                    <div class="mono" style="font-size:11.5px;color:var(--text-muted);margin-top:4px;white-space:nowrap;">
                      本机 SNAT: <span style="color:#cbd5e1;">{{ r.snat_ip || r.effective_snat_ip || status.iptables.default_snat_ip || "-" }}</span>
                      <span v-if="!r.snat_ip" style="color:#64748b;margin-left:3px;">(自动)</span>
                    </div>
                    <div style="margin-top:4px;">
                      <span
                        v-if="r.whitelist_ips"
                        class="badge badge-yellow mono"
                        :title="'仅允许白名单来源访问: ' + r.whitelist_ips"
                      >
                        白名单: {{ r.whitelist_ips.length > 22 ? r.whitelist_ips.slice(0, 22) + "..." : r.whitelist_ips }}
                      </span>
                      <span v-else class="badge badge-green">转发白名单 (全部来源)</span>
                    </div>
                  </div>
                </td>
                <td data-label="实时上下行速度">
                  <div class="cell-content">
                    <template v-if="r.enabled">
                      <div class="mono" style="font-size:12.5px;color:#34d399;font-weight:600;white-space:nowrap;">↑ {{ formatSpeed(r.up_speed) }}</div>
                      <div class="mono" style="font-size:12.5px;color:#60a5fa;font-weight:600;white-space:nowrap;">↓ {{ formatSpeed(r.down_speed) }}</div>
                    </template>
                    <span v-else class="mono" style="color:var(--text-muted);font-size:12px;">已停用 (0 B/s)</span>
                  </div>
                </td>
                <td data-label="累计流量统计">
                  <div class="cell-content">
                    <div class="mono" style="font-size:12.5px;font-weight:600;color:var(--text);white-space:nowrap;">
                      总计: {{ formatBytes(r.total_bytes) }}
                    </div>
                    <div class="mono" style="font-size:11.5px;color:var(--text-muted);margin-top:2px;white-space:nowrap;">
                      ↑ {{ formatBytes(r.up_bytes) }} | ↓ {{ formatBytes(r.down_bytes) }}
                    </div>
                  </div>
                </td>
                <td data-label="域名监控状态">
                  <div class="cell-content">
                    <span v-if="r.enabled" class="badge badge-green">已启用</span>
                    <span v-else class="badge badge-yellow">已停用</span>
                    <div v-if="r.last_error" style="color:#f87171;font-size:11.5px;margin-top:4px;" :title="r.last_error">
                      异常: {{ r.last_error.slice(0, 22) }}
                    </div>
                    <div v-else-if="r.is_domain" style="font-size:11.5px;color:var(--text-muted);margin-top:4px;white-space:nowrap;">
                      检测: {{ formatTime(r.last_checked_at) }}
                    </div>
                    <div v-else style="font-size:11.5px;color:var(--text-muted);margin-top:4px;">
                      直连静态 IPv4
                    </div>
                  </div>
                </td>
                <td data-label="操作" class="td-actions">
                  <div class="rule-actions">
                    <button v-if="r.is_domain" class="btn btn-outline btn-sm" @click="refreshRuleDns(r)">刷新解析</button>
                    <button class="btn btn-outline btn-sm" @click="toggleRule(r.id)">{{ r.enabled ? "停用" : "启用" }}</button>
                    <button class="btn btn-outline btn-sm" @click="openRuleModal(r)">编辑</button>
                    <button class="btn btn-outline btn-sm" @click="resetRuleTraffic(r)">清零</button>
                    <button class="btn btn-danger btn-sm" @click="deleteRule(r)">删除</button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Tab 2: 防火墙规则控制 -->
      <div v-show="activeTab === 'firewall'" class="card">
        <div class="preview-header" style="border-bottom: 1px solid var(--border);">
          <div>
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
              <strong>iptables 防火墙白名单控制</strong>
              <span class="badge badge-red">默认策略: 全部禁止 (DROP)</span>
              <span class="badge badge-green">转发规则自动过白</span>
            </div>
            <div style="font-size:12px; color:var(--text-muted); margin-top:4px;">
              本机入站 (INPUT) 与转发通道 (FORWARD) 默认全部禁止 (DROP)，已启用的转发规则自动放行过白，本机回环 (lo)、已建立连接 (RELATED,ESTABLISHED) 与 SSH 22 端口默认放行防锁死。其他需要放行的端口/来源 IP 请在此添加白名单规则（优先级数字越小越先匹配）。
            </div>
          </div>
          <button class="btn btn-sm" @click="openFirewallModal()">+ 新增白名单规则</button>
        </div>
        <div class="table-responsive">
          <table class="responsive-table">
            <thead>
              <tr>
                <th>优先级</th>
                <th>规则名称</th>
                <th>动作</th>
                <th>作用范围</th>
                <th>协议 / 目标端口</th>
                <th>来源 IP &amp; 网卡</th>
                <th>状态</th>
                <th style="text-align: right;">操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-if="firewallRules.length === 0" class="empty-row">
                <td colspan="8" class="empty-state">当前默认策略为全部禁止 (DROP)，转发规则已自动过白；点击右上角「+ 新增白名单规则」添加其他需要放行的端口或来源 IP</td>
              </tr>
              <tr v-for="f in firewallRules" :key="f.id">
                <td data-label="优先级" class="mono" style="font-weight:700;color:#60a5fa;">{{ f.priority }}</td>
                <td data-label="规则名称">
                  <div style="display:flex;align-items:center;gap:6px;white-space:nowrap;">
                    <span class="mono" style="color:var(--text-muted);font-size:12px;">#{{ f.id }}</span>
                    <strong style="font-size:13.5px;">{{ f.name }}</strong>
                  </div>
                </td>
                <td data-label="动作">
                  <span v-if="f.action === 'DROP'" class="badge badge-red">禁止访问 (DROP)</span>
                  <span v-else-if="f.action === 'REJECT'" class="badge badge-yellow">拒绝连接 (REJECT)</span>
                  <span v-else class="badge badge-green">白名单放行 (ACCEPT)</span>
                </td>
                <td data-label="作用范围">
                  <span v-if="f.direction === 'both'" class="badge badge-purple">全局 (INPUT+FORWARD)</span>
                  <span v-else-if="f.direction === 'forward'" class="badge badge-blue">转发通道 (FORWARD)</span>
                  <span v-else class="badge badge-blue">本机入站 (INPUT)</span>
                </td>
                <td data-label="协议 / 端口" class="mono">
                  <span>{{ f.protocol.toUpperCase() }}</span>
                  <span style="color:var(--text-muted);margin-left:6px;">
                    {{ f.port ? `:${f.port}` : "(全部端口)" }}
                  </span>
                </td>
                <td data-label="来源 IP & 网卡" class="mono td-source-ips">
                  <div class="cell-content">
                    <template v-if="!f.source_cidr">
                      <span>0.0.0.0/0 (全部来源)</span>
                    </template>
                    <template v-else-if="parseIpEntries(f.source_cidr).length === 1">
                      <span>{{ parseIpEntries(f.source_cidr)[0] }}</span>
                    </template>
                    <div
                      v-else
                      class="ip-tag-list"
                      :title="parseIpEntries(f.source_cidr).join('\n')"
                    >
                      <span
                        v-for="ip in visibleSourceIps(f)"
                        :key="ip"
                        class="ip-tag"
                      >
                        {{ ip }}
                      </span>
                      <button
                        v-if="parseIpEntries(f.source_cidr).length > MAX_INLINE_IPS"
                        type="button"
                        class="ip-tag-toggle"
                        @click="toggleExpandSourceIps(f.id)"
                      >
                        {{
                          expandedFwSourceIds[f.id]
                            ? "收起"
                            : `+${parseIpEntries(f.source_cidr).length - MAX_INLINE_IPS} 更多`
                        }}
                      </button>
                    </div>
                    <span v-if="f.in_interface" style="font-size:11.5px;color:var(--text-muted);margin-top:4px;">
                      网卡: {{ f.in_interface }}
                    </span>
                  </div>
                </td>
                <td data-label="状态">
                  <span v-if="f.enabled" class="badge badge-green">已启用</span>
                  <span v-else class="badge badge-yellow">已停用</span>
                </td>
                <td data-label="操作" class="td-actions">
                  <div class="rule-actions">
                    <button class="btn btn-outline btn-sm" @click="toggleFirewallRule(f.id)">{{ f.enabled ? "停用" : "启用" }}</button>
                    <button class="btn btn-outline btn-sm" @click="openFirewallModal(f)">编辑</button>
                    <button class="btn btn-danger btn-sm" @click="deleteFirewallRule(f)">删除</button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Tab 3: 域名 IP 变更日志 -->
      <div v-show="activeTab === 'logs'" class="card">
        <div class="table-responsive">
          <table class="responsive-table">
            <thead>
              <tr>
                <th>记录 ID</th>
                <th>规则名称</th>
                <th>目标域名</th>
                <th>变更前 IP</th>
                <th>变更后新 IP</th>
                <th>自动更新 iptables 时间</th>
              </tr>
            </thead>
            <tbody>
              <tr v-if="dnsLogs.length === 0" class="empty-row">
                <td colspan="6" class="empty-state">暂无域名解析 IP 变更记录</td>
              </tr>
              <tr v-for="l in dnsLogs" :key="l.id">
                <td data-label="记录 ID" class="mono">#{{ l.id }}</td>
                <td data-label="规则名称"><strong>{{ l.rule_name }}</strong> <span style="color:var(--text-muted)">(Rule #{{ l.rule_id }})</span></td>
                <td data-label="目标域名" class="mono">{{ l.domain }}</td>
                <td data-label="变更前 IP" class="mono" style="color:var(--text-muted)">{{ l.old_ip || "首次解析" }}</td>
                <td data-label="变更后新 IP" class="mono" style="color:#34d399;font-weight:700;">{{ l.new_ip }}</td>
                <td data-label="更新时间">{{ formatTime(l.created_at) }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Tab 3: iptables 命令预览 -->
      <div v-show="activeTab === 'preview'" class="card">
        <div class="preview-header">
          <div>
            <strong>当前生成的自定义链 iptables 转发指令</strong>
            <div style="font-size:12px; color:var(--text-muted); margin-top:2px;">
              所有规则隔离在专用链 (IPT_FWD_INPUT / IPT_FWD_PREROUTING / IPT_FWD_DNAT / IPT_FWD_POSTROUTING / IPT_FWD_FORWARD / IPT_FWD_FWD_ALLOW) 中统一管理
            </div>
          </div>
          <button class="btn btn-outline btn-sm" @click="loadSystemStatus(true)">刷新预览</button>
        </div>
        <div class="code-box">{{ status.iptables.commands_preview || "# 暂无启用规则" }}</div>
      </div>
    </div>

    <!-- ==================== 弹窗：新增 / 编辑规则 ==================== -->
    <div v-if="showRuleModal" class="modal-backdrop">
      <div class="modal-content">
        <div class="modal-header">
          <div class="modal-title">{{ ruleForm.id ? `编辑转发规则 #${ruleForm.id}` : "新增 iptables 转发规则" }}</div>
          <button class="close-btn" @click="showRuleModal = false">&times;</button>
        </div>
        <form @submit.prevent="submitRule">
          <div class="form-group">
            <label class="form-label">规则备注名称 *</label>
            <input v-model="ruleForm.name" type="text" class="form-control" placeholder="例如：海外节点中转 / 业务API转发" required />
          </div>
          <div class="form-row">
            <div class="form-group">
              <label class="form-label">转发协议 *</label>
              <select v-model="ruleForm.protocol" class="form-control">
                <option value="tcp+udp">TCP + UDP (同时转发)</option>
                <option value="tcp">仅 TCP</option>
                <option value="udp">仅 UDP</option>
              </select>
            </div>
            <div class="form-group">
              <label class="form-label">本机监听端口 *</label>
              <input v-model.number="ruleForm.listen_port" type="number" class="form-control" min="1" max="65535" required />
            </div>
          </div>
          <div class="form-row">
            <div class="form-group">
              <label class="form-label">目标域名或 IPv4 地址 *</label>
              <input v-model="ruleForm.target_host" type="text" class="form-control" placeholder="例如 ddns.example.com 或 1.2.3.4" required />
              <div class="form-hint">填写域名将自动开启定时 DNS 解析检测与动态更新</div>
            </div>
            <div class="form-group">
              <label class="form-label">目标端口 *</label>
              <input v-model.number="ruleForm.target_port" type="number" class="form-control" min="1" max="65535" required />
            </div>
          </div>
          <div class="form-group">
            <label class="form-label">回程 SNAT 本机网卡 IP</label>
            <select v-model="ruleForm.snat_ip" class="form-control">
              <option value="">
                自动匹配本机路由网卡 IP ({{ status.iptables.default_snat_ip || "默认" }})
              </option>
              <option
                v-if="ruleForm.snat_ip && !status.iptables.local_nics.some((n) => n.ip === ruleForm.snat_ip)"
                :value="ruleForm.snat_ip"
              >
                当前已指定 IP: {{ ruleForm.snat_ip }}
              </option>
              <option v-for="nic in status.iptables.local_nics" :key="nic.ip" :value="nic.ip">
                本机网卡 {{ nic.interface }}: {{ nic.ip }}
              </option>
            </select>
            <div class="form-hint">自动读取本机网卡配置的 IPv4 地址执行 iptables -j SNAT --to-source</div>
          </div>
          <div class="form-group">
            <label class="form-label">来源白名单 IP / CIDR（可选）</label>
            <input
              v-model="ruleForm.whitelist_ips"
              type="text"
              class="form-control mono"
              placeholder="留空允许全部来源；多个用逗号分隔，如 10.0.0.0/8, 1.2.3.4"
            />
            <div class="form-hint">已启用的转发规则默认自动进入转发白名单；若填写此项，仅白名单 IP 可访问该端口，其余外部来源自动 DROP</div>
          </div>
          <div class="form-group" style="display:flex; align-items:center; gap:8px; margin-top:8px;">
            <input id="ruleEnabledChk" v-model="ruleForm.enabled" type="checkbox" style="width:16px; height:16px;" />
            <label for="ruleEnabledChk" style="font-size:13.5px; cursor:pointer;">保存后立即启用并写入转发引擎</label>
          </div>
          <div class="modal-footer">
            <button type="button" class="btn btn-outline" :disabled="submittingRule" @click="showRuleModal = false">取消</button>
            <button type="submit" class="btn" :disabled="submittingRule">
              {{ submittingRule ? "保存中..." : "保存并生效" }}
            </button>
          </div>
        </form>
      </div>
    </div>

    <!-- ==================== 弹窗：新增 / 编辑防火墙规则 ==================== -->
    <div v-if="showFirewallModal" class="modal-backdrop">
      <div class="modal-content">
        <div class="modal-header">
          <div class="modal-title">{{ firewallForm.id ? `编辑防火墙规则 #${firewallForm.id}` : "新增 iptables 防火墙规则" }}</div>
          <button class="close-btn" @click="showFirewallModal = false">&times;</button>
        </div>
        <form @submit.prevent="submitFirewallRule">
          <div class="form-group">
            <label class="form-label">规则名称 *</label>
            <input
              v-model="firewallForm.name"
              type="text"
              class="form-control"
              placeholder="例如：放行办公网访问 MySQL 3306 / 放行 SSH 22 / 放行 HTTPS 443"
              required
            />
          </div>
          <div class="form-row">
            <div class="form-group">
              <label class="form-label">规则动作 *</label>
              <select v-model="firewallForm.action" class="form-control" @change="onFirewallActionChange">
                <option value="ACCEPT">白名单放行 (ACCEPT · 推荐)</option>
                <option value="DROP">特例禁止 (DROP 静默丢弃)</option>
                <option value="REJECT">特例拒绝 (REJECT 返回拒绝)</option>
              </select>
            </div>
            <div class="form-group">
              <label class="form-label">作用范围 *</label>
              <select v-model="firewallForm.direction" class="form-control">
                <option value="input">本机入站 (INPUT 端口控制)</option>
                <option value="both">全局生效 (INPUT + FORWARD)</option>
                <option value="forward">仅转发通道 (FORWARD)</option>
              </select>
            </div>
          </div>
          <div class="form-row">
            <div class="form-group">
              <label class="form-label">协议 *</label>
              <select v-model="firewallForm.protocol" class="form-control" @change="onFirewallProtoChange">
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="tcp+udp">TCP + UDP</option>
                <option value="all">ALL (全部协议)</option>
                <option value="icmp">ICMP</option>
              </select>
            </div>
            <div class="form-group">
              <label class="form-label">目标端口（留空表示全部）</label>
              <input
                v-model="firewallForm.port"
                type="text"
                class="form-control mono"
                :disabled="firewallForm.protocol === 'all' || firewallForm.protocol === 'icmp'"
                placeholder="如 3306 或 80,443 或 8000:8080"
              />
            </div>
          </div>
          <div class="form-group">
            <label class="form-label">来源 IP / CIDR 网段（支持多个，留空代表全部来源）</label>
            <textarea
              v-model="firewallForm.source_cidr"
              class="form-control mono textarea-control"
              rows="2"
              placeholder="留空代表 0.0.0.0/0 (所有来源)；支持多个 IPv4 或网段，用逗号、空格或换行分隔，如：&#10;10.100.129.115/32, 172.31.12.49/32, 10.42.3.163/32"
            ></textarea>
            <div class="form-hint">
              已识别 <strong style="color:var(--text);">{{ parsedModalSourceCount }}</strong> 个来源条目（最多 64 个，保存后自动去重并为每个 IP/网段生成独立 iptables 规则）
            </div>
          </div>
          <div class="form-row">
            <div class="form-group">
              <label class="form-label">入站网卡（可选）</label>
              <select v-model="firewallForm.in_interface" class="form-control">
                <option value="">全部网卡</option>
                <option
                  v-if="firewallForm.in_interface && !status.iptables.local_nics.some((n) => n.interface === firewallForm.in_interface)"
                  :value="firewallForm.in_interface"
                >
                  {{ firewallForm.in_interface }}
                </option>
                <option v-for="nic in status.iptables.local_nics" :key="nic.interface + nic.ip" :value="nic.interface">
                  {{ nic.interface }} ({{ nic.ip }})
                </option>
              </select>
            </div>
            <div class="form-group">
              <label class="form-label">匹配优先级 (1 ~ 9999，越小越优先) *</label>
              <input v-model.number="firewallForm.priority" type="number" class="form-control" min="1" max="9999" required />
            </div>
          </div>
          <div class="form-hint" style="margin-top:-10px;margin-bottom:14px;">
            默认策略为全部禁止 (DROP)，常规白名单放行保持默认优先级 10；如需对已放行端口中的特定 IP 单独拉黑，可选择 DROP 并设更小优先级（如 5）。
          </div>
          <div class="form-group" style="display:flex; align-items:center; gap:8px; margin-top:8px;">
            <input id="fwEnabledChk" v-model="firewallForm.enabled" type="checkbox" style="width:16px; height:16px;" />
            <label for="fwEnabledChk" style="font-size:13.5px; cursor:pointer;">保存后立即启用并写入 iptables</label>
          </div>
          <div class="modal-footer">
            <button type="button" class="btn btn-outline" :disabled="submittingFirewall" @click="showFirewallModal = false">取消</button>
            <button type="submit" class="btn" :disabled="submittingFirewall">
              {{ submittingFirewall ? "保存中..." : "保存并生效" }}
            </button>
          </div>
        </form>
      </div>
    </div>

    <!-- ==================== 弹窗：修改域名检测周期 ==================== -->
    <div v-if="showIntervalModal" class="modal-backdrop">
      <div class="modal-content" style="max-width: 400px;">
        <div class="modal-header">
          <div class="modal-title">设置域名解析定时检测周期</div>
          <button class="close-btn" @click="showIntervalModal = false">&times;</button>
        </div>
        <form @submit.prevent="submitInterval">
          <div class="form-group">
            <label class="form-label">检测间隔时间（秒）</label>
            <input v-model.number="intervalInput" type="number" class="form-control" min="5" max="86400" required />
            <div class="form-hint">建议设置为 30 ~ 300 秒。当检测到域名解析 IP 改变时，将自动更新转发规则。</div>
          </div>
          <div class="modal-footer">
            <button type="button" class="btn btn-outline" :disabled="submittingInterval" @click="showIntervalModal = false">取消</button>
            <button type="submit" class="btn" :disabled="submittingInterval">
              {{ submittingInterval ? "保存中..." : "保存设置" }}
            </button>
          </div>
        </form>
      </div>
    </div>

    <!-- ==================== 弹窗：修改管理员密码 ==================== -->
    <div v-if="showPasswordModal" class="modal-backdrop">
      <div class="modal-content" style="max-width: 440px;">
        <div class="modal-header">
          <div class="modal-title">修改管理员密码（等保三级标准）</div>
          <button class="close-btn" @click="showPasswordModal = false">&times;</button>
        </div>
        <form @submit.prevent="submitPassword">
          <div class="form-group">
            <label class="form-label">当前原密码</label>
            <input v-model="pwdForm.old_password" type="password" class="form-control" required />
          </div>
          <div class="form-group">
            <label class="form-label">新密码（8~64位，需含大小写字母+数字+特殊字符）</label>
            <input v-model="pwdForm.new_password" type="password" class="form-control" minlength="8" maxlength="64" required />
            <div class="form-hint">
              等保三级口令要求：长度 8~64 位，必须同时包含大写字母、小写字母、数字和特殊符号，不能包含账号名，不能有连续 4 位相同字符。
            </div>
          </div>
          <div class="modal-footer">
            <button type="button" class="btn btn-outline" :disabled="submittingPassword" @click="showPasswordModal = false">取消</button>
            <button type="submit" class="btn" :disabled="submittingPassword">
              {{ submittingPassword ? "提交中..." : "加密提交修改" }}
            </button>
          </div>
        </form>
      </div>
    </div>
  </div>

  <div v-if="toast.visible" class="toast" :style="{ borderColor: toast.isError ? '#ef4444' : '#3b82f6' }">
    {{ toast.message }}
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted, onUnmounted } from "vue";
import {
  apiRequest,
  getToken,
  clearAuthStorage,
  setUnauthorizedHandler,
  TOKEN_KEY,
  USER_KEY,
  SESSION_TIMEOUT_KEY,
} from "./api/index.js";
import { encryptLoginCredentials, encryptPasswordPayload } from "./utils/crypto.js";

const isLoggedIn = ref(Boolean(getToken()));
const currentUser = ref(sessionStorage.getItem(USER_KEY) || "admin");
const sessionTimeoutMinutes = ref(Number(sessionStorage.getItem(SESSION_TIMEOUT_KEY)) || 30);
const loggingIn = ref(false);
const loginError = ref("");
const activeTab = ref("rules");

const loginForm = reactive({ username: "", password: "" });
const toast = reactive({ visible: false, message: "", isError: false });

const status = reactive({
  total_rules: 0,
  enabled_rules: 0,
  domain_rules: 0,
  total_firewall_rules: 0,
  enabled_firewall_rules: 0,
  db_connected: false,
  traffic: {
    total_up_bytes: 0,
    total_down_bytes: 0,
    total_bytes: 0,
    total_up_speed: 0,
    total_down_speed: 0,
  },
  dns_watcher: {
    is_running: true,
    interval_seconds: 60,
    last_run_at: null,
  },
  iptables: {
    dry_run: false,
    is_linux: false,
    is_macos: false,
    ip_forward_enabled: true,
    default_snat_ip: "",
    local_nics: [],
    commands_preview: "",
  },
});

const rules = ref([]);
const rulesLoaded = ref(false);
const firewallRules = ref([]);
const firewallLoaded = ref(false);
const dnsLogs = ref([]);

const ruleSummary = computed(() => {
  if (!rulesLoaded.value) {
    return {
      total_rules: status.total_rules,
      enabled_rules: status.enabled_rules,
      domain_rules: status.domain_rules,
    };
  }
  let enabled = 0;
  let domains = 0;
  for (const r of rules.value) {
    if (r.enabled) enabled++;
    if (r.is_domain) domains++;
  }
  return {
    total_rules: rules.value.length,
    enabled_rules: enabled,
    domain_rules: domains,
  };
});

const firewallSummary = computed(() => {
  if (!firewallLoaded.value) {
    return {
      total: status.total_firewall_rules,
      enabled: status.enabled_firewall_rules,
    };
  }
  let enabled = 0;
  for (const f of firewallRules.value) {
    if (f.enabled) enabled++;
  }
  return {
    total: firewallRules.value.length,
    enabled,
  };
});

// 顶部总览卡片直接基于当前规则列表同一帧实时聚合，确保与下方规则明细 100% 严格一致
const trafficSummary = computed(() => {
  if (!rulesLoaded.value) {
    return status.traffic;
  }
  let totalUpBytes = 0;
  let totalDownBytes = 0;
  let totalUpSpeed = 0;
  let totalDownSpeed = 0;
  for (const r of rules.value) {
    totalUpBytes += Number(r.up_bytes || 0);
    totalDownBytes += Number(r.down_bytes || 0);
    if (r.enabled) {
      totalUpSpeed += Number(r.up_speed || 0);
      totalDownSpeed += Number(r.down_speed || 0);
    }
  }
  return {
    total_up_bytes: totalUpBytes,
    total_down_bytes: totalDownBytes,
    total_bytes: totalUpBytes + totalDownBytes,
    total_up_speed: totalUpSpeed,
    total_down_speed: totalDownSpeed,
  };
});

const showRuleModal = ref(false);
const showFirewallModal = ref(false);
const showIntervalModal = ref(false);
const showPasswordModal = ref(false);
const testingDb = ref(false);
const submittingRule = ref(false);
const submittingFirewall = ref(false);
const submittingInterval = ref(false);
const submittingPassword = ref(false);
const checkingDns = ref(false);
const syncingIptables = ref(false);

const ruleForm = reactive({
  id: null,
  name: "",
  protocol: "tcp+udp",
  listen_port: 10080,
  target_host: "",
  target_port: 443,
  snat_ip: "",
  whitelist_ips: "",
  enabled: true,
});

const firewallForm = reactive({
  id: null,
  name: "",
  action: "ACCEPT",
  direction: "input",
  protocol: "tcp",
  port: "",
  source_cidr: "",
  in_interface: "",
  priority: 10,
  enabled: true,
});

const intervalInput = ref(60);
const pwdForm = reactive({ old_password: "", new_password: "" });

let toastTimer = null;
function showToast(msg, isError = false) {
  toast.message = msg;
  toast.isError = isError;
  toast.visible = true;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    toast.visible = false;
  }, 3200);
}

// ==================== 等保三级无操作会话超时自动登出 ====================
let lastActivityAt = Date.now();
let lastActivityMark = 0;
const ACTIVITY_EVENTS = ["mousemove", "mousedown", "keydown", "scroll", "touchstart", "click"];

function recordUserActivity() {
  const now = Date.now();
  if (now - lastActivityMark >= 1000) {
    lastActivityAt = now;
    lastActivityMark = now;
  }
}

function checkIdleTimeout() {
  if (!isLoggedIn.value) return;
  const timeoutMs = Math.max(1, sessionTimeoutMinutes.value) * 60 * 1000;
  if (Date.now() - lastActivityAt >= timeoutMs) {
    handleLogout(false);
    showToast(`已超过 ${sessionTimeoutMinutes.value} 分钟无操作，为保障安全已自动退出登录`, true);
  }
}

function formatTime(isoStr) {
  if (!isoStr) return "-";
  const d = new Date(isoStr);
  if (isNaN(d.getTime())) return isoStr;
  return d.toLocaleString("zh-CN", { hour12: false });
}

function formatBytes(bytes) {
  const b = Number(bytes || 0);
  if (b < 1024) {
    return (Number.isInteger(b) ? b : b.toFixed(2)) + " B";
  }
  const units = ["KB", "MB", "GB", "TB"];
  let val = b / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return val.toFixed(2) + " " + units[idx];
}

function formatSpeed(bytesPerSec) {
  const b = Number(bytesPerSec || 0);
  if (b < 1024) {
    return b.toFixed(2) + " B/s";
  }
  return formatBytes(b) + "/s";
}

function switchTab(tab) {
  activeTab.value = tab;
  if (tab === "firewall") {
    loadFirewallRules();
  } else if (tab === "logs") {
    loadDnsLogs();
  } else if (tab === "preview") {
    loadSystemStatus(true);
  }
}

async function handleLogin() {
  loginError.value = "";
  loggingIn.value = true;
  try {
    const challenge = await apiRequest("/api/auth/challenge");
    const encrypted_credentials = encryptLoginCredentials(
      loginForm.username.trim(),
      loginForm.password,
      challenge
    );
    loginForm.password = "";

    const data = await apiRequest("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({
        encrypted_credentials,
        nonce: challenge.nonce,
      }),
    });
    const timeoutMin = Number(data.session_timeout_minutes) || 30;
    sessionStorage.setItem(TOKEN_KEY, data.access_token);
    sessionStorage.setItem(USER_KEY, data.username);
    sessionStorage.setItem(SESSION_TIMEOUT_KEY, String(timeoutMin));
    sessionTimeoutMinutes.value = timeoutMin;
    lastActivityAt = Date.now();
    currentUser.value = data.username;
    loginForm.username = "";
    isLoggedIn.value = true;
    await Promise.all([loadSystemStatus(), loadRules(), loadFirewallRules(), loadDnsLogs()]);
  } catch (err) {
    loginError.value = err.message;
  } finally {
    loggingIn.value = false;
  }
}

function handleLogout(notify = true) {
  clearAuthStorage();
  isLoggedIn.value = false;
  rulesLoaded.value = false;
  firewallLoaded.value = false;
  showRuleModal.value = false;
  showFirewallModal.value = false;
  showIntervalModal.value = false;
  showPasswordModal.value = false;
  if (notify) showToast("已安全退出登录");
}

setUnauthorizedHandler(() => handleLogout(false));

async function loadSystemStatus(includePreview = false) {
  if (!isLoggedIn.value) return;
  try {
    const needPreview = includePreview || activeTab.value === "preview";
    const path = needPreview ? "/api/status?include_preview=1" : "/api/status";
    const st = await apiRequest(path);
    Object.assign(status, st);
  } catch (err) {
    console.error(err);
  }
}

async function loadRules() {
  if (!isLoggedIn.value) return;
  try {
    rules.value = await apiRequest("/api/rules");
    rulesLoaded.value = true;
  } catch (err) {
    console.error(err);
  }
}

async function loadFirewallRules() {
  if (!isLoggedIn.value) return;
  try {
    firewallRules.value = await apiRequest("/api/firewall/rules");
    firewallLoaded.value = true;
  } catch (err) {
    console.error(err);
  }
}

async function loadDnsLogs() {
  if (!isLoggedIn.value) return;
  try {
    dnsLogs.value = await apiRequest("/api/dns/logs");
  } catch (err) {
    console.error(err);
  }
}

async function testDbConnection() {
  if (testingDb.value) return;
  testingDb.value = true;
  try {
    const res = await apiRequest("/api/db/test", { method: "POST" });
    showToast(res.message, !res.connected);
    await Promise.all([loadSystemStatus(), loadRules(), loadFirewallRules(), loadDnsLogs()]);
  } catch (err) {
    showToast(err.message, true);
  } finally {
    testingDb.value = false;
  }
}

function openRuleModal(r = null) {
  if (r) {
    ruleForm.id = r.id;
    ruleForm.name = r.name;
    ruleForm.protocol = r.protocol;
    ruleForm.listen_port = r.listen_port;
    ruleForm.target_host = r.target_host;
    ruleForm.target_port = r.target_port;
    ruleForm.snat_ip = r.snat_ip || "";
    ruleForm.whitelist_ips = r.whitelist_ips || "";
    ruleForm.enabled = r.enabled;
  } else {
    ruleForm.id = null;
    ruleForm.name = "";
    ruleForm.protocol = "tcp+udp";
    ruleForm.listen_port = "";
    ruleForm.target_host = "";
    ruleForm.target_port = "";
    ruleForm.snat_ip = "";
    ruleForm.whitelist_ips = "";
    ruleForm.enabled = true;
  }
  showRuleModal.value = true;
}

async function submitRule() {
  if (submittingRule.value) return;
  submittingRule.value = true;
  const payload = {
    name: ruleForm.name.trim(),
    protocol: ruleForm.protocol,
    listen_port: Number(ruleForm.listen_port),
    target_host: ruleForm.target_host.trim(),
    target_port: Number(ruleForm.target_port),
    snat_ip: ruleForm.snat_ip || null,
    whitelist_ips: ruleForm.whitelist_ips.trim() || null,
    enabled: ruleForm.enabled,
  };
  try {
    if (ruleForm.id) {
      await apiRequest(`/api/rules/${ruleForm.id}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      });
      showToast("规则更新成功并已同步至转发引擎");
    } else {
      await apiRequest("/api/rules", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      showToast("新转发规则已创建并生效");
    }
    showRuleModal.value = false;
    await Promise.all([loadRules(), loadSystemStatus(), loadDnsLogs()]);
  } catch (err) {
    showToast(err.message, true);
  } finally {
    submittingRule.value = false;
  }
}

async function toggleRule(id) {
  try {
    await apiRequest(`/api/rules/${id}/toggle`, { method: "POST" });
    showToast("规则状态已切换");
    await Promise.all([loadRules(), loadSystemStatus()]);
  } catch (err) {
    showToast(err.message, true);
  }
}

async function resetRuleTraffic(r) {
  if (!confirm(`确定要将规则「${r.name}」的累计上下行流量清零吗？`)) return;
  try {
    await apiRequest(`/api/rules/${r.id}/reset-traffic`, { method: "POST" });
    showToast("该规则累计流量已清零");
    await Promise.all([loadRules(), loadSystemStatus()]);
  } catch (err) {
    showToast(err.message, true);
  }
}

async function deleteRule(r) {
  if (!confirm(`确定要删除转发规则「${r.name}」吗？`)) return;
  try {
    await apiRequest(`/api/rules/${r.id}`, { method: "DELETE" });
    showToast("规则已删除");
    await Promise.all([loadRules(), loadSystemStatus()]);
  } catch (err) {
    showToast(err.message, true);
  }
}

const MAX_INLINE_IPS = 4;
const expandedFwSourceIds = reactive({});

function parseIpEntries(raw) {
  if (!raw) return [];
  return String(raw)
    .split(/[,，;；\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function visibleSourceIps(f) {
  const list = parseIpEntries(f.source_cidr);
  if (list.length <= MAX_INLINE_IPS || expandedFwSourceIds[f.id]) {
    return list;
  }
  return list.slice(0, MAX_INLINE_IPS);
}

function toggleExpandSourceIps(id) {
  expandedFwSourceIds[id] = !expandedFwSourceIds[id];
}

const parsedModalSourceCount = computed(() => {
  const list = parseIpEntries(firewallForm.source_cidr);
  if (list.some((s) => s === "0.0.0.0/0" || s.toLowerCase() === "any")) {
    return "全部 (0.0.0.0/0)";
  }
  return new Set(list).size;
});

function onFirewallActionChange() {
  if (!firewallForm.id) {
    firewallForm.priority = firewallForm.action === "ACCEPT" ? 10 : 5;
  }
}

function onFirewallProtoChange() {
  if (firewallForm.protocol === "all" || firewallForm.protocol === "icmp") {
    firewallForm.port = "";
  }
}

function openFirewallModal(f = null) {
  if (f) {
    firewallForm.id = f.id;
    firewallForm.name = f.name;
    firewallForm.action = f.action;
    firewallForm.direction = f.direction;
    firewallForm.protocol = f.protocol;
    firewallForm.port = f.port || "";
    firewallForm.source_cidr = parseIpEntries(f.source_cidr).join(", ");
    firewallForm.in_interface = f.in_interface || "";
    firewallForm.priority = f.priority;
    firewallForm.enabled = f.enabled;
  } else {
    firewallForm.id = null;
    firewallForm.name = "";
    firewallForm.action = "ACCEPT";
    firewallForm.direction = "input";
    firewallForm.protocol = "tcp";
    firewallForm.port = "";
    firewallForm.source_cidr = "";
    firewallForm.in_interface = "";
    firewallForm.priority = 10;
    firewallForm.enabled = true;
  }
  showFirewallModal.value = true;
}

async function submitFirewallRule() {
  if (submittingFirewall.value) return;
  submittingFirewall.value = true;
  const noPortProto = firewallForm.protocol === "all" || firewallForm.protocol === "icmp";
  const payload = {
    name: firewallForm.name.trim(),
    action: firewallForm.action,
    direction: firewallForm.direction,
    protocol: firewallForm.protocol,
    port: noPortProto ? null : (firewallForm.port.trim() || null),
    source_cidr: firewallForm.source_cidr.trim() || null,
    in_interface: firewallForm.in_interface.trim() || null,
    priority: Number(firewallForm.priority) || (firewallForm.action === "ACCEPT" ? 10 : 5),
    enabled: firewallForm.enabled,
  };
  try {
    if (firewallForm.id) {
      await apiRequest(`/api/firewall/rules/${firewallForm.id}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      });
      showToast("防火墙规则已更新并写入 iptables");
    } else {
      await apiRequest("/api/firewall/rules", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      showToast("新防火墙规则已添加并生效");
    }
    showFirewallModal.value = false;
    await Promise.all([loadFirewallRules(), loadSystemStatus()]);
  } catch (err) {
    showToast(err.message, true);
  } finally {
    submittingFirewall.value = false;
  }
}

async function toggleFirewallRule(id) {
  try {
    await apiRequest(`/api/firewall/rules/${id}/toggle`, { method: "POST" });
    showToast("防火墙规则状态已切换");
    await Promise.all([loadFirewallRules(), loadSystemStatus()]);
  } catch (err) {
    showToast(err.message, true);
  }
}

async function deleteFirewallRule(f) {
  if (!confirm(`确定要删除防火墙规则「${f.name}」吗？`)) return;
  try {
    await apiRequest(`/api/firewall/rules/${f.id}`, { method: "DELETE" });
    showToast("防火墙规则已删除");
    await Promise.all([loadFirewallRules(), loadSystemStatus()]);
  } catch (err) {
    showToast(err.message, true);
  }
}

async function triggerDnsCheckNow() {
  if (checkingDns.value) return;
  checkingDns.value = true;
  try {
    showToast("正在刷新所有域名解析并覆盖生效 IP 配置...");
    const res = await apiRequest("/api/dns/check-now", { method: "POST" });
    showToast(`刷新完成：已解析 ${res.checked_count} 条域名规则（其中 ${res.changed_count} 条 IP 发生变更）`);
    await Promise.all([loadRules(), loadSystemStatus(), loadDnsLogs()]);
  } catch (err) {
    showToast(err.message, true);
  } finally {
    checkingDns.value = false;
  }
}

async function refreshRuleDns(r) {
  try {
    const res = await apiRequest(`/api/rules/${r.id}/resolve`, { method: "POST" });
    showToast(res.message);
    await Promise.all([loadRules(), loadSystemStatus(), loadDnsLogs()]);
  } catch (err) {
    showToast(err.message, true);
  }
}

async function forceSyncIptables() {
  if (syncingIptables.value) return;
  syncingIptables.value = true;
  try {
    const res = await apiRequest("/api/rules/sync", { method: "POST" });
    showToast(res.message);
    await loadSystemStatus();
  } catch (err) {
    showToast(err.message, true);
  } finally {
    syncingIptables.value = false;
  }
}

function openIntervalModal() {
  intervalInput.value = status.dns_watcher.interval_seconds || 60;
  showIntervalModal.value = true;
}

async function submitInterval() {
  if (submittingInterval.value) return;
  submittingInterval.value = true;
  try {
    const res = await apiRequest("/api/dns/interval", {
      method: "PUT",
      body: JSON.stringify({ interval_seconds: Number(intervalInput.value) }),
    });
    showToast(res.message);
    showIntervalModal.value = false;
    await loadSystemStatus();
  } catch (err) {
    showToast(err.message, true);
  } finally {
    submittingInterval.value = false;
  }
}

async function submitPassword() {
  if (submittingPassword.value) return;
  submittingPassword.value = true;
  try {
    const challenge = await apiRequest("/api/auth/challenge");
    const encrypted_old_password = encryptPasswordPayload(pwdForm.old_password, challenge);
    const encrypted_new_password = encryptPasswordPayload(pwdForm.new_password, challenge);
    const res = await apiRequest("/api/auth/password", {
      method: "PUT",
      body: JSON.stringify({
        encrypted_old_password,
        encrypted_new_password,
        nonce: challenge.nonce,
      }),
    });
    if (res.access_token) {
      sessionStorage.setItem(TOKEN_KEY, res.access_token);
    }
    showToast(res.message);
    pwdForm.old_password = "";
    pwdForm.new_password = "";
    showPasswordModal.value = false;
  } catch (err) {
    showToast(err.message, true);
  } finally {
    submittingPassword.value = false;
  }
}

let pollTimer = null;
let isPolling = false;
let pollCount = 0;

async function pollDashboard() {
  if (!isLoggedIn.value) return;
  checkIdleTimeout();
  if (!isLoggedIn.value || isPolling || document.hidden) return;
  isPolling = true;
  pollCount++;
  try {
    const tasks = [loadSystemStatus(), loadRules()];
    if (activeTab.value === "firewall" && pollCount % 3 === 0) {
      tasks.push(loadFirewallRules());
    }
    if (activeTab.value === "logs" && pollCount % 4 === 0) {
      tasks.push(loadDnsLogs());
    }
    await Promise.all(tasks);
  } finally {
    isPolling = false;
  }
}

onMounted(() => {
  lastActivityAt = Date.now();
  ACTIVITY_EVENTS.forEach((evt) => window.addEventListener(evt, recordUserActivity, { passive: true }));
  if (isLoggedIn.value) {
    Promise.all([loadSystemStatus(), loadRules(), loadFirewallRules(), loadDnsLogs()]);
  }
  pollTimer = setInterval(pollDashboard, 1500);
});

onUnmounted(() => {
  if (pollTimer) clearInterval(pollTimer);
  ACTIVITY_EVENTS.forEach((evt) => window.removeEventListener(evt, recordUserActivity));
});
</script>

