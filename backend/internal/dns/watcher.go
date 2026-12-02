package dns

import (
	"log"
	"sync"
	"time"

	"wallfacer-forwarder/internal/config"
	"wallfacer-forwarder/internal/database"
	"wallfacer-forwarder/internal/iptables"
	"wallfacer-forwarder/internal/model"
)

type Watcher struct {
	mu              sync.Mutex
	checkMu         sync.Mutex
	IntervalSeconds int
	LastRunAt       *time.Time
	IsRunning       bool
	stopCh          chan struct{}
	resetCh         chan struct{}
}

var GlobalWatcher = &Watcher{
	IntervalSeconds: 60,
	resetCh:         make(chan struct{}, 1),
}

func (w *Watcher) Start() {
	w.mu.Lock()
	if w.IsRunning {
		w.mu.Unlock()
		return
	}
	snap := config.Snapshot()
	if snap.DnsWatcher.IntervalSeconds >= 5 {
		w.IntervalSeconds = snap.DnsWatcher.IntervalSeconds
	}
	w.IsRunning = true
	w.stopCh = make(chan struct{})
	if w.resetCh == nil {
		w.resetCh = make(chan struct{}, 1)
	}
	stopCh := w.stopCh
	resetCh := w.resetCh
	w.mu.Unlock()

	go func() {
		for {
			w.mu.Lock()
			interval := time.Duration(w.IntervalSeconds) * time.Second
			w.mu.Unlock()
			if interval < 5*time.Second {
				interval = 5 * time.Second
			}

			timer := time.NewTimer(interval)
			select {
			case <-timer.C:
				w.CheckAllDomains()
			case <-resetCh:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
			case <-stopCh:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				return
			}
		}
	}()
}

func (w *Watcher) SetInterval(seconds int) {
	w.mu.Lock()
	if seconds >= 5 {
		w.IntervalSeconds = seconds
	}
	resetCh := w.resetCh
	w.mu.Unlock()

	// 立即唤醒后台定时器按新周期重新计时
	if resetCh != nil {
		select {
		case resetCh <- struct{}{}:
		default:
		}
	}
}

func (w *Watcher) Status() (bool, int, *time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var lastRun *time.Time
	if w.LastRunAt != nil {
		t := *w.LastRunAt
		lastRun = &t
	}
	return w.IsRunning, w.IntervalSeconds, lastRun
}

func (w *Watcher) CheckAllDomains() map[string]interface{} {
	w.checkMu.Lock()
	defer w.checkMu.Unlock()

	now := time.Now()
	w.mu.Lock()
	w.LastRunAt = &now
	w.mu.Unlock()

	rules, err := database.DB.ListRules()
	if err != nil {
		return map[string]interface{}{
			"checked_at":        now,
			"checked_count":     0,
			"changed_count":     0,
			"error_count":       1,
			"iptables_resynced": false,
		}
	}

	checkedCount := 0
	changedCount := 0
	errorCount := 0
	needResync := false

	for _, rule := range rules {
		if !rule.IsDomain {
			continue
		}
		checkedCount++
		newIP, err := iptables.ResolveHostIPv4(rule.TargetHost)
		if err != nil {
			errorCount++
			errStr := err.Error()
			_ = database.DB.UpdateRuleDNS(rule.ID, rule.ResolvedIP, &now, nil, &errStr)
			continue
		}

		oldIPVal := ""
		if rule.ResolvedIP != nil {
			oldIPVal = *rule.ResolvedIP
		}

		ipChanged := oldIPVal != newIP
		var lastChanged *time.Time
		if ipChanged {
			changedCount++
			lastChanged = &now
			if rule.Enabled {
				needResync = true
			}
			var oldPtr *string
			if oldIPVal != "" {
				cp := oldIPVal
				oldPtr = &cp
			}
			_ = database.DB.AddDnsLog(&model.DnsChangeLog{
				RuleID:    rule.ID,
				RuleName:  rule.Name,
				Domain:    rule.TargetHost,
				OldIP:     oldPtr,
				NewIP:     newIP,
				CreatedAt: now,
			})
			log.Printf("检测到规则 [%s] 域名 %s IP 变更并覆盖配置: %s -> %s", rule.Name, rule.TargetHost, oldIPVal, newIP)
		}

		ipCopy := newIP
		_ = database.DB.UpdateRuleDNS(rule.ID, &ipCopy, &now, lastChanged, nil)
	}

	if needResync {
		if updatedRules, err := database.DB.ListRules(); err == nil {
			if _, err := iptables.Mgr.SyncAllRules(updatedRules); err != nil {
				log.Printf("域名 IP 变更后同步转发规则失败: %v", err)
			}
		}
	}

	return map[string]interface{}{
		"checked_at":        now,
		"checked_count":     checkedCount,
		"changed_count":     changedCount,
		"error_count":       errorCount,
		"iptables_resynced": needResync,
	}
}
