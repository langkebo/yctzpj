package server

import (
	"strings"
	"time"

	"github.com/langkebo/yctzpj/agent"
)

// wireIdleStopConfig 把 settings 表里的无增量收尾参数接进 agent 包。
//
// 为什么需要它：`idleStopRounds=3` 是常量时，长扫描（nuclei 全量 / ffuf 大字典）
// 会被误判成空转 —— worker 起了后台作业，接着几轮「看日志 → 没出结果 → 再看日志」
// 全是零写回，第 3 轮被提示、第 5 轮被收场，作业还在跑。
//
// 现在两层解决：① 阈值可配；② 有后台作业在跑时阈值按倍数放宽（见
// agent.IdleStopConfig.JobAware）。作业结束时立刻回到原阈值。
//
// 键名与默认值（都可省略，30s 内生效，不必重启）：
//
//	idle_stop_enabled        1/0     默认 1
//	idle_stop_rounds         3       连续无写回多少轮开始提示
//	idle_stop_prevent_rounds 5       提示后仍无写回多少轮真收场
//	idle_stop_min_elapsed_sec 180    起跑宽限期（秒）
//	idle_stop_job_aware      1/0     等后台作业时是否放宽（默认 1）
//	idle_stop_busy_multiplier 6      忙碌期豁免强度（硬上限 = rounds×倍数×2）
//	idle_stop_job_grace_sec  180    作业结束后仍按等待期算的宽限（秒）
func (m *Manager) wireIdleStopConfig() {
	agent.SetIdleStopConfigProvider(func() agent.IdleStopConfig {
		cfg := agent.DefaultIdleStopConfig()
		if v, ok, _ := m.pg.GetSetting("idle_stop_enabled"); ok {
			if b, ok2 := parseSettingBool(v); ok2 {
				cfg.Enabled = b
			}
		}
		if n, ok := m.pgInt("idle_stop_rounds"); ok && n > 0 {
			cfg.Rounds = int(n)
		}
		if n, ok := m.pgInt("idle_stop_prevent_rounds"); ok && n > 0 {
			cfg.PreventRounds = int(n)
		}
		if n, ok := m.pgInt("idle_stop_min_elapsed_sec"); ok && n >= 0 {
			cfg.MinElapsed = time.Duration(n) * time.Second
		}
		if v, ok, _ := m.pg.GetSetting("idle_stop_job_aware"); ok {
			if b, ok2 := parseSettingBool(v); ok2 {
				cfg.JobAware = b
			}
		}
		if n, ok := m.pgInt("idle_stop_busy_multiplier"); ok && n > 1 {
			cfg.BusyMultiplier = int(n)
		}
		if n, ok := m.pgInt("idle_stop_job_grace_sec"); ok && n >= 0 {
			cfg.JobGrace = time.Duration(n) * time.Second
		}
		return cfg
	})
}

// parseSettingBool 解析 settings 里的布尔字面量；不认识的值返回 ok=false，
// 让调用方保留默认（而不是把拼错的值当成 false）。
func parseSettingBool(v string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "on", "yes":
		return true, true
	case "0", "false", "off", "no":
		return false, true
	}
	return false, false
}
