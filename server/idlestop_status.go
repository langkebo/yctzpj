package server

import (
	"net/http"

	"github.com/langkebo/yctzpj/agent"
)

// idleStopStatus 暴露无增量收尾（idle-stop）当前生效的参数。
//
// 为什么值得单独给个接口：这套阈值以前是常量，出问题只能翻日志猜「是阈值太紧
// 还是 worker 真在空转」。现在可以把「当前 rounds/prevent/min_elapsed/放宽倍数」
// 直接读出来，配上活动流里的收场原因，一次就能判断是配置问题还是 agent 行为问题。
func (s *Server) idleStopStatus(w http.ResponseWriter, _ *http.Request) {
	c := agent.CurrentIdleStopConfig()
	writeJSON(w, 200, map[string]any{
		"enabled":         c.Enabled,
		"rounds":          c.Rounds,
		"prevent_rounds":  c.PreventRounds,
		"min_elapsed_sec": int(c.MinElapsed.Seconds()),
		"job_aware":       c.JobAware,
		"busy_multiplier": c.BusyMultiplier,
		"job_grace_sec":   int(c.JobGrace.Seconds()),
		// 忙碌期的语义是「不计入空转轮」，不是「阈值乘倍数」：
		// ceiling_rounds 是豁免的硬上限，越过它才恢复按 rounds 计数。
		"effective_when_busy": map[string]any{
			"exempt":         true,
			"ceiling_rounds": busyCeilingForStatus(c),
			"grace_sec":      int(c.JobGrace.Seconds()),
		},
		"note": "连续无写回达 rounds 轮先提示；达 prevent_rounds 轮收场。" +
			"job_aware=1 时，若有 job_start 起的后台作业在跑（或作业结束后 job_grace_sec 内），" +
			"这些轮**不计入空转轮数**，只记豁免计数，越过 ceiling_rounds 才恢复按 rounds 计数（长扫描不被误杀）。" +
			"rounds 还会被价值分调整（高价值方向延长、持续失败缩短）。" +
			"参数来源 settings：idle_stop_enabled / idle_stop_rounds / idle_stop_prevent_rounds / " +
			"idle_stop_min_elapsed_sec / idle_stop_job_aware / idle_stop_busy_multiplier / " +
			"idle_stop_job_grace_sec，30s 内生效。",
	})
}

// busyCeilingForStatus 复算忙碌期豁免的硬上限（与 agent.busyCeiling 同一公式）。
// 单独写一份是因为那个函数没导出，而状态接口要让运维一眼看到「上限是多少」。
func busyCeilingForStatus(c agent.IdleStopConfig) int {
	n := c.Rounds * c.BusyMultiplier * 2
	if n < c.Rounds*4 {
		n = c.Rounds * 4
	}
	if n < 12 {
		n = 12
	}
	return n
}
