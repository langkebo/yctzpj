package server

import (
	"fmt"
	"net/http"

	"github.com/langkebo/yctzpj/db"
)

// taskRevive 手动把任务从「模型链耗尽」里拉回来（POST /api/tasks/{id}/revive）。
//
// 背景：上游返回 402/额度耗尽后，任务落到 llm_failover_state=chain_exhausted，planner
// 循环随之退出；而任务状态**仍是 running**（有意为之：LLM readiness 属于执行依赖而非
// 生命周期，保持 running 才能让用户直接改链）。缺的是显式入口——实测 6 种恢复手段里
// 只有「重放一次当前链」有效，用户得自己猜到。
//
// 本接口把那一步具名化，并补上另外两件必须一起做的事：
//  1. 用任务当前链原样 Replace 一次：bump chain_revision → 清掉各条目的 exhausted 标记，
//     llm_failover_state 由 chain_exhausted 回到 ready；
//  2. 重开被「额度阻塞」的意图（IntentBlockedLLMQuota），否则链好了也没活干；
//  3. s.reviveTask(t) → admitTask(t, "resume")：真正把引擎循环拉起来。**只 Notify 不够**
//     ——planner/worker 循环的终态门会吞掉普通 notify（这条在 goals.go 的注释里写明）。
//
// 终态任务不做重开：终态没有 worker 在跑，重开只会把意图从 blocked 挪到 open 变成死状态；
// 想继续跑请走「新增目标 / 重跑意图」，那条路本身就会 admit 回运行态。
func (s *Server) taskRevive(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	lifecycle := t.lifecycleSnapshot()
	if isTerminalStatus(lifecycle.Status) {
		writeErr(w, 409, "任务已结束（"+lifecycle.Status+"）：终态任务不会重开被阻塞的意图，请用「新增目标」或「重跑意图」把任务拉回运行态后再修复")
		return
	}

	before := t.llmStateSnapshot()
	active := int64(0)
	if before.ActiveID != nil {
		active = *before.ActiveID
	}
	// 原样重放当前链：ids 不变也照样 bump revision —— 这就是「清 exhausted 标记」的机制。
	reopened, err := s.m.ReplaceTaskLLMProfiles(t.ID, before.ProfileIDs, active)
	if err != nil {
		writeErr(w, 500, "重置模型链失败："+err.Error())
		return
	}

	// 三步收尾：唤醒 planner（Notify）+ 真正 admit 回运行态 + 并发对账。
	t.Notify()
	s.reviveTask(t)
	go s.reconcileConcurrency()

	after := t.llmStateSnapshot()
	summary := fmt.Sprintf("手动修复模型链：%s → %s，重开 %d 条额度阻塞意图", before.FailoverState, after.FailoverState, reopened)
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "llm_revive", Summary: summary})

	writeJSON(w, 200, map[string]any{
		"ok":                 true,
		"id":                 t.ID,
		"llm_failover_state": after.FailoverState,
		"reopened_intents":   reopened,
		"status":             s.resolvedTaskStatus(t),
	})
}
