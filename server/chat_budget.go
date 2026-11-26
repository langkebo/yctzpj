package server

import (
	"strconv"
	"strings"
	"time"
)

// 对话运行预算（N12）
//
// 问题：agents.run_seconds / max_turns 对 pentest 都是 0，而 0 的语义是「不限制」。
// 结果是一条消息能跑十几分钟甚至更久（实测 conv 3 跑了 12 分钟仍在继续，只能手工
// /stop）。任务模式有 timeout_seconds 与 planner 心跳兜底，对话没有。
//
// 这里给对话加两层兜底：默认 10 分钟 / 40 轮，settings 可调，显式设 0 = 恢复不限制。
const (
	defaultChatRunSeconds = 600
	defaultChatMaxTurns   = 40
)

// chatBudgetFromValues 是纯函数（便于单测）：agent 自身配了值就尊重它，
// 只有 <=0（= 不限制）时才填默认值。
//
// settings 里的 0 是「明确要求不限制」，与「没配」不同：没配（<0 或解析失败）
// 用默认；配了 0 就保持不限制。
func chatBudgetFromValues(agentTurns int, agentDur time.Duration, setSec, setTurns int) (turns int, dur time.Duration, applied bool) {
	defSec, defTurns := defaultChatRunSeconds, defaultChatMaxTurns
	if setSec >= 0 {
		defSec = setSec
	}
	if setTurns >= 0 {
		defTurns = setTurns
	}

	turns, dur = agentTurns, agentDur
	if dur <= 0 && defSec > 0 {
		dur = time.Duration(defSec) * time.Second
		applied = true
	}
	if turns <= 0 && defTurns > 0 {
		turns = defTurns
		applied = true
	}
	return turns, dur, applied
}

// chatRunBudget 读 settings 并算出本次对话的预算。
// 键：chat_run_seconds / chat_max_turns（30s 内生效，无需重启）。
func (s *Server) chatRunBudget(agentKey string, turns int, dur time.Duration) (int, time.Duration, bool) {
	setSec, setTurns := -1, -1
	if s != nil && s.m != nil && s.m.pg != nil {
		if v, ok, _ := s.m.pg.GetSetting("chat_run_seconds"); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
				setSec = n
			}
		}
		if v, ok, _ := s.m.pg.GetSetting("chat_max_turns"); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
				setTurns = n
			}
		}
	}
	return chatBudgetFromValues(turns, dur, setSec, setTurns)
}
