package server

import (
	"testing"
	"time"
)

// N12：agent 没配（=0 不限制）时，对话必须有兜底；settings 里显式 0 才是「真不限制」。
func TestChatBudgetFromValues(t *testing.T) {
	cases := []struct {
		name      string
		agentTurn int
		agentDur  time.Duration
		setSec    int
		setTurns  int
		wantDur   time.Duration
		wantTurns int
		wantAppl  bool
	}{
		{
			name: "pentest 现状：都没配 → 用默认",
			// pentest: run_seconds=0 / max_turns=0
			agentTurn: 0, agentDur: 0, setSec: -1, setTurns: -1,
			wantDur: 600 * time.Second, wantTurns: 40, wantAppl: true,
		},
		{
			name:      "agent 自己配了就尊重",
			agentTurn: 12, agentDur: 300 * time.Second, setSec: -1, setTurns: -1,
			wantDur: 300 * time.Second, wantTurns: 12, wantAppl: false,
		},
		{
			name:      "settings 调小生效",
			agentTurn: 0, agentDur: 0, setSec: 90, setTurns: 8,
			wantDur: 90 * time.Second, wantTurns: 8, wantAppl: true,
		},
		{
			name:      "settings 显式 0 = 不限制",
			agentTurn: 0, agentDur: 0, setSec: 0, setTurns: 0,
			wantDur: 0, wantTurns: 0, wantAppl: false,
		},
		{
			name:      "agent 配了时长但没配轮次 → 只补轮次",
			agentTurn: 0, agentDur: 120 * time.Second, setSec: -1, setTurns: -1,
			wantDur: 120 * time.Second, wantTurns: 40, wantAppl: true,
		},
	}
	for _, c := range cases {
		turns, dur, applied := chatBudgetFromValues(c.agentTurn, c.agentDur, c.setSec, c.setTurns)
		if dur != c.wantDur || turns != c.wantTurns || applied != c.wantAppl {
			t.Errorf("%s: got turns=%d dur=%s applied=%v；期望 turns=%d dur=%s applied=%v",
				c.name, turns, dur, applied, c.wantTurns, c.wantDur, c.wantAppl)
		}
	}
}
