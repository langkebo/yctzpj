package server

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/langkebo/yctzpj/agent"
	"github.com/langkebo/yctzpj/egress"
)

// convScope 缓存：guard 每次工具调用都要问一次，直接打库太浪费。
type convScopeEntry struct {
	hosts []string
	at    time.Time
}

var (
	convScopeMu   sync.Mutex
	convScopeMemo = map[int64]convScopeEntry{}
)

const convScopeTTL = 10 * time.Second

// convScopeFor 给 guard 提供本会话的授权域白名单（N5）。
//
// 取法：从运行上下文里读 RunInfo.SessionID → "conv-N" → 查 conversations.scope_hosts。
// 任务运行没有 SessionID，返回 nil 表示不限制（任务侧另有 task_scope 机制）。
func (s *Server) convScopeFor(ctx context.Context) []string {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	ri := agent.RunInfoFrom(ctx)
	if ri.SessionID == "" || !strings.HasPrefix(ri.SessionID, "conv-") {
		return nil
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(ri.SessionID, "conv-"), 10, 64)
	if err != nil || id <= 0 {
		return nil
	}
	convScopeMu.Lock()
	if e, ok := convScopeMemo[id]; ok && time.Since(e.at) < convScopeTTL {
		convScopeMu.Unlock()
		return e.hosts
	}
	convScopeMu.Unlock()

	c, err := s.m.pg.GetConversation(id)
	if err != nil || c == nil {
		return nil
	}
	hosts := c.ScopeHosts
	convScopeMu.Lock()
	convScopeMemo[id] = convScopeEntry{hosts: hosts, at: time.Now()}
	convScopeMu.Unlock()
	return hosts
}

// convScopeHosts 从用户首条消息里抽授权域（有 URL 就只认 URL 里的 host）。
func convScopeHosts(msg string) []string {
	raw, err := json.Marshal(map[string]string{"command": msg})
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, h := range egress.HitsForTool("Bash", raw) {
		if h.Host == "" || seen[h.Host] {
			continue
		}
		seen[h.Host] = true
		out = append(out, h.Host)
	}
	return out
}
