package agent

import (
	"os"
	"strings"
	"sync"
	"time"
)

// IdleStopConfig 是无增量收尾（idle-stop）的运行期参数。
//
// 为什么要有配置而不是常量：`idleStopRounds=3` 对「探测→写回」的常规节奏是对的，
// 但对**长扫描**是错的。实测：worker 起一个 nuclei 全量 / ffuf 大字典后台作业，
// 然后连续几轮「看日志 → 没出结果 → 再看日志」，全部零写回 —— 3 轮就被判空转，
// 5 轮直接收场，作业还在跑，人却被踢出来了。这不是 worker 空转，是它本来就要等。
//
// 所以除了把阈值做成可配，还加了「正在等后台作业」的探针：作业在跑时阈值按倍数
// 放宽（默认 ×4），作业结束立刻回到原阈值。
//
// 默认值与 idleStopRounds / idleStopPreventRounds / idleStopMinElapsed 三个常量
// 保持一致：没有配置来源时行为与改造前完全相同（单测因此不需要改断言）。
type IdleStopConfig struct {
	// Enabled 为 false 时完全关掉无增量收尾（只保留墙钟预算兜底）。
	Enabled bool
	// Rounds 是「连续多少轮无写回」开始提示。
	Rounds int
	// PreventRounds 是「提示后仍无写回」多少轮真收场。
	PreventRounds int
	// MinElapsed 是起跑宽限期：跑够这么久才允许按无增量收场。
	MinElapsed time.Duration
	// JobAware 为 true 时，等后台作业期间放宽阈值。
	JobAware bool
	// BusyMultiplier 是忙碌期豁免的强度系数：硬上限 = Rounds×倍数×2。
	// 它**不再**用来乘阈值（那样只会把问题推迟），见 agent.busyCeiling。
	BusyMultiplier int
	// JobGrace 是「作业结束后仍按等待期算」的宽限窗口。
	//
	// 为什么需要：实测任务 108 —— webscan 12:53:55 结束，worker 正要收集结果、
	// 登记资产、写事实，阈值却在同一秒从 12 掉回 3，47 秒内连拦 5 次。作业刚
	// 结束的那一刻恰恰是最该让它干活的时候，所以给一个宽限窗口。
	JobGrace time.Duration
}

func DefaultIdleStopConfig() IdleStopConfig {
	return IdleStopConfig{
		Enabled:        true,
		Rounds:         idleStopRounds,
		PreventRounds:  idleStopPreventRounds,
		MinElapsed:     idleStopMinElapsed,
		JobAware:       true,
		BusyMultiplier: 6, // 4 太小：实测 4 分钟扫描里正常轮询就撞到 12 轮
		JobGrace:       3 * time.Minute,
	}
}

// normalized 把非法值补回默认，避免「配置成 0 就永远不触发」或反向除零。
func (c IdleStopConfig) normalized() IdleStopConfig {
	d := DefaultIdleStopConfig()
	if c.Rounds <= 0 {
		c.Rounds = d.Rounds
	}
	if c.PreventRounds <= c.Rounds {
		// prevent 必须严格大于 nudge，否则「提示」与「收场」同一轮发生，
		// 模型没有机会写回已确认的成果。
		c.PreventRounds = c.Rounds + (d.PreventRounds - d.Rounds)
	}
	if c.MinElapsed < 0 {
		c.MinElapsed = d.MinElapsed
	}
	if c.BusyMultiplier <= 1 {
		c.BusyMultiplier = d.BusyMultiplier
	}
	if c.JobGrace < 0 {
		c.JobGrace = d.JobGrace
	}
	return c
}

var (
	idleCfgMu       sync.RWMutex
	idleCfgProvider func() IdleStopConfig
	idleCfgCache    IdleStopConfig
	idleCfgCacheAt  time.Time
)

// idleCfgTTL 是配置缓存时长：与出口节流一致，改设置后 30s 内生效，不必重启。
const idleCfgTTL = 30 * time.Second

// SetIdleStopConfigProvider 安装配置来源（server 启动时从 settings 表读）。
// 传 nil 恢复出厂值。
func SetIdleStopConfigProvider(p func() IdleStopConfig) {
	idleCfgMu.Lock()
	idleCfgProvider = p
	idleCfgCacheAt = time.Time{}
	idleCfgMu.Unlock()
}

// CurrentIdleStopConfig 返回当前生效的配置（带 30s 缓存），供状态接口/排查用。
func CurrentIdleStopConfig() IdleStopConfig { return currentIdleStopConfig() }

func currentIdleStopConfig() IdleStopConfig {
	idleCfgMu.RLock()
	p, cached, at := idleCfgProvider, idleCfgCache, idleCfgCacheAt
	idleCfgMu.RUnlock()
	if p == nil {
		return DefaultIdleStopConfig()
	}
	now := time.Now()
	if !at.IsZero() && now.Sub(at) < idleCfgTTL {
		return cached
	}
	c := p().normalized()
	idleCfgMu.Lock()
	idleCfgCache, idleCfgCacheAt = c, now
	idleCfgMu.Unlock()
	return c
}

// RunningJobCount 返回本任务共享目录里仍在跑的后台作业数（job_start 起的）。
//
// 用途只有一个：给 idle-stop 当「我正在等真实工作」的探针。作业 meta 与 rc 文件
// 由 job_start 写、jobState 判活，这里只读不写。
func (t *ToolSet) RunningJobCount() int {
	if t == nil {
		return 0
	}
	dir := t.jobsDir()
	if dir == "" {
		return 0
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		m, ok := readJobMeta(dir, strings.TrimSuffix(e.Name(), ".json"))
		if !ok {
			continue
		}
		if state, _ := jobState(m); state == "running" {
			n++
		}
	}
	return n
}

// RecentJobActivity 判断最近 within 内是否有后台作业活动（启动/产出/结束）。
//
// 与 RunningJobCount 互补：作业结束后 rc/log 刚写过，说明 worker 正在处理结果，
// 这段时间也该按「等真实工作」算，而不是立刻收紧到 3 轮。
func (t *ToolSet) RecentJobActivity(within time.Duration) bool {
	if t == nil || within <= 0 {
		return false
	}
	dir := t.jobsDir()
	if dir == "" {
		return false
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	cutoff := time.Now().Add(-within)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().After(cutoff) {
			return true
		}
	}
	return false
}

// jobBusy 是 idle-stop 的「在等真实工作」判定：有作业在跑，或最近 JobGrace 内
// 有过作业活动（启动/输出/结束都算）。
//
// 第二个条件解决的是实测任务 108 的那个现象：作业一结束阈值立刻收紧，worker
// 正要收结果就被连拦 5 次。作业刚结束的那一刻最该让它干活。
func jobBusy(t *ToolSet) bool {
	if t == nil {
		return false
	}
	if t.RunningJobCount() > 0 {
		return true
	}
	return t.RecentJobActivity(currentIdleStopConfig().JobGrace)
}
