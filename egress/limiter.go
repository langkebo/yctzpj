// Package egress implements the platform's per-host egress pacer.
//
// 为什么需要它（实测，2026-11-26）：
// 一个任务里 3 个 worker、外加并行 4–5 个任务，全部走同一个出口 IP 打同一个站。
// 对 www.pdskqyy.cn 连续约 50 个请求后，`/reports/` 从 401 变成 000 超时，而同一
// 时刻 `GET /` 仍 200(5.1s)；换出口代理立刻恢复 401 —— 是目标按源 IP 临时限速，
// 不是站点故障。
//
// 更糟的是 000 会被 worker 当成「路径不存在 / 被 WAF 拦」，写进 fact 甚至当作
// 否定结论的依据。这比「没测到」危险得多，因为它产出的是「错误的确定性」。
//
// 这个包做两件事：
//  1. 按 host 的令牌桶（默认 4 rps / burst 4）：超速时在 PreToolUse 把这次调用
//     推迟到额度允许的那一刻；推迟时间超过单次上限（默认 6s）则明确告诉模型
//     「等多久、先干别的」，而不是让它自己乱撞。
//  2. 连续传输层失败（超时 / 000）达到阈值（默认 5 次）→ 该 host 进入冷却
//     （默认 60s）。冷却中的请求直接挡住并说明原因，避免把对端限速越打越死。
//
// 只在 PreToolUse 这一层做，是因为所有出网工具（Bash / http_request / session_* /
// run_script）都要过 hook；而 http_probe 自己不发请求（它只生成一条 bash 命令），
// 最终也落在 Bash 上，所以一层就覆盖全部出口。
package egress

import (
	"context"
	"fmt"
	"log"
	"sort"
	"sync"
	"time"
)

// Config 是节流参数。全部可由 settings 表覆盖（见 server 侧的 provider），
// 省略即用 DefaultConfig。
type Config struct {
	// Enabled 为 false 时完全放行（与「没装这个特性」等价）。
	Enabled bool
	// RPS 是单 host 的稳态请求速率（每秒）。
	RPS float64
	// Burst 是单 host 的突发额度（桶容量）。
	Burst int
	// Cooldown 是触发「连续传输失败」后的冷静期。
	Cooldown time.Duration
	// FailThreshold 是进入冷却所需的连续传输层失败次数。
	FailThreshold int
	// MaxWait 是单次调用最多愿意被推迟多久；超过就改成「明说让模型等」。
	MaxWait time.Duration
}

// DefaultConfig 是保守的出厂值：4 rps 对绝大多数站点安全，Burst 4 允许
// 「一次性取 4 个兄弟路径」这种常见动作不被拖慢。
func DefaultConfig() Config {
	return Config{
		Enabled:       true,
		RPS:           4,
		Burst:         4,
		Cooldown:      60 * time.Second,
		FailThreshold: 5,
		MaxWait:       6 * time.Second,
	}
}

// ConfigProvider 返回「当前生效」的配置。server 启动时注册一个从 settings 表
// 读取的实现；未注册时用 DefaultConfig。
type ConfigProvider func() Config

var (
	cfgMu       sync.RWMutex
	cfgProvider ConfigProvider
	cfgCache    Config
	cfgCacheAt  time.Time
)

// cfgTTL 是配置缓存时长。节流参数不需要秒级生效，30s 足以让「改设置 → 生效」
// 体验上像立即生效，又不必每个工具调用都查一次库。
const cfgTTL = 30 * time.Second

// SetThrottleProvider 安装配置来源。传 nil 恢复出厂值。缓存同时失效。
func SetThrottleProvider(p ConfigProvider) {
	cfgMu.Lock()
	cfgProvider = p
	cfgCacheAt = time.Time{}
	cfgMu.Unlock()
}

// CurrentThrottleConfig 返回当前配置（带 30s 缓存）。
func CurrentThrottleConfig() Config {
	cfgMu.RLock()
	p, cached, at := cfgProvider, cfgCache, cfgCacheAt
	cfgMu.RUnlock()
	if p == nil {
		return DefaultConfig()
	}
	now := time.Now()
	if !at.IsZero() && now.Sub(at) < cfgTTL {
		return cached
	}
	c := p()
	cfgMu.Lock()
	cfgCache, cfgCacheAt = c, now
	cfgMu.Unlock()
	return c
}

// normalized 把非法/缺省字段补成能算的值，避免除零和「永远不冷却」。
func (c Config) normalized() Config {
	if c.RPS <= 0 {
		c.RPS = DefaultConfig().RPS
	}
	if c.Burst <= 0 {
		c.Burst = 1
	}
	if c.Cooldown <= 0 {
		c.Cooldown = DefaultConfig().Cooldown
	}
	if c.FailThreshold <= 0 {
		c.FailThreshold = DefaultConfig().FailThreshold
	}
	if c.MaxWait <= 0 {
		c.MaxWait = DefaultConfig().MaxWait
	}
	return c
}

type hostState struct {
	tokens       float64
	last         time.Time
	coolingUntil time.Time
	consecFail   int
	requests     int64
	cools        int64
}

// refill 按经过时间补令牌（上限 Burst）。
func (st *hostState) refill(cfg Config, now time.Time) {
	if st.last.IsZero() {
		st.tokens = float64(cfg.Burst)
		st.last = now
		return
	}
	el := now.Sub(st.last).Seconds()
	if el <= 0 {
		return
	}
	st.tokens += el * cfg.RPS
	if max := float64(cfg.Burst); st.tokens > max {
		st.tokens = max
	}
	st.last = now
}

// Limiter 是按 host 的出口节流器，可并发使用。
type Limiter struct {
	mu    sync.Mutex
	hosts map[string]*hostState

	acquired int64
	delayed  int64
	blocked  int64
	delaySum time.Duration
}

// New 建一个空节流器。生产路径用 Default（进程内单例）。
func NewLimiter() *Limiter { return &Limiter{hosts: map[string]*hostState{}} }

var (
	defOnce sync.Once
	def     *Limiter
)

// Default 返回进程级单例。
func DefaultLimiter() *Limiter {
	defOnce.Do(func() { def = NewLimiter() })
	return def
}

// Hit 是「本次调用会打到哪个 host、打几次」。
//
// 为什么要计数：一次 Bash 里 `for i in $(seq 1 20); do curl ...` 或一条 http_probe
// 带 40 个 URL，如果只按「一次工具调用 = 一个请求」扣令牌，跨 worker 的真实请求
// 量会被严重低估 —— 而目标限速是按源 IP 的请求数算的，不是按工具调用数。
type Hit struct {
	Host  string
	Count int
}

// Decision 是一次 Acquire 的结果。
type Decision struct {
	// Hosts 是被判定过的目标（已归一化）。
	Hosts []string
	// Waited 是本次为此实际付出的等待时间。
	Waited time.Duration
	// Cooling 表示被挡住的原因是「host 处于冷却期」。
	Cooling bool
	// BlockMessage 非空即拦下本次调用，内容直接作为工具错误回给模型。
	BlockMessage string
}

// Blocked 报告本次调用是否被挡。
func (d Decision) Blocked() bool { return d.BlockMessage != "" }

type planResult struct {
	wait       time.Duration
	coolHost   string
	coolRemain time.Duration
	// bulk 表示有 host 的请求量已经超过桶容量（批量探测/整段扫描）。
	// 这种情况**不阻塞**：把一次 40 URL 的批量探活拆开反而更糟（往返更多、
	// 更容易触发对端频控）。改为「放行 + 记债务」，让紧随其后的调用等。
	bulk bool
}

// Acquire 为即将发出的调用申请额度：
//   - 有 host 处于冷却且剩余时间 > MaxWait → 拦下并说明；
//   - 单请求调用需要等的时间 > MaxWait → 拦下并说明（让模型先干别的，别硬撞）；
//   - 批量调用（请求数 > 桶容量）→ 直接放行，但把令牌扣成负数（债务），
//     后续调用按债务补等；
//   - 其余情况最多等 MaxWait，然后放行。
func (l *Limiter) Acquire(ctx context.Context, hits []Hit) Decision {
	cfg := CurrentThrottleConfig().normalized()
	out := Decision{Hosts: hitNames(hits)}
	if !cfg.Enabled || len(hits) == 0 {
		return out
	}

	for attempt := 0; attempt < 3; attempt++ {
		p := l.plan(hits, cfg)

		if p.coolHost != "" {
			if p.coolRemain > cfg.MaxWait {
				l.noteBlocked()
				out.Cooling = true
				out.BlockMessage = fmt.Sprintf(
					"【POJUN 平台·出口节流】目标主机 %s 正处于限速冷却，还需 %.0f 秒。\n"+
						"这不是目标返回的拦截，是本平台怕对端按源 IP 把你打进限速而暂时压住对它的请求"+
						"（它此前已连续 %d 次超时/000）。\n"+
						"现在先做别的：换其它 host、把已取到的数据落盘整理，或改走代理池换出口；"+
						"%.0f 秒后再回来。**不要**改小 timeout、加并发硬撞——那只会让冷却续期。",
					p.coolHost, p.coolRemain.Seconds(), cfg.FailThreshold, p.coolRemain.Seconds())
				return out
			}
			if p.coolRemain > p.wait {
				p.wait = p.coolRemain
			}
		}

		if p.bulk {
			// 批量：立刻放行，靠债务让后面的调用等（见 consume 的 floor）。
			break
		}
		if p.wait > cfg.MaxWait {
			l.noteBlocked()
			out.BlockMessage = fmt.Sprintf(
				"【POJUN 平台·出口节流】对 %s 的请求已达平台速率上限（%g 请求/秒，突发 %d），"+
					"本次需要等待 %.1f 秒，超过单次可等待上限 %.0f 秒。\n"+
					"这不是目标在拦你，是平台在按 host 控速。\n"+
					"请合并请求（http_probe 一次批量、job_start 后台跑）、降低并发，"+
					"或先推进别的 host；等 %.1f 秒后再发这批请求。",
				hitList(hits, 3), cfg.RPS, cfg.Burst, p.wait.Seconds(), cfg.MaxWait.Seconds(), p.wait.Seconds())
			return out
		}
		if p.wait <= 0 {
			break
		}
		if err := sleepCtx(ctx, p.wait); err != nil {
			out.Waited += p.wait
			return out
		}
		out.Waited += p.wait
	}

	l.consume(hits, cfg)
	if out.Waited > 0 {
		l.noteDelay(out.Waited)
	}
	return out
}

// plan 算「要等多久才有额度」，顺带找出冷却中的 host 与是否属于批量调用。
func (l *Limiter) plan(hits []Hit, cfg Config) planResult {
	now := time.Now()
	var out planResult
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, h := range hits {
		st := l.hostLocked(h.Host)
		if now.Before(st.coolingUntil) {
			if r := st.coolingUntil.Sub(now); r > out.coolRemain {
				out.coolRemain, out.coolHost = r, h.Host
			}
			continue
		}
		st.refill(cfg, now)
		want := float64(hitWeight(h))
		if want > float64(cfg.Burst) {
			out.bulk = true
		}
		if st.tokens < want {
			need := time.Duration((want - st.tokens) / cfg.RPS * float64(time.Second))
			if need > out.wait {
				out.wait = need
			}
		}
	}
	return out
}

// consume 从每个 host 的桶里扣掉本次调用对应的令牌数。
// 允许透支到 -Burst（债务），这样一次批量探活不会把自己卡死，但「批量之后继续
// 连发」会按债务等回去 —— 这正是目标侧限速真正被触发的那种用法。
func (l *Limiter) consume(hits []Hit, cfg Config) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, h := range hits {
		st := l.hostLocked(h.Host)
		st.refill(cfg, now)
		w := float64(hitWeight(h))
		st.tokens -= w
		if floor := -float64(cfg.Burst); st.tokens < floor {
			st.tokens = floor
		}
		st.requests += int64(w)
	}
	l.acquired++
}

// Observe 记录一次调用结果：ok=false 表示传输层失败（超时 / 000）。
// 连续失败达到阈值就让该 host 进入冷却；冷却期内再失败则续期。
func (l *Limiter) Observe(hits []Hit, ok bool) {
	cfg := CurrentThrottleConfig().normalized()
	if !cfg.Enabled || len(hits) == 0 {
		return
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, hit := range hits {
		h := hit.Host
		st := l.hostLocked(h)
		if ok {
			st.consecFail = 0
			continue
		}
		st.consecFail++
		if st.consecFail < cfg.FailThreshold {
			continue
		}
		inCooldown := now.Before(st.coolingUntil)
		st.coolingUntil = now.Add(cfg.Cooldown)
		st.consecFail = 0
		if !inCooldown {
			st.cools++
			log.Printf("[egress] host %s 连续传输层失败（超时/000）达 %d 次，冷却 %s", h, cfg.FailThreshold, cfg.Cooldown)
		}
	}
}

func (l *Limiter) hostLocked(h string) *hostState {
	st := l.hosts[h]
	if st == nil {
		st = &hostState{}
		l.hosts[h] = st
	}
	return st
}

func (l *Limiter) noteBlocked() {
	l.mu.Lock()
	l.blocked++
	l.mu.Unlock()
}

func (l *Limiter) noteDelay(d time.Duration) {
	l.mu.Lock()
	l.delayed++
	l.delaySum += d
	l.mu.Unlock()
}

// Snapshot 给 /api/egress/status 用：当前配置、全局计数、最忙的 20 个 host。
func (l *Limiter) Snapshot() map[string]any {
	cfg := CurrentThrottleConfig().normalized()
	now := time.Now()
	l.mu.Lock()
	rows := make([]map[string]any, 0, len(l.hosts))
	for host, st := range l.hosts {
		cool := 0.0
		if now.Before(st.coolingUntil) {
			cool = st.coolingUntil.Sub(now).Seconds()
		}
		rows = append(rows, map[string]any{
			"host":         host,
			"requests":     st.requests,
			"consec_fail":  st.consecFail,
			"cool_seconds": int(cool + 0.5),
			"cooldowns":    st.cools,
			"tokens":       int(st.tokens*100) / 100,
		})
	}
	global := map[string]any{
		"acquired":      l.acquired,
		"delayed":       l.delayed,
		"blocked":       l.blocked,
		"delay_seconds": l.delaySum.Seconds(),
		"tracked_hosts": len(l.hosts),
		"cooling_now":   countCooling(rows),
	}
	l.mu.Unlock()

	sort.Slice(rows, func(i, j int) bool {
		return rows[i]["requests"].(int64) > rows[j]["requests"].(int64)
	})
	if len(rows) > 20 {
		rows = rows[:20]
	}
	return map[string]any{
		"enabled": cfg.Enabled,
		"config": map[string]any{
			"rps":            cfg.RPS,
			"burst":          cfg.Burst,
			"cooldown_sec":   int(cfg.Cooldown.Seconds()),
			"fail_threshold": cfg.FailThreshold,
			"max_wait_sec":   cfg.MaxWait.Seconds(),
		},
		"global": global,
		"hosts":  rows,
	}
}

func countCooling(rows []map[string]any) int {
	n := 0
	for _, r := range rows {
		if s, ok := r["cool_seconds"].(int); ok && s > 0 {
			n++
		}
	}
	return n
}

// Reset 清空状态（验证/单测用；生产不调用）。
func (l *Limiter) Reset() {
	l.mu.Lock()
	l.hosts = map[string]*hostState{}
	l.acquired, l.delayed, l.blocked, l.delaySum = 0, 0, 0, 0
	l.mu.Unlock()
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func hitWeight(h Hit) int {
	if h.Count <= 0 {
		return 1
	}
	return h.Count
}

func hitNames(hits []Hit) []string {
	out := make([]string, 0, len(hits))
	for _, h := range hits {
		out = append(out, h.Host)
	}
	return out
}

func hitList(hits []Hit, max int) string {
	names := hitNames(hits)
	if len(names) <= max {
		return joinComma(names)
	}
	return joinComma(names[:max]) + fmt.Sprintf(" 等 %d 个", len(names))
}

func joinComma(s []string) string {
	out := ""
	for i, v := range s {
		if i > 0 {
			out += "、"
		}
		out += v
	}
	return out
}
