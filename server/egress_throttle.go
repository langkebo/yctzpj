package server

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/langkebo/yctzpj/egress"
)

// wireEgressThrottle 把 settings 表里的节流参数接进 egress 包。
//
// 为什么放 settings 而不是新建表：这类参数是「运行期可调的运维旋钮」，与
// intercept_enabled_tools / egress_strict_proxy 同性质，不值得为它单独建表。
// egress 包内部有 30s 配置缓存，改完设置最多半分钟生效，不必重启服务。
//
// 键名与默认值（都可省略）：
//
//	egress_throttle_enabled  1/0      默认 1
//	egress_rps               4        单 host 稳态速率（请求/秒）
//	egress_burst             4        单 host 突发额度
//	egress_cooldown_sec      60       连续传输失败后的冷静期
//	egress_fail_threshold    5        进入冷却所需的连续失败次数
//	egress_max_wait_ms       6000     单次调用最多被推迟多久
func (m *Manager) wireEgressThrottle() {
	egress.SetThrottleProvider(func() egress.Config {
		cfg := egress.DefaultConfig()
		if v, ok, _ := m.pg.GetSetting("egress_throttle_enabled"); ok {
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "0", "false", "off", "no":
				cfg.Enabled = false
			case "1", "true", "on", "yes":
				cfg.Enabled = true
			}
		}
		if f, ok := m.pgFloat("egress_rps"); ok && f > 0 {
			cfg.RPS = f
		}
		if n, ok := m.pgInt("egress_burst"); ok && n > 0 {
			cfg.Burst = int(n)
		}
		if n, ok := m.pgInt("egress_cooldown_sec"); ok && n > 0 {
			cfg.Cooldown = time.Duration(n) * time.Second
		}
		if n, ok := m.pgInt("egress_fail_threshold"); ok && n > 0 {
			cfg.FailThreshold = int(n)
		}
		if n, ok := m.pgInt("egress_max_wait_ms"); ok && n > 0 {
			cfg.MaxWait = time.Duration(n) * time.Millisecond
		}
		return cfg
	})
}

func (m *Manager) pgFloat(key string) (float64, bool) {
	v, ok, _ := m.pg.GetSetting(key)
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	if err != nil {
		return 0, false
	}
	return f, true
}

func (m *Manager) pgInt(key string) (int64, bool) {
	v, ok, _ := m.pg.GetSetting(key)
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// egressStatus 暴露当前节流状态：配置、累计计数、最忙的 20 个 host 与冷却剩余。
// 排查「任务忽然变慢」「某个站被冷却」时先看这里。
func (s *Server) egressStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, egress.DefaultLimiter().Snapshot())
}
