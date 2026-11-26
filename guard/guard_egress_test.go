package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/langkebo/yctzpj/egress"
)

func withThrottle(t *testing.T, cfg egress.Config) {
	t.Helper()
	egress.SetThrottleProvider(func() egress.Config { return cfg })
	egress.DefaultLimiter().Reset()
	t.Cleanup(func() {
		egress.SetThrottleProvider(nil)
		egress.DefaultLimiter().Reset()
	})
}

// 端到端（hook 层）验证出口节流：PreToolUse 放行 → PostToolUse 看到超时 →
// 该 host 冷却 → 下一次 PreToolUse 被挡，且消息里写明「不是目标拦截」。
func TestEgressThrottleCooling(t *testing.T) {
	withThrottle(t, egress.Config{
		Enabled: true, RPS: 100, Burst: 10,
		Cooldown: 5 * time.Second, FailThreshold: 1, MaxWait: time.Second,
	})
	g := New()
	reg := g.Hooks()
	ctx := context.Background()
	input := json.RawMessage(`{"command":"curl -sS -o /dev/null -w \"%{http_code}\" --max-time 3 http://10.255.255.1/"}`)

	// 1) 首次调用：放行（桶是满的）。
	if blocked, msg, _ := reg.PreToolUse(ctx, "Bash", input); blocked {
		t.Fatalf("首发不该被挡: %s", msg)
	}

	// 2) 工具结果：curl 超时的真实输出形态（worker 常写 `; echo EXIT_CODE=$?`）。
	reg.PostToolUse(ctx, "Bash", input, json.RawMessage(`"STDOUT=[000]\nEXIT_CODE=28\n"`), false)

	// 3) 同一 host 再调：应因冷却被挡。
	blocked, msg, _ := reg.PreToolUse(ctx, "Bash", input)
	if !blocked {
		t.Fatalf("冷却后应被挡，实际放行")
	}
	if !strings.Contains(msg, "冷却") || !strings.Contains(msg, "10.255.255.1") {
		t.Fatalf("挡下消息应说明冷却与 host: %s", msg)
	}
	if !strings.Contains(msg, "不是目标返回的拦截") {
		t.Fatalf("消息必须明确「平台侧」，否则模型会当成目标 WAF: %s", msg)
	}
}

// connect_refused（curl exit 7）是目标给出的合法否定答案，不能触发冷却：
// 否则扫到一个关着的端口就把整站冷却 60 秒。
func TestEgressNoCooldownOnConnectRefused(t *testing.T) {
	withThrottle(t, egress.Config{
		Enabled: true, RPS: 100, Burst: 10,
		Cooldown: 5 * time.Second, FailThreshold: 1, MaxWait: time.Second,
	})
	g := New()
	reg := g.Hooks()
	ctx := context.Background()
	input := json.RawMessage(`{"command":"curl -sS -o /dev/null -w \"%{http_code}\" http://noport.example.com:81/"}`)

	if blocked, msg, _ := reg.PreToolUse(ctx, "Bash", input); blocked {
		t.Fatalf("首发不该被挡: %s", msg)
	}
	// curl -w 在连接被拒时同样输出 000，但退出码是 7（不是超时）。
	reg.PostToolUse(ctx, "Bash", input, json.RawMessage(`"000EXIT=7"`), false)
	if blocked, msg, _ := reg.PreToolUse(ctx, "Bash", input); blocked {
		t.Fatalf("连接被拒不该触发冷却: %s", msg)
	}
}

// 写结论的工具（record_fact）即使正文里有 URL 也不能被节流挡下，
// 否则「目标冷却 → 连结论都写不回去」。
func TestEgressIgnoresNonEgressTools(t *testing.T) {
	withThrottle(t, egress.Config{
		Enabled: true, RPS: 0.01, Burst: 1,
		Cooldown: time.Minute, FailThreshold: 1, MaxWait: 10 * time.Millisecond,
	})
	g := New()
	reg := g.Hooks()
	ctx := context.Background()
	fact := json.RawMessage(`{"summary":"对 http://10.255.255.1/ 的请求超时","detail":"EXIT_CODE=28"}`)
	for i := 0; i < 5; i++ {
		if blocked, msg, _ := reg.PreToolUse(ctx, "record_fact", fact); blocked {
			t.Fatalf("record_fact 不该被出口节流挡: %s", msg)
		}
	}
}
