package egress

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func withConfig(t *testing.T, cfg Config) {
	t.Helper()
	SetThrottleProvider(func() Config { return cfg })
	t.Cleanup(func() { SetThrottleProvider(nil) })
}

func TestNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"https://www.weidong.gov.cn/a/b?c=1": "www.weidong.gov.cn",
		"HTTP://Example.COM:8080/x":          "example.com",
		"user:pass@host.example.net/p":       "host.example.net",
		"122.114.10.160":                     "122.114.10.160",
		"122.114.10.160:443":                 "122.114.10.160",
		"www.pdskqyy.cn.":                    "www.pdskqyy.cn",
		"127.0.0.1:7897":                     "",
		"localhost":                          "",
		"[::1]":                              "",
		"":                                   "",
		"probe.sh":                           "",
		"www.weidong.gov.cn${p}":             "www.weidong.gov.cn",
		"www.weidong.gov.cn$u":               "www.weidong.gov.cn",
		"config.json":                        "",
	}
	for in, want := range cases {
		if got := normalizeHost(in); got != want {
			t.Errorf("normalizeHost(%q)=%q want %q", in, got, want)
		}
	}
}

func TestHitsFromText(t *testing.T) {
	// 代理参数不能算成目标（否则等于给出口 IP 限速）；--resolve 里的 host 与
	// Host: 头都要抽出来（打源站/换 Host 打旁站时，host 只出现在这两处）；
	// 文件名不能被当成域名。
	cmd := `curl -k -x http://127.0.0.1:7897 --resolve www.weidong.gov.cn:443:61.53.160.42 ` +
		`-H "Host: credit.weidong.gov.cn" https://61.53.160.42/reports/ -o out.json; ` +
		`bash probe.sh; cat data.jsonl`
	raw, _ := json.Marshal(map[string]string{"command": cmd})
	got := HitsForTool("Bash", raw)
	want := []string{"61.53.160.42", "www.weidong.gov.cn", "credit.weidong.gov.cn"}
	if len(got) != len(want) {
		t.Fatalf("hits=%v want %v", got, want)
	}
	for i := range want {
		if got[i].Host != want[i] {
			t.Fatalf("hits=%v want %v", got, want)
		}
	}
}

func TestHostsForToolGating(t *testing.T) {
	in := json.RawMessage(`{"url":"https://www.pdskqyy.cn/reports/"}`)
	got := HitsForTool("http_request", in)
	if len(got) != 1 || got[0].Host != "www.pdskqyy.cn" || got[0].Count != 1 {
		t.Fatalf("http_request hits=%v", got)
	}
	// 一条命令里重复打同一个 host 要计成多次，否则批量探活会被当成 1 个请求。
	batch := HitsForTool("Bash", json.RawMessage(
		`{"command":"curl -s https://h.example.com/a https://h.example.com/b https://h.example.com/c"}`))
	if len(batch) != 1 || batch[0].Count != 3 {
		t.Fatalf("批量计数错误: %v", batch)
	}
	// 非出网工具（写结论）绝不能因为正文里有 URL 就被节流，否则目标一冷却就写不回结论。
	if got := HitsForTool("record_fact", json.RawMessage(`{"summary":"https://www.pdskqyy.cn/x"}`)); got != nil {
		t.Fatalf("record_fact 不该抽 host，得到 %v", got)
	}
}

func TestAcquireBurstThenDelay(t *testing.T) {
	withConfig(t, Config{Enabled: true, RPS: 20, Burst: 2, Cooldown: time.Minute, FailThreshold: 5, MaxWait: 2 * time.Second})
	l := NewLimiter()
	ctx := context.Background()
	start := time.Now()
	for i := 0; i < 2; i++ {
		if d := l.Acquire(ctx, []Hit{{Host: "a.example.com", Count: 1}}); d.Blocked() || d.Waited != 0 {
			t.Fatalf("burst 内第 %d 次不该等: %+v", i+1, d)
		}
	}
	d := l.Acquire(ctx, []Hit{{Host: "a.example.com", Count: 1}})
	if d.Blocked() {
		t.Fatalf("第 3 次不该被挡: %+v", d)
	}
	// 20 rps → 每次 50ms；第 3 次应等约 50ms。
	if d.Waited <= 0 {
		t.Fatalf("超出 burst 应该等，实际 %+v", d)
	}
	if el := time.Since(start); el < 40*time.Millisecond {
		t.Fatalf("等待没有真的发生，耗时 %s", el)
	}
}

func TestAcquireBlockWhenWaitTooLong(t *testing.T) {
	withConfig(t, Config{Enabled: true, RPS: 0.2, Burst: 1, Cooldown: time.Minute, FailThreshold: 5, MaxWait: 200 * time.Millisecond})
	l := NewLimiter()
	ctx := context.Background()
	if d := l.Acquire(ctx, []Hit{{Host: "b.example.com", Count: 1}}); d.Blocked() {
		t.Fatalf("首发不该挡: %+v", d)
	}
	d := l.Acquire(ctx, []Hit{{Host: "b.example.com", Count: 1}})
	if !d.Blocked() {
		t.Fatalf("需要等 5s 超过 MaxWait，应被挡: %+v", d)
	}
	if d.Cooling {
		t.Fatalf("这次不是冷却挡的: %+v", d)
	}
}

func TestObserveCooldownAndBlock(t *testing.T) {
	withConfig(t, Config{Enabled: true, RPS: 100, Burst: 10, Cooldown: 2 * time.Second, FailThreshold: 3, MaxWait: 200 * time.Millisecond})
	l := NewLimiter()
	hosts := []Hit{{Host: "c.example.com", Count: 1}}
	for i := 0; i < 3; i++ {
		l.Observe(hosts, false)
	}
	// 冷却 2s > MaxWait 200ms → 立刻挡住，且标记 Cooling。
	d := l.Acquire(context.Background(), hosts)
	if !d.Blocked() || !d.Cooling {
		t.Fatalf("进入冷却后应被挡且标记 Cooling: %+v", d)
	}
	// 别的 host 不受影响。
	if d := l.Acquire(context.Background(), []Hit{{Host: "d.example.com", Count: 1}}); d.Blocked() {
		t.Fatalf("其它 host 不该被牵连: %+v", d)
	}
	// 冷却期内再失败应续期，而不是「失败次数归零就解封」。
	l.Observe(hosts, false)
	l.Observe(hosts, false)
	l.Observe(hosts, false)
	if d := l.Acquire(context.Background(), hosts); !d.Blocked() {
		t.Fatalf("冷却期内继续失败应续期: %+v", d)
	}
}

func TestObserveOKResets(t *testing.T) {
	withConfig(t, Config{Enabled: true, RPS: 100, Burst: 10, Cooldown: time.Minute, FailThreshold: 3, MaxWait: 200 * time.Millisecond})
	l := NewLimiter()
	hosts := []Hit{{Host: "e.example.com", Count: 1}}
	l.Observe(hosts, false)
	l.Observe(hosts, false)
	l.Observe(hosts, true) // 成功一次即清零，避免「偶发两次超时就算被限速」
	l.Observe(hosts, false)
	l.Observe(hosts, false)
	if d := l.Acquire(context.Background(), hosts); d.Blocked() {
		t.Fatalf("中间成功过就不该进冷却: %+v", d)
	}
}

func TestDisabledPassesThrough(t *testing.T) {
	withConfig(t, Config{Enabled: false})
	l := NewLimiter()
	for i := 0; i < 50; i++ {
		if d := l.Acquire(context.Background(), []Hit{{Host: "f.example.com", Count: 1}}); d.Blocked() || d.Waited != 0 {
			t.Fatalf("关闭时应完全放行: %+v", d)
		}
		l.Observe([]Hit{{Host: "f.example.com", Count: 1}}, false)
	}
}

func TestSnapshotShape(t *testing.T) {
	withConfig(t, Config{Enabled: true, RPS: 10, Burst: 2, Cooldown: time.Minute, FailThreshold: 2, MaxWait: time.Second})
	l := NewLimiter()
	l.Acquire(context.Background(), []Hit{{Host: "g.example.com", Count: 1}})
	l.Observe([]Hit{{Host: "g.example.com", Count: 1}}, false)
	l.Observe([]Hit{{Host: "g.example.com", Count: 1}}, false)
	s := l.Snapshot()
	if s["enabled"] != true {
		t.Fatalf("snapshot enabled=%v", s["enabled"])
	}
	rows, ok := s["hosts"].([]map[string]any)
	if !ok || len(rows) != 1 {
		t.Fatalf("snapshot hosts=%v", s["hosts"])
	}
	if rows[0]["host"] != "g.example.com" || rows[0]["cool_seconds"].(int) <= 0 {
		t.Fatalf("snapshot row=%v", rows[0])
	}
}

func TestBulkAllowedButLeavesDebt(t *testing.T) {
	// 4 rps / burst 4：一次 40 个 URL 的批量探活不能把自己卡死（那是「合并请求」
	// 的正确做法），但要让紧随其后的单请求调用等回来。
	withConfig(t, Config{Enabled: true, RPS: 4, Burst: 4, Cooldown: time.Minute, FailThreshold: 5, MaxWait: 6 * time.Second})
	l := NewLimiter()
	ctx := context.Background()
	bulk := []Hit{{Host: "h.example.com", Count: 40}}
	start := time.Now()
	if d := l.Acquire(ctx, bulk); d.Blocked() {
		t.Fatalf("批量调用不该被挡: %+v", d)
	}
	if el := time.Since(start); el > 200*time.Millisecond {
		t.Fatalf("批量调用不该被推迟，耗时 %s", el)
	}
	// 债务已被打到 floor(-burst)，下一次单请求要等约 (1+4)/4 ≈ 1.25s
	d := l.Acquire(ctx, []Hit{{Host: "h.example.com", Count: 1}})
	if d.Blocked() {
		t.Fatalf("债务期内的单请求应等待而不是被挡: %+v", d)
	}
	if d.Waited < 800*time.Millisecond {
		t.Fatalf("债务没被偿还，等待只有 %s", d.Waited)
	}
}

// 裸文本里的域名必须落在常见 TLD 上：命令里混着的 Python 属性链
// （json.loads / j.get / sys.path.insert）实测被当成主机建进节流表（任务 108）。
// 而 URL / --resolve / Host: 头里的地址不受这个白名单限制。
func TestBareDomainTLDWhitelist(t *testing.T) {
	raw := json.RawMessage(`{"command":"python3 -c \"import json;d=json.loads(r.text);w.req=j.get('x');sys.path.insert(0,'/tmp')\" && curl http://example.gov.cn/ && curl -H \"Host: internal.corp\" http://10.0.0.9/"}`)
	hits := HitsForTool("Bash", raw)
	got := map[string]int{}
	for _, h := range hits {
		got[h.Host] = h.Count
	}
	for _, bad := range []string{"json.loads", "j.get", "w.req", "sys.path.insert"} {
		if _, ok := got[bad]; ok {
			t.Errorf("属性链 %q 不该被当成主机（当前 hits=%v）", bad, got)
		}
	}
	if _, ok := got["example.gov.cn"]; !ok {
		t.Errorf("URL 里的 example.gov.cn 应该被抽出（当前 hits=%v）", got)
	}
	// Host: 头不受白名单限制（内网 .corp 也要限速）
	if _, ok := got["internal.corp"]; !ok {
		t.Errorf("Host 头里的 internal.corp 应被抽出（当前 hits=%v）", got)
	}

	// 裸写域名：常见 TLD 收，属性链样不收
	if h := hitsForCommand("nmap -sT -Pn example.org"); len(h) != 1 || h[0].Host != "example.org" {
		t.Errorf("裸域名 example.org 应命中，得到 %v", h)
	}
	if h := hitsForCommand("x = obj.field.value"); len(h) != 0 {
		t.Errorf("obj.field.value 不该命中，得到 %v", h)
	}
}

func hitsForCommand(cmd string) []Hit {
	raw, _ := json.Marshal(map[string]string{"command": cmd})
	return HitsForTool("Bash", raw)
}
