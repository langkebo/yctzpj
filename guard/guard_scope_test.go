package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func rawJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// N5：对话绑了授权域后，指向白名单外 host 的调用必须被挡；
// 白名单内的（含子域）放行；ScopeResolver 返回空 = 不限制（任务模式）。
func TestScopeBlocksOutOfRangeHost(t *testing.T) {
	defer func(old func(context.Context) []string) { ScopeResolver = old }(ScopeResolver)

	ScopeResolver = func(context.Context) []string { return []string{"weidong.gov.cn"} }
	reg := New().Hooks()
	ctx := context.Background()

	call := func(cmd string) (bool, string) {
		blocked, msg, _ := reg.PreToolUse(ctx, "Bash", rawJSON(map[string]string{"command": cmd}))
		return blocked, msg
	}

	if blocked, msg := call(`curl -s https://www.weidong.gov.cn/`); blocked {
		t.Fatalf("授权域内（子域）不该被挡: %s", msg)
	}
	if blocked, msg := call(`curl -s https://weidong.gov.cn/`); blocked {
		t.Fatalf("授权域本身不该被挡: %s", msg)
	}

	blocked, msg := call(`curl -s https://credit.pds.gov.cn/js/x.js`)
	if !blocked {
		t.Fatal("第三方域必须被挡（实测曾越界到 credit.pds.gov.cn）")
	}
	if !strings.Contains(msg, "授权范围") || !strings.Contains(msg, "credit.pds.gov.cn") {
		t.Fatalf("拦截信息要说明是范围问题并点出 host: %s", msg)
	}

	// 白名单为空 → 不限制（任务模式走 task_scope，另一套机制）
	ScopeResolver = func(context.Context) []string { return nil }
	if blocked, msg := call(`curl -s https://credit.pds.gov.cn/`); blocked {
		t.Fatalf("未设 scope 时不该拦: %s", msg)
	}
}

// 子域判定要落在标签边界上：evileweidong.gov.cn 不能因为后缀像而放行。
func TestHostAllowedBoundary(t *testing.T) {
	allow := []string{"weidong.gov.cn"}
	cases := map[string]bool{
		"weidong.gov.cn":          true,
		"www.weidong.gov.cn":      true,
		"a.b.weidong.gov.cn":      true,
		"WWW.WEIDONG.GOV.CN":      true,
		"www.weidong.gov.cn.":     true,
		"evileweidong.gov.cn":     false,
		"weidong.gov.cn.evil.com": false,
		"pds.gov.cn":              false,
		"credit.pds.gov.cn":       false,
		"":                        false,
	}
	for host, want := range cases {
		if got := hostAllowed(host, allow); got != want {
			t.Errorf("hostAllowed(%q)=%v 期望 %v", host, got, want)
		}
	}
}
