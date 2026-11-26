package server

import (
	"math"
	"testing"
)

// 钉住三条定价规则：前缀命中顺序（覆盖表在前、free 最前）、缓存单独计价、
// 未知模型明确回报 known=false（不能静默算 0 让用户以为免费）。
func TestPriceBookEstimate(t *testing.T) {
	book := defaultPriceBook()
	cases := []struct {
		name           string
		model          string
		in, out        int
		cacheR, cacheW int
		wantUSD        float64
		wantKnown      bool
	}{
		{"sonnet 输入", "claude-sonnet-4-6", 1_000_000, 0, 0, 0, 3, true},
		{"opus 输出", "claude-opus-4", 0, 1_000_000, 0, 0, 75, true},
		{"免费模型", "nvidia/nemotron-3-ultra:free", 1_000_000, 1_000_000, 0, 0, 0, true},
		{"GLM", "GLM-4.7-Flash", 1_000_000, 0, 0, 0, 0.6, true},
		{"deepseek 普通输入", "deepseek-v4.1-flash", 1_000_000, 0, 0, 0, 0.27, true},
		// 缓存命中按输入价的 1/10：这条对长会话影响最大（cache_read 常是 input 的几十倍）
		{"deepseek 缓存命中", "deepseek-v4.1-flash", 0, 0, 1_000_000, 0, 0.027, true},
		// 缓存写入按输入价的 1.25 倍
		{"deepseek 缓存写入", "deepseek-v4.1-flash", 0, 0, 0, 1_000_000, 0.3375, true},
		{"未知模型", "some-unknown-model", 1_000_000, 0, 0, 0, 0, false},
		{"空模型名", "", 100, 100, 0, 0, 0, false},
	}
	for _, c := range cases {
		got, known := book.estimate(c.model, c.in, c.out, c.cacheR, c.cacheW)
		if known != c.wantKnown {
			t.Fatalf("%s: known=%v want %v", c.name, known, c.wantKnown)
		}
		if math.Abs(got-c.wantUSD) > 1e-9 {
			t.Fatalf("%s: cost=%v want %v", c.name, got, c.wantUSD)
		}
	}
}

// settings 覆盖必须优先于出厂价（团队协议价 / 渠道折扣）。
func TestPriceBookOverrideWins(t *testing.T) {
	discounted := 0.09
	book := defaultPriceBook()
	book.Rows = append([]priceRow{
		{Prefix: "deepseek-flash", In: 0.1, Out: 0.4, CacheRead: &discounted},
	}, builtinPriceRows...)

	// 命中覆盖项（前缀更具体，排在前）
	if got, known := book.estimate("deepseek-flash", 1_000_000, 0, 0, 0); !known || math.Abs(got-0.1) > 1e-9 {
		t.Fatalf("覆盖价未生效: %v known=%v", got, known)
	}
	// 覆盖项自带 cache_read 单价时用它，而不是全局系数
	if got, _ := book.estimate("deepseek-flash", 0, 0, 1_000_000, 0); math.Abs(got-0.09) > 1e-9 {
		t.Fatalf("覆盖价里的 cache_read 未生效: %v", got)
	}
	// 未覆盖的模型仍走出厂价
	if got, _ := book.estimate("claude-sonnet-4", 1_000_000, 0, 0, 0); math.Abs(got-3) > 1e-9 {
		t.Fatalf("未覆盖模型价格被改坏: %v", got)
	}
}

func TestPriceBookCurrency(t *testing.T) {
	b := defaultPriceBook()
	if got := b.toLocal(2); got != 2 {
		t.Fatalf("USD 下不该换算: %v", got)
	}
	if b.currencySymbol() != "$" {
		t.Fatalf("USD 符号")
	}
	b.Currency = "CNY"
	b.USDCNY = 7.2
	if got := b.toLocal(2); math.Abs(got-14.4) > 1e-9 {
		t.Fatalf("CNY 换算错误: %v", got)
	}
	if b.currencySymbol() != "¥" {
		t.Fatalf("CNY 符号")
	}
}

func TestRound4(t *testing.T) {
	if round4(0.123456) != 0.1235 || round4(0) != 0 || round4(3) != 3 {
		t.Fatal("round4 regression")
	}
}
