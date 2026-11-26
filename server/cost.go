package server

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// 成本估算（USD / 1M tokens）。
//
// ## 为什么要能配
//
// 内置表只能近似：各家价格随版本/渠道变动，团队实际拿到的可能是协议价、汇率也不停。
// 硬编码的结果是「看一眼方向可以，但不敢拿去对账」。所以价格拆成三层：
//
//	builtinPriceRows  出厂参考价（公开标价的数量级）
//	settings 覆盖      llm_price_overrides：JSON 数组，同前缀覆盖出厂价
//	缓存价系数         llm_cache_read_ratio / llm_cache_write_ratio
//
// ## 为什么必须算缓存
//
// `llm_usage.input_tokens` 是**不含** cache 的口径（见 db.TokenByIntent 的 SQL：
// SUM(input_tokens+cache_read+cache_write)）。原来只按 input/output 计价 = 完全忽略
// 缓存。而真实会话里 cache_read 常是 input 的几十倍，忽略它会让成本严重失真
// （命中价通常是输入价的 1/10，把它当 0 是低估，当 input 价是高估）。
//
// 所以这里对 cache_read / cache_write 单独计价，系数可配。
type priceRow struct {
	Prefix string `json:"prefix"`
	// In / Out 是每百万 token 的美元单价。
	In  float64 `json:"in"`
	Out float64 `json:"out"`
	// CacheRead / CacheWrite 省略时按全局系数从 In 推导（见 priceBook）。
	CacheRead  *float64 `json:"cache_read,omitempty"`
	CacheWrite *float64 `json:"cache_write,omitempty"`
}

// builtinPriceRows 是出厂参考价，前缀匹配、按声明顺序命中。
// free 放最前，避免 ":free" 模型被当成付费模型定价。
var builtinPriceRows = []priceRow{
	{Prefix: "free", In: 0, Out: 0},
	{Prefix: "claude-opus", In: 15, Out: 75},
	{Prefix: "claude-sonnet", In: 3, Out: 15},
	{Prefix: "claude-haiku", In: 0.8, Out: 4},
	{Prefix: "gpt-4o", In: 2.5, Out: 10},
	{Prefix: "gpt-4.1", In: 2, Out: 8},
	{Prefix: "gpt-5", In: 1.25, Out: 10},
	{Prefix: "o3", In: 2, Out: 8},
	{Prefix: "gemini-2.5-pro", In: 1.25, Out: 10},
	{Prefix: "gemini-2.5-flash", In: 0.3, Out: 2.5},
	{Prefix: "deepseek", In: 0.27, Out: 1.1},
	{Prefix: "glm", In: 0.6, Out: 2},
	{Prefix: "qwen", In: 0.4, Out: 1.2},
	{Prefix: "kimi", In: 0.6, Out: 2.5},
	{Prefix: "nemotron", In: 0, Out: 0},
	{Prefix: "llama", In: 0.2, Out: 0.6},
}

// priceBook 是「出厂价 + 设置覆盖 + 缓存系数 + 结算币种」的快照。
type priceBook struct {
	Rows            []priceRow
	CacheReadRatio  float64
	CacheWriteRatio float64
	Currency        string
	USDCNY          float64
	// Overridden 记录哪些前缀来自 settings（前端提示「这些不是出厂价」）。
	Overridden []string
}

func defaultPriceBook() priceBook {
	return priceBook{
		Rows:            builtinPriceRows,
		CacheReadRatio:  0.1,  // 缓存命中：输入价的 1/10（deepseek/claude 的量级）
		CacheWriteRatio: 1.25, // 缓存写入：输入价的 1.25 倍（anthropic 的定价口径）
		Currency:        "USD",
		USDCNY:          7.2,
	}
}

// lookup 按前缀找价目。settings 覆盖排在前面，因此天然优先。
func (b priceBook) lookup(model string) (priceRow, bool) {
	m := strings.ToLower(model)
	if m == "" {
		return priceRow{}, false
	}
	for _, p := range b.Rows {
		if p.Prefix != "" && strings.Contains(m, strings.ToLower(p.Prefix)) {
			return p, true
		}
	}
	return priceRow{}, false
}

// estimate 估算一次/一段用量。cacheRead/cacheWrite 传 0 时退回纯输入输出计价，
// 与旧行为一致；known=false 表示模型不在价目表里（**不能**静默当免费）。
func (b priceBook) estimate(model string, in, out, cacheRead, cacheWrite int) (usd float64, known bool) {
	row, ok := b.lookup(model)
	if !ok {
		return 0, false
	}
	cacheReadRate := row.In * b.CacheReadRatio
	if row.CacheRead != nil {
		cacheReadRate = *row.CacheRead
	}
	cacheWriteRate := row.In * b.CacheWriteRatio
	if row.CacheWrite != nil {
		cacheWriteRate = *row.CacheWrite
	}
	return (float64(in)*row.In +
		float64(out)*row.Out +
		float64(cacheRead)*cacheReadRate +
		float64(cacheWrite)*cacheWriteRate) / 1e6, true
}

// toLocal 把美元金额换成结算币种；Currency=USD 时原样返回。
func (b priceBook) toLocal(usd float64) float64 {
	if strings.EqualFold(b.Currency, "CNY") {
		return usd * b.USDCNY
	}
	return usd
}

func (b priceBook) currencySymbol() string {
	if strings.EqualFold(b.Currency, "CNY") {
		return "¥"
	}
	return "$"
}

// --- 设置读取（30s 缓存，改完不必重启） ---

var (
	bookMu       sync.RWMutex
	bookCache    priceBook
	bookCachedAt time.Time
	bookLoader   func() priceBook
)

const priceBookTTL = 30 * time.Second

// setPriceBookLoader 由 Manager 装配时注入（读 settings 表）。
func setPriceBookLoader(fn func() priceBook) {
	bookMu.Lock()
	bookLoader = fn
	bookCachedAt = time.Time{}
	bookMu.Unlock()
}

// currentPriceBook 返回当前价目快照。
func currentPriceBook() priceBook {
	bookMu.RLock()
	fn, cached, at := bookLoader, bookCache, bookCachedAt
	bookMu.RUnlock()
	if fn == nil {
		return defaultPriceBook()
	}
	now := time.Now()
	if !at.IsZero() && now.Sub(at) < priceBookTTL {
		return cached
	}
	b := fn()
	bookMu.Lock()
	bookCache, bookCachedAt = b, now
	bookMu.Unlock()
	return b
}

// loadPriceBook 从设置表构造价目快照。任何一项解析失败都保留出厂值——
// 定价解析错误不该让成本页直接 500。
func (m *Manager) loadPriceBook() priceBook {
	b := defaultPriceBook()
	if v, ok, _ := m.pg.GetSetting("llm_price_overrides"); ok && strings.TrimSpace(v) != "" {
		var rows []priceRow
		if err := json.Unmarshal([]byte(v), &rows); err == nil {
			usable := make([]priceRow, 0, len(rows))
			for _, r := range rows {
				if strings.TrimSpace(r.Prefix) == "" || r.In < 0 || r.Out < 0 {
					continue
				}
				usable = append(usable, r)
				b.Overridden = append(b.Overridden, r.Prefix)
			}
			// 覆盖表排在最前：lookup 是「按顺序第一个命中的前缀」。
			b.Rows = append(usable, builtinPriceRows...)
		}
	}
	if f, ok := m.pgFloat("llm_cache_read_ratio"); ok && f >= 0 {
		b.CacheReadRatio = f
	}
	if f, ok := m.pgFloat("llm_cache_write_ratio"); ok && f >= 0 {
		b.CacheWriteRatio = f
	}
	if v, ok, _ := m.pg.GetSetting("llm_price_currency"); ok {
		switch strings.ToUpper(strings.TrimSpace(v)) {
		case "CNY", "RMB":
			b.Currency = "CNY"
		case "USD":
			b.Currency = "USD"
		}
	}
	if f, ok := m.pgFloat("llm_price_usd_cny"); ok && f > 0 {
		b.USDCNY = f
	}
	return b
}

// wirePriceBook 在 Manager 构造时挂上价目来源。
func (m *Manager) wirePriceBook() {
	setPriceBookLoader(m.loadPriceBook)
}

// estimateUSDCost 是「只有输入/输出」的旧接口，保留给按模型粗估的调用方
// （server/task_budget.go 用它在规划阶段估任务预算上限）。
//
// 新代码请用 currentPriceBook().estimate(...)：它能带上 cache_read / cache_write
// 维度，并按 settings 的覆盖价与币种计算，估算更准。
func estimateUSDCost(model string, inTok, outTok int) (usd float64, known bool) {
	return currentPriceBook().estimate(model, inTok, outTok, 0, 0)
}

// --- 视图 ---

// profileCost 是按 profile 聚合的成本视图。
type profileCost struct {
	ProfileName  string  `json:"profile_name"`
	Calls        int     `json:"calls"`
	InputTokens  int     `json:"input_tokens"`
	OutputTokens int     `json:"output_tokens"`
	CacheRead    int     `json:"cache_read_tokens"`
	CacheWrite   int     `json:"cache_write_tokens"`
	CostUSD      float64 `json:"cost_usd"`
	CostLocal    float64 `json:"cost_local"`
}

// modelCost 是按模型拆的成本视图（同一任务可能因为 failover 用多个模型）。
type modelCost struct {
	Model        string  `json:"model"`
	ProfileName  string  `json:"profile_name"`
	Calls        int     `json:"calls"`
	InputTokens  int     `json:"input_tokens"`
	OutputTokens int     `json:"output_tokens"`
	CacheRead    int     `json:"cache_read_tokens"`
	CacheWrite   int     `json:"cache_write_tokens"`
	CostUSD      float64 `json:"cost_usd"`
	CostLocal    float64 `json:"cost_local"`
	Known        bool    `json:"priced"`
}

// pgUsageCost 返回成本估算。
//
//	?task=<id>  该任务（按模型分别定价；failover 换过模型也算得准）
//	无参数      全站：按 profile + 按模型 + 总计
//
// 响应统一带 currency / cost_local / cost_usd / unpriced_models / pricing_note。
// 未知模型的成本按 0 计并原样上报，绝不静默当免费。
func (s *Server) pgUsageCost(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	book := currentPriceBook()
	if pg == nil {
		writeJSON(w, 200, map[string]any{
			"total_cost_usd": 0, "cost_usd": 0, "cost_local": 0,
			"currency": book.Currency, "currency_symbol": book.currencySymbol(),
		})
		return
	}
	note := "按参考价估算（" + book.currencySymbol() + "/百万 token 折算），" +
		"仅用于相对对比与趋势，不承诺账单精度；不含已归档任务的聚合。"
	if len(book.Overridden) > 0 {
		note += " 其中 " + strings.Join(book.Overridden, "、") + " 使用自定义单价（settings.llm_price_overrides）。"
	}

	if task := strings.TrimSpace(r.URL.Query().Get("task")); task != "" {
		rows, err := pg.UsageModelsByTask(task)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		var in, out, cr, cw int
		var calls int
		var costUSD float64
		unpriced := map[string]bool{}
		byModel := make([]modelCost, 0, len(rows))
		for _, row := range rows {
			c, known := book.estimate(row.Model, row.InputTokens, row.OutputTokens, row.CacheReadTokens, row.CacheWriteTokens)
			costUSD += c
			if !known {
				unpriced[row.Model] = true
			}
			in += row.InputTokens
			out += row.OutputTokens
			cr += row.CacheReadTokens
			cw += row.CacheWriteTokens
			calls += row.Calls
			byModel = append(byModel, modelCost{
				Model: row.Model, ProfileName: row.ProfileName, Calls: row.Calls,
				InputTokens: row.InputTokens, OutputTokens: row.OutputTokens,
				CacheRead: row.CacheReadTokens, CacheWrite: row.CacheWriteTokens,
				CostUSD: round4(c), CostLocal: round4(book.toLocal(c)), Known: known,
			})
		}
		sort.Slice(byModel, func(i, j int) bool { return byModel[i].CostLocal > byModel[j].CostLocal })
		writeJSON(w, 200, map[string]any{
			"task": map[string]any{
				"task_id": task, "calls": calls, "input_tokens": in, "output_tokens": out,
				"cache_read_tokens": cr, "cache_write_tokens": cw,
			},
			"cost_usd":        round4(costUSD),
			"cost_local":      round4(book.toLocal(costUSD)),
			"currency":        book.Currency,
			"currency_symbol": book.currencySymbol(),
			"usd_cny":         book.USDCNY,
			"by_model":        byModel,
			"unpriced_models": keysOf(unpriced),
			"pricing_note":    note,
		})
		return
	}

	rows, err := pg.UsageByModel()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	byProfile := map[string]*profileCost{}
	var totalIn, totalOut, totalCR, totalCW, totalCalls int
	var totalCost float64
	unpriced := map[string]bool{}
	byModel := make([]modelCost, 0, len(rows))
	for _, row := range rows {
		c, known := book.estimate(row.Model, row.InputTokens, row.OutputTokens, row.CacheReadTokens, row.CacheWriteTokens)
		if !known {
			unpriced[row.Model] = true
		}
		p := byProfile[row.ProfileName]
		if p == nil {
			p = &profileCost{ProfileName: row.ProfileName}
			byProfile[row.ProfileName] = p
		}
		p.Calls += row.Calls
		p.InputTokens += row.InputTokens
		p.OutputTokens += row.OutputTokens
		p.CacheRead += row.CacheReadTokens
		p.CacheWrite += row.CacheWriteTokens
		p.CostUSD += c
		totalIn += row.InputTokens
		totalOut += row.OutputTokens
		totalCR += row.CacheReadTokens
		totalCW += row.CacheWriteTokens
		totalCalls += row.Calls
		totalCost += c
		byModel = append(byModel, modelCost{
			Model: row.Model, ProfileName: row.ProfileName, Calls: row.Calls,
			InputTokens: row.InputTokens, OutputTokens: row.OutputTokens,
			CacheRead: row.CacheReadTokens, CacheWrite: row.CacheWriteTokens,
			CostUSD: round4(c), CostLocal: round4(book.toLocal(c)), Known: known,
		})
	}
	out := make([]profileCost, 0, len(byProfile))
	for _, p := range byProfile {
		p.CostUSD = round4(p.CostUSD)
		p.CostLocal = round4(book.toLocal(p.CostUSD))
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CostLocal > out[j].CostLocal })
	// 同一模型可能挂在多个 profile 下：合并成一行，否则趋势图会出现重名图例。
	merged := map[string]*modelCost{}
	for _, row := range byModel {
		key := row.Model
		cur := merged[key]
		if cur == nil {
			cp := row
			cp.ProfileName = ""
			merged[key] = &cp
			continue
		}
		cur.Calls += row.Calls
		cur.InputTokens += row.InputTokens
		cur.OutputTokens += row.OutputTokens
		cur.CacheRead += row.CacheRead
		cur.CacheWrite += row.CacheWrite
		cur.CostUSD = round4(cur.CostUSD + row.CostUSD)
		cur.CostLocal = round4(cur.CostLocal + row.CostLocal)
	}
	byModelOut := make([]modelCost, 0, len(merged))
	for _, v := range merged {
		byModelOut = append(byModelOut, *v)
	}
	sort.Slice(byModelOut, func(i, j int) bool { return byModelOut[i].CostLocal > byModelOut[j].CostLocal })

	writeJSON(w, 200, map[string]any{
		"total": map[string]any{
			"calls":              totalCalls,
			"input_tokens":       totalIn,
			"output_tokens":      totalOut,
			"cache_read_tokens":  totalCR,
			"cache_write_tokens": totalCW,
			"cost_usd":           round4(totalCost),
			"cost_local":         round4(book.toLocal(totalCost)),
		},
		// 兼容旧字段名（前端历史版本与外部脚本可能还在读）。
		"total_cost_usd":  round4(totalCost),
		"cost_usd":        round4(totalCost),
		"cost_local":      round4(book.toLocal(totalCost)),
		"currency":        book.Currency,
		"currency_symbol": book.currencySymbol(),
		"usd_cny":         book.USDCNY,
		"by_profile":      out,
		"by_model":        byModelOut,
		"unpriced_models": keysOf(unpriced),
		"pricing_note":    note,
	})
}

func round4(v float64) float64 {
	return float64(int64(v*10000+0.5)) / 10000
}

func keysOf(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
