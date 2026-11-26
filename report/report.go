// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/langkebo/yctzpj/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node
	// Goals 是逐条任务目标及其达成状态（红队版 v0.6.31 下放）；nil = 报告省略「目标达成情况」。
	Goals []GoalLine
	// Coverage 是「覆盖与排除」小节（v0.4.100）；nil = 省略。
	Coverage *CoverageSection
}

// CoverageRow is one untested asset-type × dimension gap.
type CoverageRow struct {
	Dimension string
	AssetType string
	Untested  int
	Samples   string
}

// CoverageSection is the report-facing coverage/exclusion summary. It is built
// from agent.CoverageMatrix by the server so the report package stays free of
// agent/db-query imports.
type CoverageSection struct {
	Assets     int
	Tested     int
	InProgress int
	Findings   int
	Rows       []CoverageRow
	Note       string
}

type findingView struct {
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{p.VulnClass, p.Name, p.Severity, p.Summary, p.Evidence.PoC}
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 渗透测试报告 — %s\n\n", nz(in.Title, "未命名任务"))
	fmt.Fprintf(&b, "- **任务目标**：%s\n", nz(in.Goal, "（未指定）"))
	fmt.Fprintf(&b, "- **生成时间**：%s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// summary
	fmt.Fprintf(&b, "## 摘要\n\n")
	fmt.Fprintf(&b, "- 确认发现：**%d** 个\n", len(in.Findings))
	fmt.Fprintf(&b, "- 资产：")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString("、")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	// 目标达成情况（红队版 v0.6.31 下放）：如实呈现「做完了多少」，避免只完成
	// 部分目标却像全部完成。
	if len(in.Goals) > 0 {
		met, total := GoalTally(in.Goals)
		fmt.Fprintf(&b, "## 目标达成情况\n\n")
		fmt.Fprintf(&b, "- 目标总数：**%d**；已证明达成：**%d**", total, met)
		if met < total {
			b.WriteString("（**未全部达成**，任务按「未完成」记录）")
		}
		b.WriteString("\n\n")
		for i, g := range in.Goals {
			mark := "未达成"
			if g.Met() {
				mark = "已达成"
			}
			fmt.Fprintf(&b, "%d. [%s] %s", i+1, mark, g.Text)
			if g.Criteria != "" {
				fmt.Fprintf(&b, "（验收标准：%s）", g.Criteria)
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}

	// coverage / exclusion（v0.4.100）：报告不只讲发现了什么，也讲没测什么、
	// 哪些方向试过但零产出。数据来自覆盖矩阵，与 planner 态势/引擎提醒同源。
	if c := in.Coverage; c != nil {
		fmt.Fprintf(&b, "## 覆盖与排除\n\n")
		fmt.Fprintf(&b, "- 范围内资产：**%d** 个；已触达：**%d** 个；进行中：**%d** 个；确认漏洞：**%d** 个。\n\n", c.Assets, c.Tested, c.InProgress, c.Findings)
		if len(c.Rows) > 0 {
			b.WriteString("| 未测维度 | 资产类型 | 未测数量 | 样本 |\n|---|---|---:|---|\n")
			for _, r := range c.Rows {
				fmt.Fprintf(&b, "| %s | %s | %d | %s |\n", r.Dimension, r.AssetType, r.Untested, r.Samples)
			}
			b.WriteString("\n")
		}
		if c.Note != "" {
			fmt.Fprintf(&b, "> %s\n\n", c.Note)
		}
	}

	// findings
	fmt.Fprintf(&b, "## 发现\n\n")
	if len(in.Findings) == 0 {
		b.WriteString("_本次未确认漏洞。_\n\n")
	} else {
		fs := make([]findingView, 0, len(in.Findings))
		for _, n := range in.Findings {
			fs = append(fs, parseFinding(n))
		}
		sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "未分类")))
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			if f.PoC != "" {
				fmt.Fprintf(&b, "**PoC / 证据：**\n\n```\n%s\n```\n\n", f.PoC)
			}
		}
	}

	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
