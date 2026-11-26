package db

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// ErrAssetIntercepted 标记「资产被拦截规则拒绝写入」。调用方可以用 errors.Is 把
// 「被闸门挡住」与「参数不合法」分开上报——混成一句「登记失败」时，用户不知道该
// 改参数还是该改规则。
var ErrAssetIntercepted = errors.New("asset intercepted")

// gateCandidates 把一条待写资产的 (domain, ip, url) 展开成规则匹配用的候选串。
// URL 的 host 会按 IP/域名归类——与 agent 层的 assetInterceptCandidates 保持同一
// 语义，否则「只填 url 的 service/endpoint 资产」会绕过域名规则。
func gateCandidates(domain, ip, rawURL string) (domains, ips, urls []string) {
	add := func(dst *[]string, s string) {
		if s = strings.TrimSpace(s); s != "" {
			*dst = append(*dst, s)
		}
	}
	add(&domains, domain)
	add(&ips, ip)
	add(&urls, rawURL)
	if rawURL != "" {
		if u, err := url.Parse(rawURL); err == nil {
			if h := u.Hostname(); h != "" {
				if net.ParseIP(h) != nil {
					add(&ips, h)
				} else {
					add(&domains, h)
				}
			}
		}
	}
	return domains, ips, urls
}

// gateAssetCandidates 是资产闸门的唯一执行点：所有 Upsert* 在真正写库前都过这里。
//
// 为什么挂在 db 层而不是工具层：创建资产的入口有 6 个（agent 的 insert_assets、
// 任务创建时的 seed、enrich 异步补全、REST POST /api/assets、scope 同步、任务级
// scope→资产），闸门只挂在工具层时其余 5 个全都能绕过去。v0.4.89 实测：资产规则
// 全开的情况下，任务 seed 仍然把 .gov.cn 的 service/root_domain 写进了资产库。
//
// 判定语义与 EvaluateAssetGate 一致：
//  1. 命中任一启用 block 规则（全局 ∪ 任务级 block）→ 拒绝；
//  2. 否则若任务存在启用的 allow 规则且都不命中 → 拒绝（白名单模式）；
//  3. 否则放行。
//
// 读规则失败时**不阻断**写入：闸门自身故障不应该让整条资产流水线停摆，
// 这一点与工具层旧实现（blockRules, _ := ...）保持一致。
func (s *AssetStore) gateAssetCandidates(taskID int64, domains, ips, urls []string) error {
	if s == nil || s.db == nil {
		return nil
	}
	if len(domains) == 0 && len(ips) == 0 && len(urls) == 0 {
		return nil
	}
	blockRules, err := s.db.ListAssetInterceptRules()
	if err != nil {
		return nil
	}
	var allowRules []AssetInterceptRule
	if taskID > 0 {
		if tb, ta, terr := s.TaskInterceptRulesSplit(taskID); terr == nil {
			blockRules = append(blockRules, tb...)
			allowRules = ta
		}
	}
	if len(blockRules) == 0 && !hasEnabledRule(allowRules) {
		return nil
	}
	if d := EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !d.Allowed {
		return fmt.Errorf("%w: %s", ErrAssetIntercepted, d.Reason)
	}
	return nil
}

// gateOne 是 gateAssetCandidates 的单资产便捷包装。
func (s *AssetStore) gateOne(taskID int64, domain, ip, rawURL string) error {
	domains, ips, urls := gateCandidates(domain, ip, rawURL)
	return s.gateAssetCandidates(taskID, domains, ips, urls)
}
