package db

import (
	"database/sql"
	"encoding/json"
	"regexp"
	"strings"
)

// 软去重（soft duplicate）阈值。
//
// 强键（root_cause_key / CVE / endpoint+param / legacy 指纹）命中时走原有合并逻辑；
// 但真实上报里最常见的重复是「同一根因换了措辞」——例如：
//
//	58 / 61  「nginx 将 ASPX 当静态文件下发导致未编译源码泄露 (hotSearch.aspx)」
//	          「源站/CND 将 ASPX 未编译源码当静态文件下发（/sitefiles/Api/search.aspx 及 hotSearch.aspx）」
//	57/59/60 「ASP.NET customErrors=Off 详细错误页对外泄露堆栈/物理路径/框架版本」
//	          「ASP.NET 详细错误页泄露服务器物理路径与异常堆栈（UEditor 控制器）」
//	          「ASP.NET 详细错误页泄露服务器物理路径与框架内部信息（customErrors 未开启，CWE-209）」
//
// 这些名称各不相同，而 FindingFingerprint 把名称算进指纹 → 每次都是新指纹、新行。
// 结果页面出现三条同一问题、severity 还互相矛盾（medium / low / low）。
const (
	// softDupNameThreshold 是「没有共同的攻击面标识」时的名称相似度门槛。
	softDupNameThreshold = 0.55
	// softDupNameThresholdWithSurface 是「共享同一个文件/端点标识」时的放宽门槛。
	// 实测：57/59/60 三条同根因记录的名称 Jaccard 只有 0.30~0.32（措辞差异大），
	// 但它们都提到 controller.ashx —— 攻击面相同，名称门槛就该放宽。
	softDupNameThresholdWithSurface = 0.25
	// softDupCandidateLimit 每次最多比对多少条同任务历史记录（新的优先）。
	softDupCandidateLimit = 200
)

// findingNameBigrams 把名称切成字符二元组集合。中文没有空格分词，按 rune 切二元组
// 比按 token 切稳：措辞改动一两个词时仍能保持较高 Jaccard。
func findingNameBigrams(name string) map[string]bool {
	r := []rune(normalizeFindingName(name))
	out := make(map[string]bool, len(r))
	if len(r) == 1 {
		out[string(r)] = true
		return out
	}
	for i := 0; i+1 < len(r); i++ {
		out[string(r[i:i+2])] = true
	}
	return out
}

// findingNameSimilarity 返回两个名称的字符二元组 Jaccard 相似度（0~1）。
func findingNameSimilarity(a, b string) float64 {
	ba, bb := findingNameBigrams(a), findingNameBigrams(b)
	if len(ba) == 0 || len(bb) == 0 {
		return 0
	}
	inter := 0
	for k := range ba {
		if bb[k] {
			inter++
		}
	}
	union := len(ba) + len(bb) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

// findSoftMergeTargetTx 在强键与旧指纹都没命中时，找一条「同类别 + 资产/定位键相容 + 名称高度相似」
// 的已有记录作为合并目标。找不到返回 0。
//
// 只在**同一任务内**做：跨任务合并会把另一份报告里的问题藏起来，而每个任务的报告都应当自洽
// （跨任务重复已有单独的推送抑制，见 RecordFindingTx 里的 CrossTaskNotifyDedup）。
func findSoftMergeTargetTx(tx *sql.Tx, in RecordFindingInput, keys []FindingKey) (int64, error) {
	if in.TaskID <= 0 || strings.TrimSpace(in.Name) == "" {
		return 0, nil
	}
	needClass := normalizeFindingName(in.VulnClass)
	if needClass == "" {
		return 0, nil
	}
	wantLoc := findingLocatorKeyOf(keys)
	wantSurface := findingSurfaceTokens(in.Name + " " + in.Summary + " " + in.Evidence)
	wantAssets := map[int64]bool{}
	for _, a := range in.AssetIDs {
		wantAssets[a] = true
	}

	rows, err := tx.Query(`SELECT id, COALESCE(name,''), COALESCE(vulnclass,''), COALESCE(asset_ids,'[]'),
		COALESCE(summary,''), COALESCE(root_cause_key,'')
		FROM findings
		WHERE task_id=$1 AND status IN ('pending','in_progress','confirmed') AND merged_into_id IS NULL
		ORDER BY id DESC LIMIT $2`, in.TaskID, softDupCandidateLimit)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	var (
		bestID    int64
		bestScore float64
	)
	for rows.Next() {
		var (
			id            int64
			name, class   string
			assetJSON     string
			summary       string
			rootCause     string
		)
		if err := rows.Scan(&id, &name, &class, &assetJSON, &summary, &rootCause); err != nil {
			return 0, err
		}
		if normalizeFindingName(class) != needClass {
			continue
		}
		// 资产相容：两边都有资产时必须至少有一个交集；任一边为空则不强求
		// （上报时常常只有一边带了 asset_ids）。
		var ids []int64
		_ = json.Unmarshal([]byte(assetJSON), &ids)
		if len(ids) > 0 && len(wantAssets) > 0 {
			hit := false
			for _, a := range ids {
				if wantAssets[a] {
					hit = true
					break
				}
			}
			if !hit {
				continue
			}
		}
		// root_cause_key 相同是强证据，直接认为同一根因。
		if rc := normalizeRootCauseKey(in.RootCauseKey); rc != "" && rc == rootCause {
			return id, nil
		}

		score := findingNameSimilarity(in.Name, name)
		if score < softDupNameThresholdWithSurface {
			continue
		}
		// 定位键不同 = 不同攻击面（login.aspx vs search.aspx），即便措辞相似也不能并。
		candLoc := findingLocatorKeyOf(FindingDedupKeys(RecordFindingInput{
			VulnClass: class, Name: name, Summary: summary, RootCauseKey: rootCause,
		}, ""))
		if wantLoc != "" && candLoc != "" && wantLoc != candLoc {
			continue
		}
		// 名称相似度不足以单独下结论时，还要有「同资产」或「同攻击面标识」佐证。
		if score < softDupNameThreshold {
			assetHit := false
			if len(ids) > 0 && len(wantAssets) > 0 {
				for _, a := range ids {
					if wantAssets[a] {
						assetHit = true
						break
					}
				}
			}
			if !assetHit && !surfacesIntersect(wantSurface, findingSurfaceTokens(name+" "+summary)) {
				continue
			}
		}
		if score > bestScore {
			bestID, bestScore = id, score
		}
	}
	return bestID, rows.Err()
}

// findingLocatorKeyOf 从去重键里挑出「定位键」（endpoint / CVE / param），用于判断攻击面是否同一处。
func findingLocatorKeyOf(keys []FindingKey) string {
	for _, k := range keys {
		switch k.Kind {
		case FindingKeyEndpoint, FindingKeyCVE, FindingKeyParam:
			return k.Key
		}
	}
	return ""
}

// findingAssetFileRe 命中「可执行/脚本文件」与常见敏感文件，作为攻击面标识。
var findingAssetFileRe = regexp.MustCompile(`(?i)[a-z0-9_\-]{2,}\.[a-z]{2,5}\b`)

// findingSurfaceTokens 从名称/摘要/证据里抽取「攻击面标识」：脚本/文件名字（controller.ashx、
// hotSearch.aspx、web.config …）与长度 ≥3 的 URL 路径段。两条记录只要有交集，就说明它们
// 指向同一处表面——这时名称措辞差异再大也值得合并。
func findingSurfaceTokens(text string) map[string]bool {
	out := map[string]bool{}
	for _, m := range findingAssetFileRe.FindAllString(text, -1) {
		low := strings.ToLower(m)
		// 过滤纯版本号/通用词，避免 .net、4.0 之类造成假交集
		if strings.HasPrefix(low, "asp.net") || low == "" {
			continue
		}
		out[low] = true
	}
	for _, m := range findingPathRe.FindAllString(text, -1) {
		for _, seg := range strings.Split(m, "/") {
			if len(seg) >= 3 && seg != "html" && seg != "index" {
				out["/"+strings.ToLower(seg)] = true
			}
		}
	}
	return out
}

// surfacesIntersect 判断两个标识集合是否有交集。
func surfacesIntersect(a, b map[string]bool) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	small, large := a, b
	if len(b) < len(a) {
		small, large = b, a
	}
	for k := range small {
		if large[k] {
			return true
		}
	}
	return false
}
