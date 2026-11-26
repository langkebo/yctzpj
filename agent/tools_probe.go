package agent

// http_probe：批量探活领域工具（v0.4.27）。
//
// ## 为什么需要它
//
// 任务 5 实测：Bash 占全部 tool_use 的 57%（6833 次），其中 curl 探活 2750 次、
// python3 胶水 2105 次——worker 逐条手写 curl，每个响应全文进对话（单意图均
// ≈300 万 input）。批量探活是最高频、最模式化的动作，值得一个领域工具：
// 一次调用 → 一条命令 → 每行一个紧凑 JSON（状态码/字节/title/server/类型/跳转/耗时），
// 既把 N 次 Bash 往返压成 1 次，也把响应体从「整页 HTML」压成「一行摘要」。
//
// ## 设计原则（与 auth_request / diff_responses 同款）
//
// **只落脚本 + 组命令，不自己发请求**——流量录制、审批管控、审计全部经由 Bash
// 自动生效，平台自己发请求会绕过整条管控链。
//
// 脚本幂等落盘（runDir/probe.sh），后续调用只传 URL 列表，命令保持最短。
// 不带 --noproxy：运行环境若有录制代理（http(s)_proxy 环境变量），curl 自动走
// 代理，流量照常进流量查看器；没有则直连，与手写 curl -k 行为一致。

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// probeScriptName 是探活脚本在 Agent 工作目录里的文件名。
const probeScriptName = "probe.sh"

const httpProbeScript = `#!/usr/bin/env bash
# probe: 对每个 URL 输出一行紧凑 JSON
#   url/status/bytes/time_ms/title/server/content_type/redirect/curl_exit/curl_error/transport_error
# status=000 表示 curl 没拿到响应（超时/连不上/被限速），**它不是 HTTP 状态码**，
# 不能当作 404 或「端点不存在」。此时看 curl_exit / curl_error / transport_error。
# 可选 --ua <value>：只覆盖 User-Agent，其余行为不变。
ua_args=()
if [ "$1" = "--ua" ] && [ $# -ge 2 ]; then
  ua_args=(-A "$2")
  shift 2
fi
for u in "$@"; do
  f=$(mktemp); h=$(mktemp)
  out=$(curl -sS -k -L --max-time 10 "${ua_args[@]}" -w '%{http_code} %{time_total}' -o "$f" -D "$h" "$u" 2>/dev/null)
  rc=$?
  code=${out%% *}; tt=${out##* }
  bytes=$(wc -c < "$f" | tr -d ' ')
  ms=$(awk -v t="$tt" 'BEGIN{printf "%d", t*1000}')
  python3 - "$u" "${code:-000}" "${bytes:-0}" "${ms:-0}" "$f" "$h" "${rc:-0}" <<'PYEOF'
import sys, json, re
u, code, bs, ms, body, hdr, rc = sys.argv[1:8]
title = srv = ct = loc = ""
try:
    s = open(body, 'rb').read(65536).decode('utf-8', 'replace')
    m = re.search(r'<title[^>]*>(.*?)</title>', s, re.S | re.I)
    if m:
        title = re.sub(r'\s+', ' ', m.group(1)).strip()[:120]
except Exception:
    pass
try:
    for line in open(hdr, encoding='utf-8', errors='replace'):
        k = line.split(':', 1)
        if len(k) == 2:
            key = k[0].strip().lower()
            if key == 'server':
                srv = k[1].strip()[:80]
            elif key == 'content-type':
                ct = k[1].strip()[:80]
            elif key == 'location':
                loc = k[1].strip()[:200]
except Exception:
    pass
ERR = {'6': 'dns', '7': 'connect_refused', '28': 'timeout', '35': 'tls',
       '52': 'empty_reply', '56': 'recv_error', '60': 'cert'}
transport = (code == '000')
err = ERR.get(str(rc), '')
row = {"url": u, "status": code, "bytes": int(bs) if bs.isdigit() else 0,
       "time_ms": int(ms) if ms.isdigit() else 0, "title": title, "server": srv,
       "content_type": ct, "redirect": loc,
       "curl_exit": int(rc) if str(rc).lstrip('-').isdigit() else 0,
       "curl_error": err,
       "transport_error": transport}
if transport:
    row["hint"] = ("status=000 = 请求没完成（" + (err or 'unknown') +
                   "），不是 HTTP 状态码：不能写成 404/端点不存在/WAF 拦截。"
                   "换出口或等平台节流冷却后重测再下结论。")
print(json.dumps(row, ensure_ascii=False))
PYEOF
  rm -f "$f" "$h"
done
`

// ensureProbeScript 幂等落盘探活脚本；失败返回空串（调用方退化为让模型手写）。
func (t *ToolSet) ensureProbeScript() string {
	if strings.TrimSpace(t.runDir) == "" {
		return ""
	}
	// 目录可能还没建（对话的工作区任务从没跑过，tasks/<id>/ 不存在），
	// 先建出来再写；否则 WriteFile 失败会被上层误报成「没有可用的工作目录」。
	if err := os.MkdirAll(t.runDir, 0o755); err != nil {
		return ""
	}
	// 每次覆盖写，不复用既有同名文件：runDir 同时是模型写中间产物的目录，
	// 若模型先创建了同名文件，复用会让工具执行模型的脚本而不是平台脚本。
	p := filepath.Join(t.runDir, probeScriptName)
	if err := os.WriteFile(p, []byte(httpProbeScript), 0o755); err != nil {
		return ""
	}
	return p
}

// httpProbe 批量探活：给 URL 列表，返回一条可直接执行的 Bash 命令。
func (t *ToolSet) httpProbe() actool.CoreTool {
	return readTool(
		"http_probe",
		"批量 HTTP 探活（推荐替代逐条手写 curl）：一次探测一批 URL，每个 URL 输出一行紧凑 JSON"+
			"（status/bytes/time_ms/title/server/content_type/redirect）。\n"+
			"本工具返回一条 run_with_bash 命令，交给 Bash 执行即可（流量录制/审批照常生效）。"+
			"适合：批量确认未测 endpoint 存活、快速指纹（server/title/content_type）、"+
			"对照探测（同一路径多 host）。需要完整响应体做深入分析时仍用 curl 手工取，"+
			"本工具只给概要。",
		obj(map[string]any{
			"urls": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "要探测的 URL 列表（1-40 个，绝对地址）",
			},
			"user_agent": str("自定义 User-Agent（可选；省略则沿用 curl 默认 UA，行为不变。只覆盖 User-Agent 头，不改 Accept/Accept-Language/Accept-Encoding 等其它头；一次注入对整个重定向链生效；仅可打印 ASCII，≤1024 字节）"),
		}, "urls"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URLs      []string `json:"urls"`
				UserAgent string   `json:"user_agent"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			ua, uaErr := normalizeToolUserAgent(a.UserAgent)
			if uaErr != nil {
				return actool.Errorf(uaErr.Error()), nil
			}
			urls := make([]string, 0, len(a.URLs))
			seen := map[string]bool{}
			for _, u := range a.URLs {
				u = strings.TrimSpace(u)
				if u == "" || seen[u] || (!strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://")) {
					continue
				}
				seen[u] = true
				urls = append(urls, u)
				if len(urls) >= 40 {
					break
				}
			}
			if len(urls) == 0 {
				return actool.Errorf("urls 至少要有一个合法的 http(s) 绝对地址"), nil
			}
			script := t.ensureProbeScript()
			if script == "" {
				return actool.Errorf("http_probe 未启用: 本次 run 没有可用的工作目录"), nil
			}
			quoted := make([]string, len(urls))
			for i, u := range urls {
				quoted[i] = quoteShell(u)
			}
			cmd := fmt.Sprintf("bash %s %s", script, strings.Join(quoted, " "))
			if ua != "" {
				cmd = fmt.Sprintf("bash %s --ua %s %s", script, quoteShell(ua), strings.Join(quoted, " "))
			}
			return jsonResult(map[string]any{
				"run_with_bash": cmd,
				"count":         len(urls),
				"note":          "输出每行一个 JSON：url/status/bytes/time_ms/title/server/content_type/redirect。结论照常 record_fact（会自动锚定命中资产）。",
			})
		})
}
