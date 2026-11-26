package egress

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

// maxHostsPerCall 是一次调用里最多跟踪多少个 host。批量扫描（http_probe 40 个
// URL、nmap 整个 /24）不该把状态表刷爆；前 12 个不同 host 已经覆盖「同一站点
// 多路径」这种真正会撞限速的场景。
const maxHostsPerCall = 12

var (
	// reURL 抓 http(s) 绝对地址里的 authority（到 / ? # 或引号/空白为止）。
	reURL = regexp.MustCompile(`(?i)https?://([^/?#\s'"()<>|;,\\]+)`)
	// reResolveHost 抓 curl --resolve host:port:ip 里的 host —— 打源站绕 CDN 时
	// 这是唯一出现的真实目标（URL 里写的是 IP 或域名，用 --resolve 才指向源站）。
	reResolveHost = regexp.MustCompile(`(?i)--resolve[=\s]+\[?([a-z0-9._:-]+?)\]?:\d+:`)
	// reHostHeader 抓手工加的 Host: 头（换 Host 打旁站/默认虚拟主机的常用手法）。
	reHostHeader = regexp.MustCompile(`(?i)\bhost:\s*([a-z0-9._-]+)`)
	// reProxyArg 抓 -x / --proxy / -proxy 后面的代理地址：代理不是目标，
	// 把它算进节流等于「给出口 IP 限速」，语义完全错。
	reProxyArg = regexp.MustCompile(`(?i)(?:^|\s)(?:-x|--proxy|-proxy)[=\s]+\S+`)
	reIPv4     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reDomain   = regexp.MustCompile(`\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b`)
)

// egressTools 是会真的对目标发请求的工具。只有它们的入参需要抽 host：
// record_fact / report_finding 的正文里出现 URL 不代表要发请求，若也拿去节流，
// 就会出现「目标在冷却 → 连结论都写不回去」的荒谬行为。
var egressTools = map[string]bool{
	"Bash":            true,
	"shell_open":      true,
	"shell_send":      true,
	"http_request":    true,
	"session_request": true,
	"session_login":   true,
	"run_script":      true,
	"poc_scaffold":    true,
}

// urlFields 的入参里 host 出现在结构化字段中，不需要（也不该）扫命令文本。
var urlFields = map[string]bool{
	"url": true, "login_url": true, "target": true, "base_url": true,
	"endpoint": true, "uri": true,
}

// nonHostTLD 是命令行里最常见的「看着像域名、其实是文件名」的后缀。
// 不做这层过滤，probe.sh / data.json / shell.php 都会被当成 host 建状态，
// 状态表里全是垃圾，真正该限速的域名反而被挤出 12 个名额。
var nonHostTLD = map[string]bool{
	"sh": true, "bash": true, "py": true, "js": true, "mjs": true, "ts": true,
	"json": true, "jsonl": true, "txt": true, "log": true, "csv": true, "tsv": true,
	"html": true, "htm": true, "xml": true, "yml": true, "yaml": true, "toml": true,
	"ini": true, "conf": true, "cfg": true, "md": true, "rst": true,
	"php": true, "aspx": true, "asp": true, "jsp": true, "do": true, "action": true,
	"go": true, "rs": true, "java": true, "c": true, "h": true, "cpp": true,
	"zip": true, "gz": true, "tgz": true, "tar": true, "rar": true, "7z": true,
	"png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true, "webp": true,
	"css": true, "map": true, "pem": true, "key": true, "crt": true, "cer": true,
	"bak": true, "tmp": true, "swp": true, "out": true, "err": true, "pid": true,
	"so": true, "dll": true, "exe": true, "bin": true, "db": true, "sql": true,
	"doc": true, "docx": true, "xls": true, "xlsx": true, "pdf": true, "ppt": true,
	"pptx": true, "env": true, "lock": true, "sum": true, "mod": true,
	// systemd 单元后缀：`systemctl status yctzpj.service` 里的 yctzpj.service 不是主机，
	// 实测被打进 host 表（task 103 复查时看到的假条目），会白白占名额。
	"service": true, "timer": true, "socket": true, "target": true, "mount": true,
	"path": true, "slice": true, "scope": true, "device": true, "swap": true,
	"automount": true,
}

// HitsForTool 从一次工具调用的入参里抽出「本次会打到的目标 host + 次数」。
// 非出网工具返回 nil。
//
// 计数是**字面量**：命令里出现几次 URL/域名就记几次。`for i in $(seq 1 20); do
// curl ...; done` 这种把请求数藏在循环里的写法只算 1 次 —— 平台不做 shell 求值，
// 所以这一层是「估算」。真正的兜底是 Observe + 冷却：真被对端限速时，
// 超时/000 会把该 host 打进冷却，效果比计数更硬。
func HitsForTool(tool string, input json.RawMessage) []Hit {
	if !egressTools[tool] || len(input) == 0 {
		return nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(input, &fields); err != nil {
		return nil
	}

	// 固定顺序遍历：同样的命令每次得到同样的 host 列表（限量时才可复现）。
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	ordered := make([]string, 0, len(keys))
	for _, pref := range []string{"command", "cmd", "text", "script", "code", "url", "login_url", "urls"} {
		for _, k := range keys {
			if strings.EqualFold(k, pref) {
				ordered = append(ordered, k)
			}
		}
	}
	for _, k := range keys {
		dup := false
		for _, o := range ordered {
			if o == k {
				dup = true
				break
			}
		}
		if !dup {
			ordered = append(ordered, k)
		}
	}

	acc := newHitAccumulator(maxHostsPerCall)
	for _, k := range ordered {
		var s string
		if err := json.Unmarshal(fields[k], &s); err == nil {
			if urlFields[strings.ToLower(k)] {
				acc.add(s, 1)
				continue
			}
			acc.addText(s)
			if acc.full() {
				return acc.hits()
			}
			continue
		}
		var arr []string
		if err := json.Unmarshal(fields[k], &arr); err == nil {
			for _, it := range arr {
				acc.add(it, 1)
				if acc.full() {
					return acc.hits()
				}
			}
		}
	}
	return acc.hits()
}

// HostsForTool 只要 host 名（审计/日志用），不关心次数。
func HostsForTool(tool string, input json.RawMessage) []string {
	return hitNames(HitsForTool(tool, input))
}

type hitAccumulator struct {
	order []string
	count map[string]int
	max   int
}

func newHitAccumulator(max int) *hitAccumulator {
	return &hitAccumulator{count: map[string]int{}, max: max}
}

func (a *hitAccumulator) full() bool { return len(a.order) >= a.max }

func (a *hitAccumulator) add(raw string, n int) {
	h := normalizeHost(raw)
	if h == "" {
		return
	}
	if _, ok := a.count[h]; !ok {
		if a.full() {
			return
		}
		a.order = append(a.order, h)
	}
	a.count[h] += n
}

func (a *hitAccumulator) addText(text string) {
	if len(text) < 4 {
		return
	}
	low := strings.ToLower(text)
	// 先剔除代理参数：`-x http://127.0.0.1:7897` 的地址是出口，不是目标。
	low = reProxyArg.ReplaceAllString(low, " ")

	// 计数模型：一个 URL = 一次请求。其余出现形式（--resolve 的目标、Host 头、
	// nmap/ping 里裸写的 host）只有在「该 host 没从 URL 里计过数」时才补 1 ——
	// 否则同一个 host 会被 URL 正则和域名正则各算一遍，请求量翻倍。
	fromURL := map[string]int{}
	for _, m := range reURL.FindAllStringSubmatch(low, -1) {
		h := normalizeHost(m[1])
		if h == "" {
			continue
		}
		fromURL[h]++
	}

	aux := map[string]bool{}
	for _, m := range reResolveHost.FindAllStringSubmatch(low, -1) {
		if h := normalizeHost(m[1]); h != "" {
			aux[h] = true
		}
	}
	for _, m := range reHostHeader.FindAllStringSubmatch(low, -1) {
		if h := normalizeHost(m[1]); h != "" {
			aux[h] = true
		}
	}
	for _, m := range reIPv4.FindAllString(low, -1) {
		if h := normalizeHost(m); h != "" {
			aux[h] = true
		}
	}
	for _, m := range reDomain.FindAllString(low, -1) {
		h := normalizeHost(m)
		// 裸文本里的域名走白名单；否则 json.loads / sys.path.insert 这类属性链
		// 会被当成主机，节流表里全是假条目（实测任务 108）。
		if h != "" && looksLikeBareDomain(h) {
			aux[h] = true
		}
	}

	for h, n := range fromURL {
		a.add(h, n)
	}
	for h := range aux {
		if _, ok := fromURL[h]; ok {
			continue
		}
		a.add(h, 1)
	}
}

func (a *hitAccumulator) hits() []Hit {
	out := make([]Hit, 0, len(a.order))
	for _, h := range a.order {
		out = append(out, Hit{Host: h, Count: a.count[h]})
	}
	return out
}

// normalizeHost 把 authority / URL / host:port 归一成裸 host。
// 跳过回环与通配地址：它们要么是本地代理，要么没有「对端限速」这回事。
func normalizeHost(raw string) string {
	h := strings.TrimSpace(strings.ToLower(raw))
	if h == "" {
		return ""
	}
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndex(h, "@"); i >= 0 { // user:pass@host
		h = h[i+1:]
	}
	// 截断 shell 变量展开：实测任务 111 里 `"https://${host}${p}"` 被抽成
	// www.weidong.gov.cn${p} / ...$u，在节流表里建出一堆假主机。
	if i := strings.IndexAny(h, "$`{"); i > 0 {
		h = h[:i]
	}
	h = strings.Trim(h, "\"'`,;()<>[]")
	// 去端口：只在「不是 IPv6」时切最后一个冒号。
	if c := strings.Count(h, ":"); c == 1 {
		if i := strings.LastIndex(h, ":"); i > 0 && allDigits(h[i+1:]) {
			h = h[:i]
		}
	}
	h = strings.TrimSuffix(h, ".")
	switch {
	case h == "", h == "localhost", h == "::1", h == "0.0.0.0":
		return ""
	case strings.HasPrefix(h, "127."):
		return ""
	}
	// 域名形态要先过「不是文件名」这一关；IP 直接收。
	if !reIPv4.MatchString(h) && strings.Contains(h, ".") {
		tld := h[strings.LastIndex(h, ".")+1:]
		if nonHostTLD[tld] {
			return ""
		}
		if !reDomain.MatchString(h) {
			return ""
		}
	}
	return h
}

// commonTLD 是「裸文本里出现时值得当成主机」的顶级域白名单。
//
// 为什么需要它：命令里常混着代码片段与属性链（`response.json.loads(...)`、
// `j.get(...)`、`sys.path.insert`）。域名正则会把它们整段吃下来，TLD 变成
// loads / get / insert / req，于是在节流表里建出一堆假 host（实测任务 108）。
// 黑名单挡不住这类，因为后缀无穷；白名单能把误报压到接近零。
//
// URL / --resolve / Host: 头里出现的 host **不走这里** —— 那些是明确的地址，
// 有非白名单 TLD（企业内网 .local/.corp、新顶级域）也照样要限速。
var commonTLD = map[string]bool{
	"com": true, "net": true, "org": true, "cn": true, "gov": true, "edu": true,
	"io": true, "co": true, "cc": true, "me": true, "tv": true, "info": true,
	"biz": true, "name": true, "pro": true, "asia": true, "mobi": true,
	"xyz": true, "top": true, "site": true, "online": true, "shop": true,
	"app": true, "dev": true, "cloud": true, "tech": true, "vip": true,
	"work": true, "link": true, "live": true, "fun": true, "icu": true,
	"space": true, "store": true, "art": true, "blog": true, "wiki": true,
	"uk": true, "jp": true, "kr": true, "hk": true, "tw": true, "sg": true,
	"au": true, "nz": true, "de": true, "fr": true, "ru": true, "br": true,
	"in": true, "us": true, "ca": true, "eu": true, "int": true, "mil": true,
	"nl": true, "it": true, "es": true, "se": true, "no": true, "fi": true,
	"ch": true, "at": true, "be": true, "dk": true, "pl": true, "tr": true,
	"ua": true, "ir": true, "vn": true, "th": true, "my": true, "id": true,
	"ph": true, "pk": true, "sa": true, "ae": true, "il": true, "mx": true,
	"ar": true, "cl": true, "za": true, "eg": true, "ng": true, "ke": true,
	"local": true, "internal": true, "lan": true, "corp": true, "home": true,
}

// looksLikeBareDomain 判断「从裸文本里抓到的这个串，像不像一个真域名」。
// 只看 TLD 是否常见；IP 由调用方另走分支。
func looksLikeBareDomain(host string) bool {
	i := strings.LastIndex(host, ".")
	if i <= 0 || i == len(host)-1 {
		return false
	}
	return commonTLD[host[i+1:]]
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
