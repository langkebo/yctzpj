package db

import (
	"errors"
	"reflect"
	"testing"
)

// gateCandidates 是闸门的输入归一：URL 的 host 必须被拆出来并按 IP/域名归类，
// 否则「只填 url 的 service/endpoint 资产」会整条绕过域名规则。
func TestGateCandidates(t *testing.T) {
	cases := []struct {
		name                           string
		domain, ip, url                string
		wantDomains, wantIPs, wantUrls []string
	}{
		{
			name:        "仅域名",
			domain:      "www.example.gov.cn",
			wantDomains: []string{"www.example.gov.cn"},
		},
		{
			name:        "仅 URL（host 应归入域名）",
			url:         "https://api.example.gov/a?b=1",
			wantDomains: []string{"api.example.gov"},
			wantUrls:    []string{"https://api.example.gov/a?b=1"},
		},
		{
			name:     "URL 的 host 是 IP（应归入 IP）",
			url:      "http://198.51.100.9:8080/x",
			wantIPs:  []string{"198.51.100.9"},
			wantUrls: []string{"http://198.51.100.9:8080/x"},
		},
		{
			name:        "带端口的域名 URL",
			url:         "https://www.example.edu:8443/login",
			wantDomains: []string{"www.example.edu"},
			wantUrls:    []string{"https://www.example.edu:8443/login"},
		},
		{
			name:     "IPv6 URL",
			url:      "http://[2001:db8::1]:80/p",
			wantIPs:  []string{"2001:db8::1"},
			wantUrls: []string{"http://[2001:db8::1]:80/p"},
		},
		{
			name:        "域名+IP 同时给",
			domain:      "a.example.com",
			ip:          "10.0.0.1",
			wantDomains: []string{"a.example.com"},
			wantIPs:     []string{"10.0.0.1"},
		},
		{
			name: "全空",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, i, u := gateCandidates(c.domain, c.ip, c.url)
			if !reflect.DeepEqual(d, c.wantDomains) {
				t.Fatalf("domains = %v, want %v", d, c.wantDomains)
			}
			if !reflect.DeepEqual(i, c.wantIPs) {
				t.Fatalf("ips = %v, want %v", i, c.wantIPs)
			}
			if !reflect.DeepEqual(u, c.wantUrls) {
				t.Fatalf("urls = %v, want %v", u, c.wantUrls)
			}
		})
	}
}

// 没有 DB 时闸门必须放行而不是 panic：Upsert 在工具调用的同步路径上，
// 一崩就是整个 agent 进程死掉。
func TestGateAssetCandidatesNilDB(t *testing.T) {
	s := &AssetStore{}
	if err := s.gateAssetCandidates(0, []string{"x.gov"}, nil, nil); err != nil {
		t.Fatalf("nil db 应放行，得到 %v", err)
	}
	if err := s.gateOne(0, "x.gov", "", ""); err != nil {
		t.Fatalf("nil db 应放行（gateOne），得到 %v", err)
	}
}

// 空候选串不应该触发任何查询（也就不该报错）。
func TestGateAssetCandidatesEmpty(t *testing.T) {
	s := &AssetStore{}
	if err := s.gateAssetCandidates(0, nil, nil, nil); err != nil {
		t.Fatalf("空候选应放行，得到 %v", err)
	}
}

// ErrAssetIntercepted 必须能被 errors.Is 识别，且 Reason 文案被完整带出——
// agent 工具层靠 errors.Is 把它还原成「资产 X …，已禁止插入」。
func TestErrAssetInterceptedIs(t *testing.T) {
	err := errors.Join(errors.New("wrap"), ErrAssetIntercepted)
	if !errors.Is(err, ErrAssetIntercepted) {
		t.Fatal("errors.Is 应命中 ErrAssetIntercepted")
	}
}
