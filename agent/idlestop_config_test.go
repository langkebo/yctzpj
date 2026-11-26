package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// setTuning 安装一份测试用 idle-stop 配置，测试结束恢复默认。
func setTuning(t *testing.T, cfg IdleStopConfig) {
	t.Helper()
	SetIdleStopConfigProvider(func() IdleStopConfig { return cfg })
	t.Cleanup(func() { SetIdleStopConfigProvider(nil) })
}

// 长扫描场景：作业在跑时，轮询**不算空转轮**。
//
// 这条是实测任务 108/109 的回归。旧做法是「阈值 ×4 / ×6」，但 4 分钟 ffuf
// 扫描里正常轮询就撞到 18 轮上限，作业仍在跑却被提示 —— 根子是把「等 I/O」
// 当成了「没产出」。现在忙碌期不计入空转轮，只记 busyRounds，有硬上限兜底。
func TestIdleStopBusySkipsIdleRounds(t *testing.T) {
	cfg := DefaultIdleStopConfig()
	setTuning(t, cfg)
	fw := &fakeWrites{}
	s := newIdleStopper(fw.get)
	s.busy = func() bool { return true } // 作业在跑
	ageStopper(s, time.Hour)

	// 连续 20 轮轮询：一直忙碌，不该要求收场（20 < busyCeiling）
	for i := 0; i < 20; i++ {
		if p, _ := s.check(); p {
			t.Fatalf("作业在跑时第 %d 轮就要求收场（应豁免）", i+1)
		}
	}
	if s.rounds != 0 {
		t.Fatalf("忙碌期不该推进空转轮，实际 rounds=%d", s.rounds)
	}
	if s.busySkipped != 20 {
		t.Fatalf("busySkipped 应记 20，实际 %d", s.busySkipped)
	}

	// 作业结束 → 不加宽限（探针直接返回 false）→ 立刻按正常阈值走
	s.busy = func() bool { return false }
	s.busyRounds = 0
	for i := 0; i < cfg.Rounds-1; i++ {
		if p, _ := s.check(); p {
			t.Fatalf("作业结束后第 %d 轮不该收场（阈值 %d）", i+1, cfg.Rounds)
		}
	}
	if p, _ := s.check(); !p {
		t.Fatalf("作业结束后连续 %d 轮零写回应收场", cfg.Rounds)
	}
}

// 豁免必须有上界：真挂着一个永不结束的作业打转，也要能收。
func TestIdleStopBusyCeilingStopsSpinning(t *testing.T) {
	cfg := DefaultIdleStopConfig()
	setTuning(t, cfg)
	fw := &fakeWrites{}
	s := newIdleStopper(fw.get)
	s.busy = func() bool { return true }
	ageStopper(s, time.Hour)

	ceiling := busyCeiling(cfg)
	fired := false
	for i := 0; i < ceiling+cfg.Rounds+2; i++ {
		if p, _ := s.check(); p {
			fired = true
			break
		}
	}
	if !fired {
		t.Fatalf("越过上限 %d 轮后仍不收场，豁免变成无限了", ceiling)
	}
}

// 作业**开始前**攒下的轮数，在作业期间必须一并暂时失效。
//
// 实测任务 110：侦察阶段攒了 4 轮，作业一起来、起跑宽限一过就按旧轮数提示，
// 明明正在等扫描。这是 peek()（PreToolUse 主路径）漏加豁免导致的。
func TestIdleStopBusySuppressesPreJobRounds(t *testing.T) {
	cfg := DefaultIdleStopConfig()
	setTuning(t, cfg)
	fw := &fakeWrites{}
	s := newIdleStopper(fw.get)
	ageStopper(s, time.Hour) // 越过起跑宽限

	// 作业前：攒到阈值
	for i := 0; i < cfg.Rounds; i++ {
		s.advanceTool(cfg)
	}
	if r, _ := s.peek(); !r {
		t.Fatal("前置条件：作业前应已到提示阈值")
	}

	// 作业起来 → 连旧轮数也豁免
	s.busy = func() bool { return true }
	for i := 0; i < 10; i++ {
		if r, _ := s.peek(); r {
			t.Fatalf("作业期间第 %d 次 peek 仍要收场（旧轮数没被豁免）", i+1)
		}
		s.advanceTool(cfg)
	}
	if s.rounds != cfg.Rounds {
		t.Fatalf("作业期间不该继续推进空转轮，实际 rounds=%d", s.rounds)
	}

	// 作业结束 → 旧轮数恢复生效
	s.busy = func() bool { return false }
	if r, _ := s.peek(); !r {
		t.Fatal("作业结束后应恢复按旧轮数提示")
	}
}

// jobBusy：作业在跑 → true；作业刚结束（rc/log 刚写）→ 宽限期内仍 true；
// 超出宽限 → false。第二个条件是实测任务 108 的修复：作业一结束阈值立刻收紧，
// worker 正要收结果就被连拦 5 次。
func TestJobBusyUsesRecentActivity(t *testing.T) {
	cfg := DefaultIdleStopConfig()
	setTuning(t, cfg)
	root := t.TempDir()
	runDir := filepath.Join(root, "tasks", "11", "i1")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ts := &ToolSet{}
	ts.SetRunDir(runDir)
	dir := ts.jobsDir()
	if dir == "" {
		t.Fatal("jobsDir 为空")
	}
	// 没有作业 → 不忙
	if jobBusy(ts) {
		t.Fatal("没有作业文件时不该判忙")
	}
	// 作业刚结束，rc 刚写入 → 宽限期内判忙
	rc := filepath.Join(dir, "scan.rc")
	if err := os.WriteFile(rc, []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !jobBusy(ts) {
		t.Fatal("作业刚结束应判忙（宽限期）")
	}
	// 时间推到宽限之外 → 不忙
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(rc, old, old); err != nil {
		t.Fatal(err)
	}
	if jobBusy(ts) {
		t.Fatal("宽限期外不该判忙")
	}
	// within<=0 视为关闭
	if ts.RecentJobActivity(0) {
		t.Fatal("within=0 应返回 false")
	}
}

// 阈值可配：把 rounds 调到 1，第 1 轮就该提示。
func TestIdleStopConfigurableRounds(t *testing.T) {
	cfg := DefaultIdleStopConfig()
	cfg.Rounds = 1
	cfg.PreventRounds = 2
	setTuning(t, cfg)

	fw := &fakeWrites{}
	s := newIdleStopper(fw.get)
	ageStopper(s, time.Hour)
	if p, _ := s.check(); !p {
		t.Fatalf("idle_stop_rounds=1 时第 1 轮就该收场")
	}
}

// 总开关关闭 → 永不收场（只留墙钟预算兜底）。
func TestIdleStopDisabledNeverFires(t *testing.T) {
	cfg := DefaultIdleStopConfig()
	cfg.Enabled = false
	setTuning(t, cfg)

	fw := &fakeWrites{}
	s := newIdleStopper(fw.get)
	ageStopper(s, time.Hour)
	for i := 0; i < 50; i++ {
		if p, _ := s.check(); p {
			t.Fatalf("关闭后第 %d 轮仍要求收场", i+1)
		}
	}
	if p, _ := s.peek(); p {
		t.Fatalf("关闭后 peek 也不该要求收场")
	}
}

// 非法配置要被拉回可用的值：prevent 必须严格大于 nudge，倍数不能 ≤1。
func TestIdleStopConfigNormalization(t *testing.T) {
	cfg := IdleStopConfig{Enabled: true, Rounds: 5, PreventRounds: 3, BusyMultiplier: 0}
	n := cfg.normalized()
	if n.PreventRounds <= n.Rounds {
		t.Fatalf("prevent(%d) 必须大于 rounds(%d)", n.PreventRounds, n.Rounds)
	}
	if n.BusyMultiplier <= 1 {
		t.Fatalf("BusyMultiplier 应回落到默认值，实际 %d", n.BusyMultiplier)
	}
	if n.Rounds != 5 {
		t.Fatalf("合法字段不该被覆盖，Rounds=%d", n.Rounds)
	}
}

// RunningJobCount 在没有 runDir 时必须安全返回 0（worker 未注入共享目录的场景）。
func TestRunningJobCountNoDir(t *testing.T) {
	var ts *ToolSet
	if n := ts.RunningJobCount(); n != 0 {
		t.Fatalf("nil ToolSet 应返回 0，实际 %d", n)
	}
	if n := (&ToolSet{}).RunningJobCount(); n != 0 {
		t.Fatalf("无 runDir 应返回 0，实际 %d", n)
	}
}

// RunningJobCount 必须真的读到 shared/jobs 下在跑的作业 —— 这是「长扫描豁免」
// 的唯一信息来源，读错了就退化成「等于没有豁免」。
func TestRunningJobCountReadsJobDir(t *testing.T) {
	root := t.TempDir()
	runDir := filepath.Join(root, "tasks", "7", "i1")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ts := &ToolSet{}
	ts.SetRunDir(runDir)

	dir := ts.jobsDir()
	if dir == "" {
		t.Fatal("jobsDir 为空")
	}
	// 刚启动的作业：PID 用测试进程自己，Started=now 落在 5s 启动窗口内，
	// jobState 会跳过「cmdline 归属校验」直接判活 → running。
	meta := jobMeta{
		Name: "scan", Command: "sleep 60", PID: os.Getpid(),
		Started: time.Now().Format(time.RFC3339), RCFile: filepath.Join(dir, "scan.rc"),
	}
	b, _ := json.Marshal(meta)
	if err := os.WriteFile(filepath.Join(dir, "scan.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if n := ts.RunningJobCount(); n != 1 {
		t.Fatalf("应识别到 1 个在跑的作业，实际 %d", n)
	}

	// 作业结束（rc 写入退出码）→ 不再计入。
	if err := os.WriteFile(meta.RCFile, []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if n := ts.RunningJobCount(); n != 0 {
		t.Fatalf("作业已结束，不该再计入，实际 %d", n)
	}
}
