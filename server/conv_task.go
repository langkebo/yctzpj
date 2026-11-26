package server

import (
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/langkebo/yctzpj/agent"
	"github.com/langkebo/yctzpj/db"
)

// 对话工作区（v0.4.x，N7）
//
// 问题：pentest 这类 agent 在对话里只有 6 个库工具 + 裸 Bash。不是没绑——是域工具
// （record_fact / job_start / save_evidence）都依赖任务上下文：record_fact 走
// needExploration（ts=nil 直接拒绝），job_* 要 tasks/<id>/shared/jobs 目录，
// save_evidence 要任务附件存储。纯助理模式 RunInfo.TaskID=0，这些工具要么不可用、
// 要么把东西写到 tasks/0。
//
// 解法：每个对话按需建一个「工作区任务」（暂停状态，不会被调度器捡起来跑），
// chat 的 RunInfo 带上它的 TaskID/ExplorationID，ToolResolve 就能按任务实例化域工具。
// 顺带解决 N9：对话里确认的资产/漏洞/事实终于落库，而不是只躺在 sessions/conv-N 里。

// ensureConvWorkspace 确保对话有工作区任务；失败只记日志，不影响对话本身。
func (s *Server) ensureConvWorkspace(c *db.Conversation) {
	if s == nil || s.m == nil || s.m.pg == nil || c == nil || c.TaskID > 0 {
		return
	}
	title := strings.TrimSpace(c.Title)
	if title == "" {
		title = "对话 " + strconv.FormatInt(c.ID, 10)
	}
	t, err := s.m.pg.CreateTaskWithOptions(
		"[对话工作区] "+c.AgentKey+" 对话 #"+strconv.FormatInt(c.ID, 10)+"："+title,
		"对话工作区：承载该对话中的资产/事实/证据，不参与自动规划。",
		db.TaskCreateOptions{Name: "[对话] " + title},
	)
	if err != nil || t == nil {
		log.Printf("[conv %d] 建工作区任务失败: %v", c.ID, err)
		return
	}
	// 暂停：这是容器，不是要跑的任务。调度器只看 running/queued，paused 不会被捡起。
	if err := s.m.pg.SetPaused(t.ID, true); err != nil {
		log.Printf("[conv %d] 暂停工作区任务 %d 失败: %v", c.ID, t.ID, err)
	}
	if err := s.m.pg.SetConversationTask(c.ID, t.ID); err != nil {
		log.Printf("[conv %d] 绑定工作区任务 %d 失败: %v", c.ID, t.ID, err)
		return
	}
	c.TaskID = t.ID
	log.Printf("[conv %d] 工作区任务已建立: task=%d exp=%d", c.ID, t.ID, t.ExplorationID)
}

// convTaskResolver 把 chat 的 sessionID（"conv-<id>"）解析成工作区任务。
// agent 包每次 Chat 都会问一次，命中即返回 (0,0) 表示纯助理模式。
func (s *Server) convTaskResolver(sessionID string) (int64, int64) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0, 0
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(sessionID, "conv-"), 10, 64)
	if err != nil || id <= 0 {
		return 0, 0
	}
	c, err := s.m.pg.GetConversation(id)
	if err != nil || c == nil || c.TaskID == 0 {
		return 0, 0
	}
	t, err := s.m.pg.GetTask(c.TaskID)
	if err != nil || t == nil {
		return 0, 0
	}
	return c.TaskID, t.ExplorationID
}

// taskDomainReg 给 task_id 造一份任务级域工具注册表。
//
// 与 buildDomainReg 的区别：那个是 server 级、无任务（ts=nil、runDir 空），只够
// 资产类工具用；这里绑真实 ExplorationStore 与 tasks/<id> 工作目录，record_fact /
// job_* / save_evidence 才能干活。
func (s *Server) taskDomainReg(taskID int64) map[string]actool.CoreTool {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return nil
	}
	t, err := s.m.pg.GetTask(taskID)
	if err != nil || t == nil {
		return nil
	}
	runDir := filepath.Join(s.m.dir, "tasks", strconv.FormatInt(taskID, 10))
	// 工作区任务从没真正跑过，tasks/<id>/ 可能不存在：http_probe / save_evidence
	// 都以它为基准目录，缺目录会表现为「工具不可用」。
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		log.Printf("[conv-task %d] 建工作目录失败: %v", taskID, err)
	}
	ts := agent.NewToolSet(s.m.pg.Exploration(t.ExplorationID), "chat")
	ts.SetTaskID(taskID)
	ts.SetRunDir(runDir)
	if as := s.m.Assets(); as != nil {
		ts.SetAssetStore(as, as.Companies())
	}
	ts.SetArtifactRecorder(s)
	reg := make(map[string]actool.CoreTool, 32)
	for _, tool := range ts.AllDomainTools() {
		reg[tool.Name()] = tool
	}
	return reg
}
