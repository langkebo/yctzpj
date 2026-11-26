package db

import "fmt"

// convPentestTools 是对话式渗透必须补的域工具（N7）。
//
// 只列依赖任务上下文的那些：http_probe 生成脚本命令（要工作目录）、job_* 要
// tasks/<id>/shared/jobs、record_fact 要探索图、save_evidence 要任务附件表。
// 资产/漏洞类工具（insert_assets / add_finding 等）本来就在 pentest 的默认绑定里。
var convPentestTools = []string{
	"http_probe",
	"job_start", "job_output", "job_status", "job_list", "job_kill",
	"record_fact",
	"save_evidence", "list_artifacts",
	"search_vulns", "graph_overview",
}

// MigrateConvTask 给对话加「工作区任务」列，并把对话式渗透需要的域工具绑给 pentest。
//
// 为什么要列而不是只改代码默认：默认绑定（agent/toolcatalog.go）只在新库首次
// seed 时生效，老库的 tools.agents 已是既有值，不 UPDATE 就永远缺这些工具。
func (d *DB) MigrateConvTask() error {
	if _, err := d.Exec(`ALTER TABLE conversations ADD COLUMN IF NOT EXISTS task_id BIGINT`); err != nil {
		return fmt.Errorf("add conversations.task_id: %w", err)
	}
	for _, key := range convPentestTools {
		if _, err := d.Exec(`
UPDATE tools SET agents = agents || '["pentest"]'::jsonb
 WHERE key = $1 AND enabled AND NOT (agents @> '["pentest"]'::jsonb)`, key); err != nil {
			return fmt.Errorf("bind %s to pentest: %w", key, err)
		}
	}
	return nil
}
