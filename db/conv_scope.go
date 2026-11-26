package db

import "fmt"

// MigrateConvScope 给对话加授权域白名单列（N5）。
//
// 为什么需要：对话模式此前没有任何边界，agent 会顺着页面里引用的第三方站点
// 直接扫出去（实测越界到 credit.pds.gov.cn）。列放在 conversations 上，
// guard 按会话读取做 host 白名单校验。
func (d *DB) MigrateConvScope() error {
	if _, err := d.Exec(`ALTER TABLE conversations ADD COLUMN IF NOT EXISTS scope_hosts JSONB NOT NULL DEFAULT '[]'::jsonb`); err != nil {
		return fmt.Errorf("add conversations.scope_hosts: %w", err)
	}
	return nil
}
