#!/bin/sh
# YCTZPJ 守护启动脚本（Linux / macOS / Docker ENTRYPOINT）
#
# 用法：
#   ./start.sh                       前台运行（Ctrl-C 停止）
#   nohup ./start.sh >yctzpj.log 2>&1 &   后台常驻
#   ./start.sh -addr 127.0.0.1:9000   额外参数原样透传给 yctzpj
#
# 它只做一件事：把 yctzpj 跑起来，进程退出后按退出码决定要不要再拉起。
#
#   0      用户正常停止        → 退出循环
#   75     程序请求重启        → 立刻重跑（页面点了"一键更新"或"回滚"）
#   其他   崩溃                → 退避后重跑（1→2→4…最多 60 秒）
#
# 刻意不在这里做下载、SHA256 校验或换装：那些逻辑在 sh 和 bat 上要写两套，
# 而它们恰恰是最不能出错的一环——一旦换上跑不起来的二进制，本脚本会忠实地
# 反复拉起它，用户只能上机器手工救。所以校验/换装全部留在 Go 里（selfupdate 包），
# 由 yctzpj 自己在启动时完成，脚本保持傻瓜化。
set -u

cd "$(dirname "$0")" || exit 1

BIN=./yctzpj
[ -x "$BIN" ] || { echo "[yctzpj] 找不到可执行文件 $BIN" >&2; exit 1; }

# 旧版 macOS launchd plist 只启动本脚本、不传 -addr。新二进制的默认值已改为
# 回环，若原样交给它，「一键更新」(exit 75) 重启后远端控制台会静默失联。
# 这里检测旧 plist 并沿用旧默认 :8787，同时告警；重跑 install.sh 后 plist 会
# 带上 -addr，本分支不再触发。
has_addr=0
for _a in "$@"; do
	case "$_a" in
		-addr|-addr=*) has_addr=1 ;;
	esac
done
if [ "$has_addr" -eq 0 ] && [ "$(uname -s 2>/dev/null)" = "Darwin" ]; then
	_plist="$HOME/Library/LaunchAgents/com.yctzpj.plist"
	if [ -f "$_plist" ] && ! grep -q -- "-addr" "$_plist"; then
		echo "[yctzpj] 检测到旧版 launchd plist（未传 -addr）：沿用旧默认 -addr :8787，避免远端控制台失联。" >&2
		echo "[yctzpj] 建议重跑 install.sh 固定为 127.0.0.1:8787（或显式 --listen=<地址>:<端口>）。" >&2
		set -- "$@" -addr :8787
	fi
fi

RESTART_CODE=75
MAX_DELAY=60
# 连续崩溃多少次后放弃自拉起。
#
# 为什么要有上限：崩溃在【配置坏了】时是永久的（数据库密码不对、schema 迁移
# 失败、端口被占），此时无限重启有两个坏处——
#   1) 日志被同一行错误刷爆，真正的首因被埋掉；
#   2) **systemctl status 显示 active (running)**——因为活着的是 start.sh 这个
#      包装脚本，yctzpj 本体在反复崩溃重启。运维看状态以为服务正常，网页
#      却打不开，排查方向完全跑偏（2026-10-22 在真机上就撞到过这个）。
#
# 放弃自拉起后脚本以非 0 退出，systemd 的 Restart=always 会接手并因
# StartLimit 达到上限而把单元置为 failed —— 这时 status 才会如实显示故障。
# 「程序请求重启」(75) 不计入崩溃次数：那是用户点「一键更新」，是正常流程。
MAX_CRASHES=5
crashes=0

child=0
stopping=0

# 转发停止信号给 yctzpj 本体。
#
# Docker 下这是必需的：docker stop 只把 SIGTERM 发给 PID 1（也就是本脚本），
# 不会发给子进程。不转发的话 yctzpj 收不到信号、做不了优雅关闭，10 秒后被 SIGKILL
# 硬杀，正在跑的任务直接断在半路。
forward() {
	stopping=1
	if [ "$child" -ne 0 ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
}
trap forward INT TERM

delay=1
while :; do
	"$BIN" "$@" &
	child=$!

	# 信号会打断 wait 并让它返回 >128。此时子进程其实还在做优雅关闭，
	# 必须再 wait 一次才能拿到它真正的退出码。
	wait "$child"
	code=$?
	if [ "$code" -gt 128 ]; then
		wait "$child"
		code=$?
	fi
	child=0

	if [ "$stopping" -eq 1 ]; then
		echo "[yctzpj] 已停止"
		exit 0
	fi

	case "$code" in
		0)
			echo "[yctzpj] 正常退出"
			exit 0
			;;
		"$RESTART_CODE")
			# 更新/回滚已就绪：重跑后 yctzpj 会在启动时完成换装（见 selfupdate.Bootstrap）。
			echo "[yctzpj] 请求重启（应用新版本）…"
			delay=1
			crashes=0
			;;
		*)
			crashes=$((crashes + 1))
			if [ "$crashes" -ge "$MAX_CRASHES" ]; then
				echo "[yctzpj] 连续 ${crashes} 次异常退出，放弃自拉起（退出码 $code）。" >&2
				echo "[yctzpj] 这多半是配置或环境问题（如数据库密码不一致、端口被占、依赖缺失），" >&2
				echo "[yctzpj] 修好后请执行: sudo systemctl restart yctzpj" >&2
				exit "$code"
			fi
			echo "[yctzpj] 异常退出 (code=$code)，${delay}s 后重启（第 ${crashes}/${MAX_CRASHES} 次）" >&2
			sleep "$delay"
			delay=$((delay * 2))
			[ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY
			;;
	esac
done
