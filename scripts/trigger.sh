#!/usr/bin/env bash
# 触发 GitHub Actions 上的查寝 workflow
# 用法: bash scripts/trigger.sh sign        # 真签到
#       bash scripts/trigger.sh keepalive   # 只探活，给 _WEU 保活
set -u

MODE="${1:-sign}"
if [ "$MODE" != "sign" ] && [ "$MODE" != "keepalive" ]; then
  echo "用法: $0 [sign|keepalive]" >&2
  exit 2
fi

REPO="1687276027/auto-do-bed-sign"
WF="gotobed.yaml"
WORKFLOW_URL="https://api.github.com/repos/$REPO/actions/workflows/$WF"

# 从系统凭据管理器静默取出 GitHub 令牌（不会打印）
TOKEN=$(printf "protocol=https\nhost=github.com\n\n" \
  | GCM_INTERACTIVE=never GIT_TERMINAL_PROMPT=0 git credential fill 2>/dev/null \
  | sed -n 's/^password=//p')

if [ -z "${TOKEN}" ]; then
  echo "错误: 没有取到 GitHub 令牌，请先在本机用 git 登录过 GitHub" >&2
  exit 1
fi

HTTP=$(curl -sS -o /tmp/.dispatch_resp -w "%{http_code}" -X POST \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Accept: application/vnd.github+json" \
  "$WORKFLOW_URL/dispatches" \
  -d "{\"ref\":\"main\",\"inputs\":{\"mode\":\"$MODE\"}}")

echo "dispatch mode=$MODE -> HTTP $HTTP"
if [ "$HTTP" != "204" ]; then
  echo "响应: $(cat /tmp/.dispatch_resp 2>/dev/null | head -c 300)" >&2
  rm -f /tmp/.dispatch_resp
  exit 1
fi
rm -f /tmp/.dispatch_resp

# 等几秒后打印最新一次运行的状态，便于确认真的跑起来了
sleep 8
curl -sS -H "Authorization: Bearer ${TOKEN}" \
  "$WORKFLOW_URL/runs?per_page=1" \
  | python -c "
import json,sys
d=json.load(sys.stdin)
r=(d.get('workflow_runs') or [{}])[0]
print('run', r.get('id'), r.get('status'), r.get('conclusion'), r.get('created_at'))
print('链接', r.get('html_url'))
" 2>/dev/null || echo "（状态查询失败，但触发已成功）"
