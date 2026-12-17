#!/bin/bash
# macOS 安装脚本：部署 cups-web MCP 网关 (LaunchAgent)
set -euo pipefail

NODE_BIN="$(command -v node || true)"
if [ -z "$NODE_BIN" ] && [ -x "$HOME/.local/bin/node" ]; then
  NODE_BIN="$HOME/.local/bin/node"
fi
if [ -z "$NODE_BIN" ]; then
  echo "未找到 node，请先安装 Node.js >= 18" >&2
  exit 1
fi

NODE_MAJOR="$("$NODE_BIN" -p 'process.versions.node.split(".")[0]')"
if [ "$NODE_MAJOR" -lt 18 ]; then
  echo "Node.js 版本过低（需要 >= 18，当前 $("$NODE_BIN" -v)）" >&2
  exit 1
fi

SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="$HOME/Library/Application Support/cups-web-mcp"
PLIST="$HOME/Library/LaunchAgents/com.cupsweb.mcp.plist"
UID_N="$(id -u)"

mkdir -p "$APP_DIR" "$HOME/Library/LaunchAgents" "$HOME/Library/Logs"
cp "$SRC_DIR/server.mjs" "$APP_DIR/server.mjs"
echo "已安装 server.mjs -> $APP_DIR"

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>com.cupsweb.mcp</string>
	<key>ProgramArguments</key>
	<array>
		<string>$NODE_BIN</string>
		<string>$APP_DIR/server.mjs</string>
	</array>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PORT</key><string>1180</string>
		<key>CUPSWEB_URL</key><string>http://127.0.0.1:1181</string>
		<key>STATE_FILE</key><string>$APP_DIR/state.json</string>
		<key>TZ</key><string>Asia/Shanghai</string>
	</dict>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><true/>
	<key>ThrottleInterval</key><integer>10</integer>
	<key>StandardOutPath</key><string>$HOME/Library/Logs/cups-web-mcp.log</string>
	<key>StandardErrorPath</key><string>$HOME/Library/Logs/cups-web-mcp.err.log</string>
	<key>WorkingDirectory</key><string>$APP_DIR</string>
</dict>
</plist>
EOF
echo "已生成 LaunchAgent -> $PLIST"

# 让 cups-web 让出 1180，迁移到 127.0.0.1:1181
CUPSWEB_PLIST="$HOME/Library/LaunchAgents/com.cupsweb.local.plist"
if [ -f "$CUPSWEB_PLIST" ]; then
  if grep -q '<key>LISTEN_ADDR</key>' "$CUPSWEB_PLIST"; then
    /usr/bin/sed -i '' 's|<string>0\.0\.0\.0:1180</string>|<string>127.0.0.1:1181</string>|g; s|<string>127\.0\.0\.1:1180</string>|<string>127.0.0.1:1181</string>|g' "$CUPSWEB_PLIST"
  else
    echo "提示：$CUPSWEB_PLIST 中没有 LISTEN_ADDR，请确认 cups-web 监听在 127.0.0.1:1181" >&2
  fi
  if plutil -lint "$CUPSWEB_PLIST" >/dev/null; then
    launchctl bootout "gui/$UID_N/com.cupsweb.local" 2>/dev/null || true
    sleep 1
    launchctl bootstrap "gui/$UID_N" "$CUPSWEB_PLIST"
    echo "已重载 cups-web (127.0.0.1:1181)"
  else
    echo "错误：$CUPSWEB_PLIST 校验失败，已跳过 cups-web 重载" >&2
  fi
else
  echo "提示：未找到 $CUPSWEB_PLIST，请手动确保 cups-web 监听在 127.0.0.1:1181" >&2
fi

launchctl bootout "gui/$UID_N/com.cupsweb.mcp" 2>/dev/null || true
sleep 1
launchctl bootstrap "gui/$UID_N" "$PLIST"
sleep 2

echo "部署完成："
launchctl list | grep -E 'com\.cupsweb\.(local|mcp)' || true
lsof -nP -iTCP:1180 -iTCP:1181 -sTCP:LISTEN || true
echo
echo "下一步："
echo "  1. 将 https://<你的域名>/mcp 配置为 AI Agent 的 Streamable HTTP MCP 地址（反代到本机 1180）"
echo "  2. 首次让 Agent 调用 login 工具提交 cups-web admin 密码，保存返回的 mcp_ token 到请求头 Authorization: Bearer <token>"
