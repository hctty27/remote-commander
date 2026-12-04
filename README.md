# Remote Commander

自建 Desktop Commander Remote 替代服务。目标是通过一个自托管控制中心，安全地连接和管理 Windows、Linux 等设备，并向 MCP 客户端提供统一工具入口。

- **Public URL:** https://remote-commander.hcsi.cc
- **MCP endpoint:** https://remote-commander.hcsi.cc/mcp
- **Repository:** https://github.com/hctty27/remote-commander
- **Control plane:** Go
- **Agent:** Go
- **MCP transport:** Streamable HTTP
- **Agent transport:** WebSocket over TLS (WSS)

> 当前仓库处于基础设施开发阶段。第一阶段只实现健康检查、设备在线注册/心跳和只读 MCP 设备查询。远程命令执行、文件写入、OAuth、持久化存储和 Web 管理界面尚未启用，不应将当前版本作为公网生产服务使用。

## 项目结构

\`\`\`text
cmd/
  server/             # 控制中心入口
  agent/              # 设备 Agent 入口
internal/
  agent/              # Agent 连接与心跳客户端
  config/             # 环境配置和校验
  device/             # 设备在线注册表
  protocol/           # Agent 通信消息
  server/             # HTTP、MCP 和 Agent WebSocket 服务
docs/
  architecture.md
  roadmap.md
deploy/
  docker-compose.yml
.github/workflows/
  ci.yml
\`\`\`

## 本地开发

要求 Go 1.27.4 或兼容的更新版本。

\`\`\`bash
cp .env.example .env
# 修改 MCP_ACCESS_TOKEN 和 AGENT_BOOTSTRAP_TOKEN，两个值都必须至少 32 个字符
set -a && source .env && set +a

go mod tidy
go test ./...
go run ./cmd/server
\`\`\`

控制中心默认监听 \`:8080\`。

- 健康检查：\`GET /healthz\`
- 就绪检查：\`GET /readyz\`
- MCP：\`POST /mcp\`（Bearer token）
- Agent：\`/agent/connect\`（WSS，Bearer token）

启动 Agent：

\`\`\`bash
SERVER_URL=http://localhost:8080 \\
DEVICE_ID=dev-machine \\
DEVICE_NAME="Development Machine" \\
AGENT_TOKEN="$AGENT_BOOTSTRAP_TOKEN" \\
go run ./cmd/agent
\`\`\`

## Docker

\`\`\`bash
cp .env.example .env
# 编辑 .env，设置强随机密钥
docker compose -f deploy/docker-compose.yml up -d --build
\`\`\`

默认只将容器端口绑定到 \`127.0.0.1:8080\`，建议由宿主机现有反向代理提供 HTTPS。不要直接把未配置认证的服务暴露到公网。

## 安全边界

- MCP 和 Agent 连接都必须提供 Bearer token；配置缺失或密钥过短时服务拒绝启动。
- Agent 连接只允许心跳消息；当前版本没有远程 Shell、文件写入或任意进程执行能力。
- 当前设备注册表保存在进程内存中，服务重启后在线状态会清空。
- 共享 Agent bootstrap token 仅用于开发阶段。正式版本必须替换为一次性配对、每设备独立凭据和可撤销设备身份。
- 远程执行功能必须先实现权限模型、审批流、审计记录和执行隔离，不能绕过这些机制提前开放。

## 开发原则

1. 先在 GitHub 完成开发、测试和发布流水线，再部署到香港服务器。
2. 控制中心不直接执行目标机器上的命令；所有本地操作由 Agent 执行。
3. 默认最小权限，危险操作显式授权。
4. 所有远程调用必须绑定明确的 device_id，禁止隐式切换目标设备。
5. 不修改其他现有项目和服务。
