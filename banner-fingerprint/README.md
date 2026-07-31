# Banner 指纹识别系统

基于 Golang 的 Banner 指纹识别系统，接收网络扫描原始数据（IP、Port、Banner），自动识别出对应的协议、软件、版本及操作系统提示。

## 快速开始

```bash
# 一键启动
docker compose up -d --build

# 运行自测
docker compose run --rm client -f /data/sample_banners.json

# 自定义数据
docker compose run --rm client -f /data/your_banners.json -json -pretty
```

## 项目结构

```
banner-fingerprint/
├── cmd/
│   ├── server/main.go         # Server 入口
│   └── client/main.go         # Client CLI 入口
├── internal/
│   ├── engine/                # 规则引擎核心（指纹识别逻辑）
│   │   ├── engine.go          # 引擎主体：加载、识别、并发安全
│   │   ├── rule.go            # 规则解析与预编译
│   │   └── matcher.go         # 正则匹配 / 置信度计算
│   ├── api/                   # HTTP API 层
│   │   ├── handler.go         # /fingerprint + /health Handler
│   │   ├── middleware.go      # 请求校验、限流
│   │   └── server.go          # Server 生命周期、优雅关闭
│   └── client/                # CLI 客户端
│       ├── client.go          # HTTP 客户端
│       └── render.go          # 表格 / JSON 渲染
├── pkg/models/                # 共享数据结构
├── rules/rules.yaml           # 指纹规则库（独立于代码）
├── data/sample_banners.json   # 自测样本数据
├── Dockerfile.server
├── Dockerfile.client
├── docker-compose.yml
└── README.md
```

## API 文档

### POST /fingerprint — 批量指纹识别

请求：
```json
{
  "scans": [
    {"ip": "1.2.3.4", "port": 22, "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3"},
    {"ip": "1.2.3.5", "port": 80, "banner": "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0"}
  ]
}
```

响应：
```json
{
  "results": [
    {"ip": "1.2.3.4", "port": 22, "protocol": "SSH", "product": "OpenSSH", "version": "8.9p1", "os_hint": "Ubuntu", "confidence": 0.95},
    {"ip": "1.2.3.5", "port": 80, "protocol": "HTTP", "product": "nginx", "version": "1.24.0", "os_hint": "", "confidence": 0.9}
  ]
}
```

限制：单次最多 1000 条，Body 最大 10MB。

### GET /health — 健康检查

响应：
```json
{"status": "ok", "rules_loaded": 17}
```

### 错误码

| 状态码 | 场景 |
|--------|------|
| 400 | 请求体非 JSON |
| 413 | 请求体超过 10MB |
| 422 | 缺少必填字段 / 超 1000 条 |
| 500 | 服务内部错误 |

> 无法识别的 Banner 返回 `protocol: "unknown"`、`confidence: 0`，状态码仍为 200，**不会报错崩溃**。

## 规则扩展

新增协议只需编辑 `rules/rules.yaml`，无需修改 Go 代码：

```yaml
rules:
  - id: "my-protocol"
    protocol: "MyProtocol"
    product: "MyProduct"
    priority: 100
    matchers:
      - pattern: 'MyPattern (\S+)'
        captures:
          version: 1
    base_confidence: 0.9
    port_hints: [1234]
```

### 规则字段说明

| 字段 | 说明 |
|------|------|
| `id` | 规则唯一标识 |
| `protocol` | 协议名 |
| `product` | 产品名（空则以 protocol 填充） |
| `priority` | 优先级（越大越优先） |
| `matchers` | 正则匹配链（AND 语义） |
| `os_patterns` | OS 提示提取规则（可选） |
| `base_confidence` | 基础置信度 [0.5, 1.0] |
| `port_hints` | 常见端口列表 |

### 置信度计算

```
confidence = base_confidence × match_quality × port_bonus  (clamp [0, 1])

match_quality: 1.0=完整匹配(含版本) / 0.8=部分匹配(无版本) / 0.5=仅端口暗示
port_bonus: 1.05(端口在hints内) / 1.0 / 0.9(端口不在且低质量匹配)
```

## 已覆盖协议

| 协议 | 识别能力 |
|------|---------|
| SSH | OpenSSH（含 Ubuntu/Debian OS Hint）、通用 SSH 实现 |
| HTTP | nginx、Apache、Jetty、IIS（含版本号 + OS Hint）|
| MySQL | 5.x / 8.x 二进制握手包 |
| Redis | -ERR / +PONG / -NOAUTH / RESP 协议 |
| FTP | ProFTPD、vsFTPd、Pure-FTPd、通用 220 Banner |
| TLS | ClientHello 握手包（TLS 1.0–1.3）|

## 本地开发

```bash
# 环境要求：Go 1.22+

# 运行测试
go test -v ./...

# 启动 Server
go run ./cmd/server/

# 运行 Client（另一个终端）
go run ./cmd/client/ -f data/sample_banners.json -server http://localhost:8080
```

## 架构

```
┌──────────┐  POST /fingerprint   ┌────────┐
│  Client  │ ────────────────────→ │ Server │
│  (CLI)   │ ←── 200 JSON ─────── │ (API)  │
└──────────┘  Docker internal     └────────┘

Server 端口仅内网可达，不映射宿主机。
Client 为一次性 CLI，执行完毕即退出。
```

## 技术栈

- **语言**: Go 1.22
- **HTTP 路由**: `net/http` (Go 1.22 模式路由)
- **YAML 解析**: `gopkg.in/yaml.v3`
- **容器**: Docker Compose + 多阶段构建
- **运行用户**: nobody (UID 65534)
- **文件系统**: 只读 (read_only: true)
