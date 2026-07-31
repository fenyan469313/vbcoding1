# Banner 指纹识别系统 — 需求文档

> **版本**: v1.0
> **状态**: 待确认
> **决策记录**: 规则存嵌入式 JSON/YAML 文件；Client/Server 纯内网 HTTP 无鉴权通信

---

## 1. 项目概述

### 1.1 项目目标

构建一个基于 Golang 的 **Banner 指纹识别系统**，接收网络扫描原始数据（IP、Port、Banner），自动识别出对应的**协议**、**软件**、**版本**及**操作系统提示**，以 Client + Server 架构交付，支持 `docker compose up` 一键启动。

### 1.2 核心能力

- 接收批量 Banner 数据，返回结构化识别结果
- 至少覆盖 SSH / HTTP（nginx / Apache / Jetty）/ MySQL / Redis / FTP 六类协议
- 不认识的 Banner 返回 `protocol: "unknown"`，**绝不崩溃**
- 识别结果包含置信度（0~1），便于下游消费

### 1.3 交付形式

一个可直接 `docker compose up` 启动的项目目录，包含：
- 全部源码（Golang）
- Dockerfile（server + client 独立镜像）
- docker-compose.yml
- README.md（架构说明、使用指南、规则扩展指引）

---

## 2. 系统架构

### 2.1 拓扑图

```
┌──────────────────────────────────────────────────┐
│                  Docker Compose                   │
│                                                   │
│   ┌──────────┐   POST /fingerprint    ┌────────┐ │
│   │  Client  │ ──────────────────────→ │ Server │ │
│   │  (CLI)   │ ←── 200 JSON ───────── │ (API)  │ │
│   └──────────┘   internal network     └────────┘ │
│                                                   │
│   Server 暴露 :8080 仅对内网（不映射宿主机）       │
│   Client 为一次性 CLI，执行完即退出               │
└──────────────────────────────────────────────────┘
```

### 2.2 组件说明

| 组件 | 角色 | 对外端口 | 说明 |
|------|------|----------|------|
| `server` | 指纹识别 API | 无（仅内网 `:8080`） | 加载规则库，接收批量请求，返回识别结果 |
| `client` | CLI 调用工具 | 无 | 读取本地 JSON 文件 → 发送 server → 打印结果 |

### 2.3 容器通信收敛

- **不对外暴露 server 端口**：所有通信走 Docker Compose 内部网络
- client 通过 service name `server` 解析（Docker DNS），端口在 compose 中统一管理
- 健康检查：server 提供 `GET /health`，compose 中配置 `depends_on` + `healthcheck`

---

## 3. 功能需求

### 3.1 Server

#### 3.1.1 API 接口

| 方法 | 路径 | 说明 |
|------|------|------|
| `POST` | `/fingerprint` | 批量指纹识别 |
| `GET` | `/health` | 健康检查 |

**POST /fingerprint** — 请求体：

```json
{
  "scans": [
    { "ip": "1.2.3.4", "port": 22, "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3" },
    { "ip": "1.2.3.5", "port": 80, "banner": "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0" }
  ]
}
```

响应（200 OK）：

```json
{
  "results": [
    {
      "ip": "1.2.3.4",
      "port": 22,
      "protocol": "SSH",
      "product": "OpenSSH",
      "version": "8.9p1",
      "os_hint": "Ubuntu",
      "confidence": 0.95
    },
    {
      "ip": "1.2.3.5",
      "port": 80,
      "protocol": "HTTP",
      "product": "nginx",
      "version": "1.24.0",
      "os_hint": "",
      "confidence": 0.9
    }
  ]
}
```

**错误处理规则：**

| 场景 | HTTP 状态码 | 行为 |
|------|-------------|------|
| 请求体格式非法（非 JSON） | 400 | 返回 `{"error": "invalid JSON"}` |
| 缺少必填字段（ip/port 缺失） | 422 | 返回 `{"error": "missing required fields: ip, port"}` |
| 空列表 | 200 | 返回 `{"results": []}` |
| Banner 无法识别 | 200 | 该条 `protocol: "unknown"`, `confidence: 0` |
| 服务内部错误 | 500 | 返回 `{"error": "internal server error"}` |

**不允许出现的场景：**
- 任何输入导致 server 进程崩溃
- 二进制 Banner 数据（如 MySQL 握手包）导致 panic
- 并发请求导致数据竞争

**GET /health** — 响应：

```json
{ "status": "ok", "rules_loaded": 42 }
```

其中 `rules_loaded` 为当前加载的规则数量。

#### 3.1.2 请求校验

- IP 格式校验（IPv4 / IPv6）
- Port 范围校验（1~65535）
- Banner 可为空字符串，但字段必须存在
- 单次请求最多 1000 条（防止 OOM）

#### 3.1.3 并发处理

- 单次请求内，各条 Scan 独立识别、互不干扰
- 支持 Server 级别并发处理多个 HTTP 请求

### 3.2 Client

#### 3.2.1 运行方式

```bash
docker compose run --rm client -f /data/banners.json
# 或
docker compose run --rm client -f /data/banners.json -server http://server:8080
```

#### 3.2.2 行为

1. 读取 `-f` 指定的本地 JSON 文件（文件通过 volume 挂载进容器）
2. 将内容 POST 到 server 的 `/fingerprint` 接口（默认 `http://server:8080`，可通过 `-server` 覆盖）
3. 解析响应，以格式化表格输出到 stdout
4. 退出码：成功 0，网络/解析错误 1

#### 3.2.3 输出格式（示例）

```
╔══════════╤══════╤══════════╤═════════╤═════════╤═════════╤════════════╗
║ IP       │ Port │ Protocol │ Product │ Version │ OS Hint │ Confidence ║
╠══════════╪══════╪══════════╪═════════╪═════════╪═════════╪════════════╣
║ 1.2.3.4  │   22 │ SSH      │ OpenSSH │ 8.9p1   │ Ubuntu  │ 0.95       ║
║ 1.2.3.5  │   80 │ HTTP     │ nginx   │ 1.24.0  │         │ 0.90       ║
║ 1.2.3.8  │ 6379 │ Redis    │ Redis   │         │         │ 0.70       ║
║ 1.2.3.23 │12345 │ unknown  │         │         │         │ 0.00       ║
╚══════════╧══════╧══════════╧═════════╧═════════╧═════════╧════════════╝
Total: 20 scanned, 19 identified, 1 unknown
```

- 支持 `-json` flag 输出原始 JSON（不做表格渲染），便于管道消费
- 支持 `-pretty` flag 控制 JSON 是否缩进（默认 false）

---

## 4. 指纹识别引擎设计

### 4.1 识别流程

```
Banner 输入
    │
    ▼
┌──────────────┐
│  预处理层     │ ← Banner 清洗（去空行、统一换行、截断过长数据）
└──────┬───────┘
       │
       ▼
┌──────────────┐
│  端口推断层   │ ← 基于端口号的弱推断（提升置信度辅助项，不做最终判定）
└──────┬───────┘
       │
       ▼
┌──────────────┐
│  正则匹配层   │ ← 遍历规则列表，逐个正则匹配，取最高分命中
└──────┬───────┘
       │
       ▼
┌──────────────┐
│  置信度计算   │ ← 匹配质量 × 端口一致性 × 规则权重 → 最终置信度
└──────┬───────┘
       │
       ▼
   结构化结果输出
```

### 4.2 规则结构（YAML 格式）

```yaml
rules:
  - id: "ssh-openssh"
    protocol: "SSH"
    product: "OpenSSH"
    priority: 100
    matchers:
      - pattern: 'SSH-\d+\.\d+-OpenSSH[_\s](\S+)'
        flags: "i"
        captures:
          version: 1
    os_patterns:
      - pattern: 'Ubuntu-\d+'
        product: "Ubuntu"
      - pattern: 'Debian-\d+'
        product: "Debian"
    base_confidence: 0.9
    port_hints: [22, 2222]
```

| 字段 | 说明 |
|------|------|
| `id` | 规则唯一标识 |
| `protocol` | 识别的协议名 |
| `product` | 识别的产品名（可为空，为空则用 `protocol` 填充） |
| `priority` | 优先级（数值越大越优先，同 Banner 命中多规则时取 priority 高者） |
| `matchers` | 正则匹配链，支持多 pattern（AND 逻辑增强置信度），`captures` 映射捕获组到输出字段 |
| `os_patterns` | 操作系统提示的正则提取规则（可选） |
| `base_confidence` | 基础置信度（规则作者的先验评估） |
| `port_hints` | 该协议常见端口列表，匹配时轻微提升置信度 |

### 4.3 置信度计算规则

```
confidence = base_confidence × match_quality × port_bonus

其中：
- base_confidence: 规则定义的基础值（0.5~1.0）
- match_quality:
    - 完全精确匹配（含版本号）: 1.0
    - 部分匹配（仅协议特征，无版本）: 0.8
    - 仅端口暗示匹配:     0.5
- port_bonus:
    - 端口在 port_hints 内: 1.05
    - 端口不在但 match_quality ≥ 0.8: 1.0
    - 端口不在且 match_quality < 0.8: 0.9
- 最终值 clamp 到 [0, 1]
```

### 4.4 最小规则覆盖清单

| 协议 | 规则 ID | Banner 特征 | 覆盖的变体 |
|------|---------|-------------|-----------|
| SSH | `ssh-openssh` | `SSH-{ver}-OpenSSH_{ver} {os}` | OpenSSH 各版本，含 Ubuntu/Debian OS Hint |
| SSH | `ssh-generic` | `SSH-{ver}-{product}` | 通用 SSH 实现（Dropbear 等备用） |
| HTTP | `http-nginx` | `Server: nginx/{ver}` | nginx 各版本 |
| HTTP | `http-apache` | `Server: Apache/{ver}` | Apache httpd 各版本 |
| HTTP | `http-jetty` | `Server: Jetty/{ver}` | Jetty 各版本 |
| HTTP | `http-iis` | `Server: Microsoft-IIS/{ver}` | IIS 各版本 |
| HTTP | `http-generic` | `HTTP/{ver} {status}` | 通用 HTTP 响应头匹配 |
| MySQL | `mysql-handshake` | MySQL 协议握手包二进制特征 + 版本提取 | 5.x / 8.x 版本 |
| Redis | `redis-error` | `-ERR ...` / `-NOAUTH ...` | Redis 错误响应 |
| Redis | `redis-pong` | `+PONG` | Redis PING 响应 |
| Redis | `redis-generic` | `-` / `+` / `:` / `$` RESP 协议前缀 | Redis RESP 协议通用检测 |
| FTP | `ftp-proftpd` | `220 ProFTPD {ver}` | ProFTPD 各版本 |
| FTP | `ftp-vsftpd` | `220 (vsFTPd {ver})` | vsFTPd 各版本 |
| FTP | `ftp-pureftpd` | `220 Welcome to Pure-FTPd` | Pure-FTPd |
| FTP | `ftp-generic` | `220 {anything}` | 通用 FTP 欢迎消息 |
| TLS | `tls-handshake` | TLS ClientHello 二进制特征 | 通用 TLS 检测（`0x16 0x03 0x01`） |

> **扩展方式**: 在 `rules/rules.yaml` 中新增规则条目即可，无需改代码、无需重新编译。规则文件路径通过环境变量 `FINGERPRINT_RULES_PATH` 指定，默认 `/app/rules/rules.yaml`。

### 4.5 规则文件与代码分离

```
project/
├── rules/
│   └── rules.yaml          ← 指纹规则库（独立于二进制）
├── cmd/
│   ├── server/main.go
│   └── client/main.go
├── internal/
│   ├── engine/             ← 规则引擎（读取 rules.yaml 运行）
│   ├── api/                ← HTTP API 层
│   └── client/             ← CLI 客户端逻辑
├── Dockerfile.server
├── Dockerfile.client
└── docker-compose.yml
```

- 规则引擎代码是**通用的正则匹配 + 置信度计算框架**，不硬编码任何具体协议
- 具体协议/产品/版本信息全部在 `rules.yaml` 中定义
- 规则文件在 Docker 构建时 `COPY` 进镜像，运行时不可变（安全 + 确定性强）

---

## 5. 非功能需求

### 5.1 生产级容器化要求

| 维度 | 要求 | 实现方式 |
|------|------|----------|
| **镜像体积** | 尽量小 | 多阶段构建（`golang:alpine` 编译 → `scratch` / `alpine` 运行） |
| **运行用户** | 非 root | `USER 65534`（nobody） |
| **文件系统** | 只读 | Dockerfile 中 `COPY --chown` + 不写任何运行时文件 |
| **健康检查** | 真实检测 | `wget` 调用 `/health` 而非简单 `echo` |
| **资源限制** | 防止 OOM | compose 中配置 `mem_limit` + `cpus` |
| **启动依赖** | 有序 | `depends_on` + `condition: service_healthy` |
| **日志** | stdout/stderr | 程序直接写 stdout，由 Docker 日志驱动收集 |
| **优雅关闭** | SIGTERM 处理 | 监听 SIGTERM，drain 完现有请求再退出 |

### 5.2 代码质量

- Go 标准项目布局（`cmd/`, `internal/`, `pkg/`）
- 每个导出函数有 Godoc 注释
- 核心引擎有单元测试（`go test ./...`）
- 错误处理显式、不外泄 panic
- 所有二进制 Banner 解析使用 `bytes` 包安全操作，避免 `string()` 强转导致的乱码/panic

### 5.3 性能指标

| 指标 | 目标 |
|------|------|
| 单次请求处理延迟（100 条） | < 500ms |
| 并发请求支持 | ≥ 10 QPS |
| 规则加载时间 | < 100ms（启动时一次性） |
| 内存占用 | < 50MB（空载）/ < 200MB（满载） |

---

## 6. 项目结构

```
banner-fingerprint/
├── cmd/
│   ├── server/
│   │   └── main.go                # Server 入口
│   └── client/
│       └── main.go                # Client 入口
├── internal/
│   ├── engine/
│   │   ├── engine.go              # 规则引擎核心
│   │   ├── engine_test.go
│   │   ├── rule.go                # 规则结构体定义
│   │   └── matcher.go             # 正则匹配 + 置信度计算
│   ├── api/
│   │   ├── handler.go             # HTTP Handler
│   │   ├── handler_test.go
│   │   ├── middleware.go          # 请求校验、超时控制
│   │   └── server.go              # HTTP Server 创建/启动/优雅关闭
│   └── client/
│       ├── client.go              # HTTP 客户端调用逻辑
│       └── render.go              # 结果表格/JSON 渲染
├── pkg/
│   └── models/
│       └── models.go              # 共享数据结构 (Scan, Result)
├── rules/
│   └── rules.yaml                 # 指纹规则库
├── data/
│   └── sample_banners.json        # 自测样本数据
├── Dockerfile.server
├── Dockerfile.client
├── docker-compose.yml
├── go.mod
├── go.sum
├── Makefile                       # 常用命令封装
└── README.md
```

---

## 7. Docker Compose 设计

```yaml
# docker-compose.yml 关键设计要点

services:
  server:
    build:
      context: .
      dockerfile: Dockerfile.server
    image: banner-server:latest
    # 不映射端口到宿主机 — 仅内网可达
    healthcheck:
      test: ["CMD", "wget", "-qO-", "http://localhost:8080/health"]
      interval: 5s
      timeout: 3s
      retries: 3
    security_opt:
      - no-new-privileges:true
    read_only: true
    mem_limit: 256m
    cpus: 1.0

  client:
    build:
      context: .
      dockerfile: Dockerfile.client
    image: banner-client:latest
    depends_on:
      server:
        condition: service_healthy
    # 不定义 ports，不常驻
    profiles:
      - cli                     # 仅 `docker compose run` 时启动
```

---

## 8. 自测数据覆盖范围

| 场景 | 输入特征 | 期望输出 |
|------|----------|----------|
| SSH + Ubuntu OS | `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3` | protocol=SSH, product=OpenSSH, version=8.9p1, os_hint=Ubuntu |
| SSH + Debian OS | `SSH-2.0-OpenSSH_9.3 Debian-1` | protocol=SSH, os_hint=Debian |
| SSH 旧协议版本 | `SSH-1.99-OpenSSH_4.3` | protocol=SSH, version=4.3 |
| HTTP nginx | `Server: nginx/1.24.0` | protocol=HTTP, product=nginx, version=1.24.0 |
| HTTP nginx + Ubuntu | `Server: nginx/1.18.0 (Ubuntu)` | protocol=HTTP, product=nginx, os_hint=Ubuntu |
| HTTP Apache | `Server: Apache/2.4.57` | protocol=HTTP, product=Apache, version=2.4.57 |
| HTTP Apache + Ubuntu | `Server: Apache/2.4.41 (Ubuntu)` | protocol=HTTP, os_hint=Ubuntu |
| HTTP Jetty | `Server: Jetty/9.4.51` | protocol=HTTP, product=Jetty, version=9.4.51 |
| HTTP IIS | `Server: Microsoft-IIS/10.0` | protocol=HTTP, product=Microsoft-IIS, version=10.0 |
| MySQL 8.x | 二进制握手包 `J\x00...8.0.32\x00` | protocol=MySQL, version=8.0.32 |
| MySQL 5.x | 二进制握手包 `J\x00...5.7.42\x00` | protocol=MySQL, version=5.7.42 |
| Redis 错误 | `-ERR wrong number...` | protocol=Redis, product=Redis |
| Redis PONG | `+PONG` | protocol=Redis, product=Redis |
| Redis NOAUTH | `-NOAUTH Authentication required.` | protocol=Redis, product=Redis |
| FTP ProFTPD | `220 ProFTPD 1.3.7 Server...` | protocol=FTP, product=ProFTPD, version=1.3.7 |
| FTP vsFTPd | `220 (vsFTPd 3.0.5)` | protocol=FTP, product=vsFTPd, version=3.0.5 |
| FTP Pure-FTPd | `220 Welcome to Pure-FTPd` | protocol=FTP, product=Pure-FTPd |
| TLS ClientHello | `\x16\x03\x01...` | protocol=TLS |
| 无法识别 | `QUIT\r\n` | protocol=unknown, confidence=0 |

---

## 9. 验收标准

### 9.1 必达项（不满足 = 验收不通过）

1. `docker compose up` 一键启动 server，无额外手动步骤
2. `POST /fingerprint` 接收批量数据并返回结构化结果
3. `GET /health` 返回服务状态
4. 自测数据中所有 SSH / HTTP（nginx/Apache/Jetty）/ MySQL / Redis / FTP 变体全部正确识别
5. 无法识别的 Banner 返回 `protocol: "unknown"`，服务不崩溃
6. 所有结果字段完整（`ip`, `port`, `protocol`, `product`, `version`, `os_hint`, `confidence`）

### 9.2 评估加分项

1. **容器专业化程度**：镜像体积、非 root 运行、只读文件系统、资源限制
2. **启动依赖健康检测**：compose 中 `condition: service_healthy` + 真实健康检查端点
3. **编译打包理解**：多阶段构建、静态链接、最小运行时镜像
4. **规则代码解耦**：规则全部在 YAML 文件中，新增协议不需改 Go 代码
5. **代码自文档化**：README 清晰、注释完整、项目布局规范
6. **容错健壮性**：并发安全、输入校验、优雅关闭、二进制数据安全处理
7. **未知数据泛化能力**：验收数据包含自测数据中未出现的变体，仍能合理识别或返回 unknown

---

## 10. 技术约束

| 约束 | 值 |
|------|-----|
| 语言 | Go 1.21+ |
| HTTP 路由 | `net/http` 标准库（`http.ServeMux`）或 `chi` |
| YAML 解析 | `gopkg.in/yaml.v3` |
| 容器基础镜像 | `alpine:3.19`（运行阶段）/ `golang:1.22-alpine`（构建阶段） |
| 编排工具 | Docker Compose v2 |
| 操作系统 | Linux（容器内）/ 跨平台开发（Windows/macOS） |

---

## 附录 A：规则引擎扩展指南（写入 README）

新增协议只需两步：
1. 在 `rules/rules.yaml` 中新增一条规则（描述 regex + 置信度）
2. 重启 server 即可生效

无需修改 Go 代码、无需重新编译镜像（如配合 volume 挂载可秒级生效；若规则内嵌镜像则需重新构建）。
