# Banner 指纹识别系统 — 设计方案

> **版本**: v1.0
> **对应需求**: `docs/requirements.md`
> **目标读者**: 多 Agent 并行开发的执行者
> **设计原则**: 模块隔离、接口先行、契约驱动

---

## 0. 设计总览

### 0.1 模块依赖拓扑

```
                        ┌─────────────────────┐
                        │   pkg/models        │  ← Phase 0：所有模块的契约基础
                        │   (共享数据结构)      │
                        └────────┬────────────┘
                                 │
              ┌──────────────────┼──────────────────┐
              ▼                  ▼                   ▼
   ┌─────────────────┐ ┌──────────────┐  ┌──────────────────┐
   │ internal/engine │ │ rules/       │  │ data/            │
   │ (规则引擎核心)    │ │ rules.yaml  │  │ sample_banners   │
   └────────┬────────┘ │ (指纹规则库)  │  │ .json            │
            │           └──────────────┘  └──────────────────┘
            │                                      │
            ▼                                      │
   ┌─────────────────┐                             │
   │ internal/api    │  ← Phase 2：依赖 engine     │
   │ (HTTP API 层)    │                             │
   └────────┬────────┘                             │
            ▼                                      │
   ┌─────────────────┐                             │
   │ cmd/server      │  ← Phase 2（与 api 同 Agent） │
   └─────────────────┘                             │
                                                   │
              ┌──────────────────┐                 │
              │ internal/client  │ ← Phase 1：仅依赖 models
              │ (CLI 客户端逻辑)   │                 │
              └────────┬─────────┘                 │
                       ▼                           │
              ┌──────────────────┐                 │
              │ cmd/client       │ ← Phase 1（与 client 同 Agent）
              └──────────────────┘                 │
                                                   │
   ┌──────────────────────────────────────────────┘
   │
   ▼
   ┌─────────────────────┐
   │ 基础设施层            │  ← Phase 3：Dockerfile、compose、Makefile、README
   │ (Docker/Compose/文档) │
   └─────────────────────┘
```

### 0.2 Agent 拆分方案

| Agent ID | 名称 | 负责模块 | 依赖 | 可并行？ |
|----------|------|----------|------|----------|
| A0 | 基础模型 | `pkg/models/models.go`, `go.mod` | 无 | **先行** |
| A1 | 规则引擎 | `internal/engine/*`, `rules/rules.yaml` | A0 | 与 A2 并行 |
| A2 | API 服务层 | `internal/api/*`, `cmd/server/*` | A0, A1 | 等 A1 完成 |
| A3 | 客户端 | `internal/client/*`, `cmd/client/*`, `data/*` | A0 | 与 A1/A2 并行 |
| A4 | 基础设施 | `Dockerfile*`, `docker-compose.yml`, `Makefile`, `README.md` | A1,A2,A3 完成 | 最后 |

### 0.3 开发阶段时序

```
Phase 0: A0 产出 pkg/models + go.mod          ████ (先行)

Phase 1: A1(引擎) ∥ A3(客户端)                ████████ (并行)
              │                                 
Phase 2: A2(API+Server) 完成后合并 A3          ████████

Phase 3: A4(基础设施+集成)                     ████████ (收尾)
```

---

## 1. Phase 0 — 基础模型层 (A0)

### 1.1 模块职责

定义系统中所有共享数据结构。**其他所有模块以此为契约**，不允许在模型之外定义隐式约定。

### 1.2 文件清单

```
pkg/
└── models/
    └── models.go   # 所有共享结构体
go.mod              # go module 声明
```

### 1.3 数据结构设计（Go 实现）

```go
// pkg/models/models.go

package models

// ======================== 输入层 ========================

// ScanRequest 单条网络扫描原始数据
type ScanRequest struct {
    IP     string `json:"ip"`     // 必填，IPv4/IPv6
    Port   int    `json:"port"`   // 必填，1~65535
    Banner string `json:"banner"` // 原始 Banner 字符串，可为空
}

// FingerprintRequest POST /fingerprint 请求体
type FingerprintRequest struct {
    Scans []ScanRequest `json:"scans"` // 最多 1000 条
}

// ======================== 输出层 ========================

// FingerprintResult 单条识别结果
type FingerprintResult struct {
    IP         string  `json:"ip"`
    Port       int     `json:"port"`
    Protocol   string  `json:"protocol"`   // 协议名，认不出为 "unknown"
    Product    string  `json:"product"`    // 产品名，未知为空
    Version    string  `json:"version"`    // 版本号，未知为空
    OSHint     string  `json:"os_hint"`    // OS 提示，未知为空
    Confidence float64 `json:"confidence"` // 置信度 [0,1]
}

// FingerprintResponse POST /fingerprint 响应体
type FingerprintResponse struct {
    Results []FingerprintResult `json:"results"`
}

// ======================== 错误响应层 ========================

// ErrorResponse 统一错误响应
type ErrorResponse struct {
    Error string `json:"error"`
}

// HealthResponse GET /health 响应
type HealthResponse struct {
    Status      string `json:"status"`       // "ok"
    RulesLoaded int    `json:"rules_loaded"` // 已加载规则数
}

// ======================== 规则引擎层 ========================

// MatcherDef 单个正则匹配器定义
type MatcherDef struct {
    Pattern  string            `yaml:"pattern"`  // 正则表达式
    Flags    string            `yaml:"flags"`    // 正则 flag，支持 "i"（大小写不敏感）
    Captures map[string]int    `yaml:"captures"` // 捕获组映射：字段名 → 捕获组序号
}

// OSPatternDef OS 提示提取规则
type OSPatternDef struct {
    Pattern string `yaml:"pattern"` // 操作系统提示正则
    Product string `yaml:"product"` // 匹配后输出的 OS 产品名
}

// RuleDef 单条指纹识别规则 (YAML 中反序列化)
type RuleDef struct {
    ID             string         `yaml:"id"`              // 规则唯一标识
    Protocol       string         `yaml:"protocol"`        // 协议名
    Product        string         `yaml:"product"`         // 产品名（空则以 protocol 填充）
    Priority       int            `yaml:"priority"`        // 优先级，越大越优先
    Matchers       []MatcherDef   `yaml:"matchers"`        // 正则匹配链
    OSPatterns     []OSPatternDef `yaml:"os_patterns"`     // OS 提示提取（可选）
    BaseConfidence float64        `yaml:"base_confidence"` // 基础置信度 [0.5, 1.0]
    PortHints      []int          `yaml:"port_hints"`      // 常见端口列表
}

// RulesFile rules.yaml 的顶层结构
type RulesFile struct {
    Rules []RuleDef `yaml:"rules"`
}
```

### 1.4 `go.mod` 模板

```
module github.com/banner-fingerprint

go 1.21

require gopkg.in/yaml.v3 v3.0.1
```

### 1.5 接口契约（供其他模块引用）

A0 只定义数据结构，不定义 interface。其他模块 import `pkg/models` 即可。

---

## 2. Phase 1 — 规则引擎层 (A1)

### 2.1 模块职责

提供指纹识别的核心能力：加载 YAML 规则 → 预处理 Banner → 正则匹配 → 置信度计算 → 返回结果。

引擎是**纯逻辑组件**，不依赖 HTTP、不依赖文件系统（通过 `io.Reader` 注入规则），可独立单元测试。

### 2.2 文件清单

```
internal/
└── engine/
    ├── engine.go        # 引擎核心：Engine 结构体、Load/Serve 生命周期
    ├── engine_test.go   # 引擎单元测试
    ├── rule.go          # 规则加载：从 io.Reader 解析 YAML → []RuleDef + 预编译
    ├── matcher.go       # 匹配逻辑：正则匹配、捕获组提取、置信度计算
    └── matcher_test.go  # 匹配逻辑单元测试

rules/
└── rules.yaml           # 指纹规则库（A1 产出）
```

### 2.3 接口契约

```go
// internal/engine/engine.go — 对外导出接口

package engine

// Engine 指纹识别引擎（并发安全）
type Engine struct {
    // 内部字段，外部不可直接访问
}

// New 创建引擎实例，从 io.Reader 加载 YAML 规则
// reader 指向 rules.yaml 内容，支持文件/embed/bytes.Buffer
// 返回 error 当规则解析失败时
func New(reader io.Reader) (*Engine, error)

// Identify 对单条扫描数据执行指纹识别
// 始终返回非 nil 的 *FingerprintResult，认不出则 Protocol="unknown"
// 此方法并发安全
func (e *Engine) Identify(scan models.ScanRequest) models.FingerprintResult

// IdentifyBatch 批量识别，内部并行为每条 scan 调用 Identify
// 保持输入顺序输出
func (e *Engine) IdentifyBatch(scans []models.ScanRequest) []models.FingerprintResult

// RulesCount 返回当前已加载的规则数量（供 health 接口使用）
func (e *Engine) RulesCount() int
```

### 2.4 内部实现要点

**`rule.go` — 规则加载：**
1. 使用 `yaml.NewDecoder(r).Decode(&rulesFile)` 解析 YAML
2. 遍历 `rule.Matchers`，用 `regexp.Compile` 预编译每个 pattern（注意 flag "i" → `(?i)` 前缀）
3. 对空 `Product` 字段填充 `Protocol`
4. 对空 `BaseConfidence` 填充默认值 0.8

**`matcher.go` — 匹配引擎：**

```go
// matchResult 单条规则的匹配结果（内部类型）
type matchResult struct {
    Rule        *RuleDef
    Version     string
    OS          string
    MatchLevel  float64 // 1.0=完整匹配, 0.8=部分匹配, 0.5=仅端口, 0=不匹配
}

// matchOne 用单条规则匹配一个 Banner，返回匹配结果
func matchOne(rule *RuleDef, banner string, port int) *matchResult
```

匹配流程：
1. 遍历 `rule.Matchers`，每个 pattern 执行 `FindStringSubmatch`
2. 若全部 Matchers 均命中 → `MatchLevel = 1.0`（完整匹配）
3. 若版本号未捕获到 → `MatchLevel = 0.8`（部分匹配）
4. 从 `captures` 中提取 version 字段
5. 遍历 `OSPatterns`，提取 OS 提示
6. 若主匹配未命中、端口在 `port_hints` 内 → `MatchLevel = 0.5`（仅端口暗示）

**置信度计算：**

```go
func calcConfidence(rule *RuleDef, matchLevel float64, port int) float64 {
    portBonus := 1.0
    if matchLevel >= 0.8 {
        // 高质量匹配，端口在 hints 内轻微加分
        if contains(rule.PortHints, port) {
            portBonus = 1.05
        }
    } else {
        // 低质量匹配，端口不在 hints 内则降权
        if !contains(rule.PortHints, port) {
            portBonus = 0.9
        }
    }
    c := rule.BaseConfidence * matchLevel * portBonus
    return clamp(c, 0, 1) // math.Max(0, math.Min(1, c))
}
```

**`engine.go` — Identify 核心算法：**

```
1. Banner 预处理：
   - 清理首尾空白
   - 统一 \r\n → \n
   - 截断超长 Banner（>65536 字节）
   - 尝试检测是否为纯二进制数据 → 标记 binary flag

2. 规则匹配：
   - 遍历所有已加载的规则
   - 调用 matchOne 对每条规则评分
   - 按 Priority 降序 → MatchLevel 降序 排列命中

3. 最优选择：
   - 取最高分命中（得分 > 0 且 MatchLevel > 0）
   - 若多条同分，取 Priority 高者
   - 若无命中 → 返回 protocol="unknown"

4. 结果拼装：
   - 从 ScanRequest 拷贝 ip/port
   - 从规则和匹配结果填充 protocol/product/version/os_hint/confidence
```

### 2.5 `rules/rules.yaml` 内容

按需求 4.4 节最小规则覆盖清单编写，至少包含以下规则：

| 规则 ID | 协议 | 正则要点 |
|---------|------|---------|
| `ssh-openssh` | SSH | `SSH-\d+\.\d+-OpenSSH[_\s](\S+)` + OS 提取 `(Ubuntu\|Debian)-\d+` |
| `ssh-generic` | SSH | `SSH-\d+\.\d+-(\S+)` |
| `http-generic` | HTTP | `HTTP/(\d+\.\d+)\s+\d{3}` |
| `http-nginx` | HTTP | `Server:\s*nginx/(\S+)` |
| `http-apache` | HTTP | `Server:\s*Apache/(\S+)` |
| `http-jetty` | HTTP | `Server:\s*Jetty/(\S+)` |
| `http-iis` | HTTP | `Server:\s*Microsoft-IIS/(\S+)` |
| `mysql-handshake` | MySQL | MySQL 协议握手包二进制特征：`\x00\x00\x00.*` + 版本号 `(\d+\.\d+\.\d+)` |
| `redis-resp` | Redis | RESP 协议前缀 `^[-+:$*]` |
| `redis-error` | Redis | `^-ERR\s` |
| `redis-noauth` | Redis | `^-NOAUTH\s` |
| `redis-pong` | Redis | `^\+PONG` |
| `ftp-generic` | FTP | `^220[\s-]` |
| `ftp-proftpd` | FTP | `220\s+ProFTPD\s+(\S+)` |
| `ftp-vsftpd` | FTP | `220\s+\(vsFTPd\s+(\S+)\)` |
| `ftp-pureftpd` | FTP | `220\s+Welcome to Pure-FTPd` |
| `tls-handshake` | TLS | `^\x16\x03[\x00-\x03]` |

> **注意**：MySQL 规则需要特殊处理——Banner 为二进制握手包时，版本号在协议数据的特定偏移位置（5.7.x / 8.0.x 主版本号标识字节 + 版本字符串）。matchOne 中需要对 `bytes` 类型的 Banner 做二进制模式匹配，不能用纯 string 正则。

### 2.6 单元测试要求

`engine_test.go` 测试用例（至少）：
- SSH OpenSSH + Ubuntu OS 识别
- SSH OpenSSH + Debian OS 识别
- SSH 旧协议版本（1.99）
- HTTP nginx 含版本号
- HTTP nginx OS hint（`(Ubuntu)`）
- HTTP Apache / Jetty / IIS
- MySQL 8.0 二进制握手包
- MySQL 5.7 二进制握手包
- Redis -ERR / +PONG / -NOAUTH
- FTP ProFTPD / vsFTPd / Pure-FTPd
- TLS ClientHello
- 无法识别的 Banner（`QUIT\r\n`）
- 空 Banner
- 超长 Banner（>64KB）
- 并发安全（`go test -race`）

---

## 3. Phase 1 — 客户端层 (A3，与 A1 并行)

### 3.1 模块职责

独立 CLI 程序，读取本地 JSON → 调用 Server API → 渲染输出。**A3 不依赖 A1/A2**，仅依赖 A0（`pkg/models`），因此可以与 A1 并行开发。

### 3.2 文件清单

```
internal/
└── client/
    ├── client.go     # HTTP 客户端调用
    └── render.go     # 结果渲染（表格 + JSON）

cmd/
└── client/
    └── main.go       # CLI 入口

data/
└── sample_banners.json  # 自测样本数据（从需求文档第8节提取）
```

### 3.3 接口契约

```go
// internal/client/client.go — 对外导出

package client

// Client 指纹识别客户端
type Client struct {
    ServerURL string // Server 地址，默认 http://server:8080
    HTTPClient *http.Client
}

// NewClient 创建客户端实例
func NewClient(serverURL string, timeout time.Duration) *Client

// SendBatch 发送批量识别请求，返回完整响应
func (c *Client) SendBatch(scans []models.ScanRequest) (*models.FingerprintResponse, error)
```

```go
// internal/client/render.go — 对外导出

package client

// RenderTable 以表格形式打印识别结果到 io.Writer
func RenderTable(w io.Writer, results []models.FingerprintResult)

// RenderJSON 以 JSON 形式打印识别结果到 io.Writer
func RenderJSON(w io.Writer, results []models.FingerprintResult, pretty bool) error
```

### 3.4 CLI 接口 (`cmd/client/main.go`)

Flags：
```
-f       string  JSON 文件路径（必填）
-server  string  Server 地址（默认 http://server:8080）
-json    bool    输出 JSON 而非表格（默认 false）
-pretty  bool    JSON 缩进输出（默认 false，仅 -json 时生效）
-timeout int     HTTP 请求超时秒数（默认 30）
```

执行流程：
```
1. 解析 flags
2. 验证 -f 非空
3. 读取 JSON 文件 → json.Unmarshal → []ScanRequest
4. 创建 Client → 调用 SendBatch
5. 如果 -json: 调用 RenderJSON
6. 否则: 调用 RenderTable
7. 退出码：成功 0 / 失败 1
```

### 3.5 表格渲染细节 (`render.go`)

使用 `text/tabwriter` 实现对齐，表头行 + 分隔线 + 汇总行：

```
IP              Port  Protocol  Product        Version  OS Hint  Confidence
1.2.3.4          22  SSH       OpenSSH        8.9p1    Ubuntu   0.95
1.2.3.5          80  HTTP      nginx          1.24.0            0.90
1.2.3.23      12345  unknown                                    0.00
---
Total: 20 scanned, 19 identified, 1 unknown
```

> 注意：不要求画框线（需求中的框线字符 `╔╗╚╝` 在纯文本终端可能乱码），用 `text/tabwriter` 制表符对齐即可，简洁可靠。

### 3.6 `data/sample_banners.json`

从需求文档输入数据中提取，用于自测。格式为 `[]ScanRequest` 的 JSON 数组封装在 `{"scans": [...]}` 中，可直接 POST 给 server。

---

## 4. Phase 2 — API 服务层 (A2)

### 4.1 模块职责

提供 HTTP Server：路由注册、请求校验中间件、handler 逻辑、优雅关闭。

**依赖 A1（Engine）**，通过 `*engine.Engine` 注入。

### 4.2 文件清单

```
internal/
└── api/
    ├── handler.go       # HTTP Handler（/fingerprint, /health）
    ├── handler_test.go  # Handler 单元测试（使用 httptest）
    ├── middleware.go     # 请求校验中间件（JSON 解析、字段校验、大小限制）
    └── server.go        # HTTP Server 生命周期（创建、启动、优雅关闭）

cmd/
└── server/
    └── main.go          # Server 入口
```

### 4.3 接口契约

```go
// internal/api/server.go — 对外导出

package api

// Server HTTP API 服务
type Server struct {
    httpServer *http.Server
    engine     *engine.Engine
}

// New 创建 Server 实例
func New(addr string, eng *engine.Engine, opts ...ServerOption) *Server

// Start 启动 HTTP 服务（阻塞），监听 SIGTERM/SIGINT
func (s *Server) Start() error

// Shutdown 优雅关闭（在 signal handler 中调用）
func (s *Server) Shutdown(ctx context.Context) error
```

```go
// internal/api/handler.go — handler 函数

// handleFingerprint POST /fingerprint
func handleFingerprint(eng *engine.Engine) http.HandlerFunc

// handleHealth GET /health
func handleHealth(eng *engine.Engine) http.HandlerFunc
```

### 4.4 路由注册

```go
mux := http.NewServeMux()
mux.HandleFunc("POST /fingerprint", handleFingerprint(eng))
mux.HandleFunc("GET /health", handleHealth(eng))
```

使用 Go 1.22+ 的模式路由 `"METHOD /path"`。

### 4.5 请求处理链路

```
HTTP Request
    │
    ▼
┌──────────────────┐
│ Content-Length    │ ← 超过 10MB → 413 Request Entity Too Large
│ 校验              │
└────────┬─────────┘
         ▼
┌──────────────────┐
│ JSON 反序列化     │ ← json.Decoder(io.LimitReader(r.Body, 10MB))
│ →FingerprintReq  │   失败 → 400
└────────┬─────────┘
         ▼
┌──────────────────┐
│ 字段校验          │ ← 遍历 scans:
│ - IP 非空/合法    │    - IP 为空 → 422
│ - Port 1~65535   │    - Port 越界 → 422
│ - 最多 1000 条    │    - len > 1000 → 422
└────────┬─────────┘
         ▼
┌──────────────────┐
│ 调用 Engine      │ ← results := eng.IdentifyBatch(req.Scans)
│ .IdentifyBatch   │    panic recover → 500
└────────┬─────────┘
         ▼
┌──────────────────┐
│ JSON 序列化响应   │ ← json.Encoder(w).Encode(FingerprintResponse{Results})
│                  │    Content-Type: application/json
└──────────────────┘
```

### 4.6 中间件细节 (`middleware.go`)

**validateRequest：**
```go
func validateRequest(req *models.FingerprintRequest) (string, int) {
    // 返回 "" 和 0 表示通过
    // 返回 error msg 和 http status 表示失败
    if len(req.Scans) > 1000 {
        return "too many scans, max 1000", 422
    }
    for i, s := range req.Scans {
        if s.IP == "" {
            return "ip is required", 422
        }
        if s.Port < 1 || s.Port > 65535 {
            return "port must be 1-65535", 422
        }
        // Banner 允许为空，不需要额外校验
    }
    return "", 0
}
```

### 4.7 优雅关闭流程 (`server.go`)

```go
func (s *Server) Start() error {
    // 1. 启动 HTTP Server
    // 2. 监听 SIGTERM、SIGINT
    go func() {
        <-signalChan
        ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
        defer cancel()
        s.Shutdown(ctx)
    }()
    // 3. http.ListenAndServe，忽略 http.ErrServerClosed
}
```

### 4.8 `cmd/server/main.go` 入口

```go
func main() {
    rulesPath := os.Getenv("FINGERPRINT_RULES_PATH")
    if rulesPath == "" {
        rulesPath = "/app/rules/rules.yaml"
    }
    listenAddr := os.Getenv("FINGERPRINT_LISTEN")
    if listenAddr == "" {
        listenAddr = ":8080"
    }

    // 1. 打开 rules.yaml
    f, err := os.Open(rulesPath)
    // ...handle error...

    // 2. 创建 Engine
    eng, err := engine.New(f)
    // ...handle error...
    f.Close()

    // 3. 创建 Server 并启动
    srv := api.New(listenAddr, eng)
    log.Printf("server starting on %s, rules loaded: %d", listenAddr, eng.RulesCount())
    if err := srv.Start(); err != nil && err != http.ErrServerClosed {
        log.Fatalf("server error: %v", err)
    }
}
```

### 4.9 Handler 单元测试 (`handler_test.go`)

使用 `net/http/httptest` 包：

| 测试用例 | 请求 | 期望 |
|---------|------|------|
| 正常批量识别 | 2 条有效 Scan | 200 + 2 条 Result |
| 空列表 | `{"scans":[]}` | 200 + `{"results":[]}` |
| 非 JSON Body | `"not json"` | 400 |
| 缺少 IP | `{"scans":[{"port":80,"banner":"..."}]}` | 422 |
| Port 为 0 | `{"scans":[{"ip":"x","port":0,"banner":"..."}]}` | 422 |
| Port 超范围 | `{"scans":[{"ip":"x","port":99999,"banner":"..."}]}` | 422 |
| 超过 1000 条 | 1001 条 Scan | 422 |
| 超大 Body | >10MB | 413 |
| 健康检查 | GET /health | 200 + `{"status":"ok","rules_loaded":N}` |

> 注意：handler 测试时需注入一个预先构造好的 `*Engine`（用 `engine.New(strings.NewReader(yamlContent))` 加载最小规则集）。

---

## 5. Phase 3 — 基础设施层 (A4)

### 5.1 模块职责

将前述所有模块打包为可 `docker compose up` 一键启动的生产级交付物。

### 5.2 文件清单

```
Dockerfile.server     # Server 多阶段构建
Dockerfile.client     # Client 多阶段构建
docker-compose.yml    # 一键编排
Makefile              # 常用命令封装
README.md             # 项目文档
.gitignore            # Go + Docker 标准忽略规则
```

### 5.3 Dockerfile.server 设计

```dockerfile
# Stage 1: 编译
FROM golang:1.22-alpine AS builder
RUN apk add --no-cache git ca-certificates
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /server ./cmd/server/

# Stage 2: 运行
FROM alpine:3.19
RUN apk add --no-cache ca-certificates tzdata
USER 65534:65534
COPY --from=builder --chown=65534:65534 /server /server
COPY --from=builder --chown=65534:65534 /src/rules/ /app/rules/
EXPOSE 8080
ENTRYPOINT ["/server"]
```

关键安全措施：
- 多阶段构建（编译依赖不进入运行镜像）
- CGO_ENABLED=0 静态链接
- `-ldflags="-s -w"` 去除调试符号
- `USER 65534` 非 root 运行
- 运行镜像仅保留 ca-certificates（TLS 校验）和 tzdata（时区）

### 5.4 Dockerfile.client 设计

```dockerfile
# Stage 1: 编译
FROM golang:1.22-alpine AS builder
RUN apk add --no-cache git ca-certificates
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /client ./cmd/client/

# Stage 2: 运行
FROM alpine:3.19
RUN apk add --no-cache ca-certificates
USER 65534:65534
COPY --from=builder --chown=65534:65534 /client /client
ENTRYPOINT ["/client"]
```

### 5.5 docker-compose.yml 设计

```yaml
version: "3.9"

services:
  server:
    build:
      context: .
      dockerfile: Dockerfile.server
    image: banner-server:latest
    networks:
      - internal
    healthcheck:
      test: ["CMD", "wget", "-qO-", "http://localhost:8080/health"]
      interval: 5s
      timeout: 3s
      retries: 3
      start_period: 2s
    security_opt:
      - no-new-privileges:true
    read_only: true
    tmpfs:
      - /tmp:size=64M,uid=65534,gid=65534
    mem_limit: 256m
    cpus: 1.0
    restart: unless-stopped
    environment:
      - FINGERPRINT_LISTEN=:8080
      - FINGERPRINT_RULES_PATH=/app/rules/rules.yaml

  client:
    build:
      context: .
      dockerfile: Dockerfile.client
    image: banner-client:latest
    networks:
      - internal
    depends_on:
      server:
        condition: service_healthy
    profiles:
      - cli
    environment:
      - BANNER_SERVER_URL=http://server:8080
    volumes:
      - ./data:/data:ro     # 挂载 sample_banners.json 等数据文件

networks:
  internal:
    driver: bridge
```

关键设计点：
- Server 端口 `8080` **不映射宿主机**（`ports` 完全省略）
- `healthcheck` 使用 `wget` 调用 `/health`，真实检测
- `read_only: true` + `tmpfs` 临时目录（防止某些库隐式写 `/tmp`）
- `security_opt: no-new-privileges:true`
- `profiles: [cli]` 使 client 不随 `docker compose up` 启动，需显式 `docker compose run --rm client`
- `start_period: 2s` 给 server 启动留出缓冲

### 5.6 Makefile

```makefile
.PHONY: build test run-server run-client docker-up docker-down clean

build:
	go build -o bin/server ./cmd/server/
	go build -o bin/client ./cmd/client/

test:
	go test -race -v ./...

run-server:
	go run ./cmd/server/

run-client:
	go run ./cmd/client/ -f data/sample_banners.json

docker-up:
	docker compose up -d --build

docker-client:
	docker compose run --rm client -f /data/sample_banners.json

docker-down:
	docker compose down -v

clean:
	rm -rf bin/
```

### 5.7 README.md 结构

```markdown
# Banner 指纹识别系统

## 快速开始
docker compose up -d
docker compose run --rm client -f /data/sample_banners.json

## 项目结构
（目录树 + 各目录一句话说明）

## API 文档
- POST /fingerprint: 请求/响应示例
- GET /health: 响应示例
- 错误码表

## 规则扩展
- 如何新增协议（在 rules/rules.yaml 中加一条）
- 规则字段说明
- 置信度计算说明

## 开发指南
- 环境要求
- 本地运行
- 测试
- 构建 Docker 镜像

## 架构
（拓扑图 + 数据流）

## 技术栈
Go / Docker Compose / YAML rules
```

### 5.8 .gitignore

```
# Binaries
/bin/
*.exe
*.exe~
*.dll
*.so
*.dylib

# Test binary
*.test

# Output of go coverage
*.out

# IDE
.idea/
.vscode/
*.swp
*.swo

# OS
.DS_Store
Thumbs.db
```

---

## 6. 模块间接口边界汇总

### 6.1 各模块对外暴露的 Interface

| 模块 | 对外符号 | 签名 |
|------|---------|------|
| `pkg/models` | `ScanRequest`, `FingerprintRequest`, `FingerprintResult`, ... | 纯数据结构，见 1.3 |
| `internal/engine` | `Engine` struct, `New(io.Reader) (*Engine, error)`, `Identify(ScanRequest) FingerprintResult`, `IdentifyBatch([]ScanRequest) []FingerprintResult`, `RulesCount() int` | 见 2.3 |
| `internal/api` | `Server` struct, `New(string, *Engine) *Server`, `Start() error`, `Shutdown(context.Context) error` | 见 4.3 |
| `internal/client` | `Client` struct, `NewClient(string, time.Duration) *Client`, `SendBatch([]ScanRequest) (*FingerprintResponse, error)`, `RenderTable(io.Writer, []FingerprintResult)`, `RenderJSON(io.Writer, []FingerprintResult, bool) error` | 见 3.3 |

### 6.2 各模块依赖关系

```
                     pkg/models (A0)
                          │
          ┌───────────────┼───────────────┐
          ▼               │               ▼
   internal/engine (A1)   │     internal/client (A3)
          │               │               │
          ▼               │               ▼
   internal/api (A2)      │       cmd/client (A3)
          │               │
          ▼               │
   cmd/server (A2)        │
          │               │
          └───────────────┼───────────────┘
                          ▼
                  Infrastructure (A4)
```

### 6.3 各 Agent 输入/输出契约

| Agent | 输入依赖 | 输出（可交付文件） |
|-------|---------|-------------------|
| A0 | 无 | `pkg/models/models.go`, `go.mod`, `go.sum` |
| A1 | A0 的 models + go.mod | `internal/engine/*.go`, `rules/rules.yaml` |
| A2 | A0 + A1 的 engine 接口 | `internal/api/*.go`, `cmd/server/main.go` |
| A3 | A0 的 models + go.mod | `internal/client/*.go`, `cmd/client/main.go`, `data/sample_banners.json` |
| A4 | A1+A2+A3 全部文件 | `Dockerfile.server`, `Dockerfile.client`, `docker-compose.yml`, `Makefile`, `README.md`, `.gitignore` |

---

## 7. 集成顺序与验收检查点

### 7.1 逐层集成顺序

```
Step 1: A0 提交 → 验证 go build ./pkg/... 通过

Step 2: A1 提交 + A3 提交（并行）
        → 验证 go build ./internal/engine/... 通过
        → 验证 go test ./internal/engine/... 全部通过
        → 验证 go build ./internal/client/... ./cmd/client/... 通过

Step 3: A2 提交
        → 验证 go build ./internal/api/... ./cmd/server/... 通过
        → 验证 go test ./internal/api/... 全部通过
        → 启动 server：go run ./cmd/server/
        → 启动 client 测试：go run ./cmd/client/ -f data/sample_banners.json
        → 确认 20 条自测数据全部正确识别

Step 4: A4 提交
        → docker compose up -d
        → docker compose run --rm client -f /data/sample_banners.json
        → 确认容器内端到端结果与本地一致
```

### 7.2 最终集成验收清单

- [ ] `go test ./... -race` 全部通过
- [ ] `docker compose up` server 启动成功，healthcheck 通过
- [ ] `docker compose run --rm client -f /data/sample_banners.json` 输出正确
- [ ] SSH 三种变体识别正确（OpenSSH 8.9 / 9.3 / 4.3）
- [ ] HTTP 四种变体识别正确（nginx / Apache / Jetty / IIS）
- [ ] MySQL 两个版本识别正确（8.0.32 / 5.7.42）
- [ ] Redis 三种变体识别正确（-ERR / +PONG / -NOAUTH）
- [ ] FTP 三种变体识别正确（ProFTPD / vsFTPd / Pure-FTPd）
- [ ] TLS ClientHello 识别为 TLS
- [ ] 不可识别 Banner（`QUIT\r\n`）返回 `unknown`
- [ ] 非法输入（非 JSON / 缺字段 / 超 1000 条）返回适当错误码，不崩溃
- [ ] Server 容器运行用户为 nobody（`docker top` 确认）
- [ ] Server 容器文件系统为只读（`docker inspect` 确认 `ReadonlyRootfs: true`）
- [ ] 并发请求不产生数据竞争（`go test -race` + `wrk` 压测）
