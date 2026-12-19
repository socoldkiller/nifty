<div align="center">

# Nifty

**让家里或小服务器上的服务，轻松用上公网 HTTPS**

自动帮你搞定路由器端口映射、动态域名（DDNS）和 Let's Encrypt 证书。
**只管配置，不沾流量**——既可以单独挂在后台，也可以直接嵌进你的 Rust 程序。

![Direct Traffic](https://img.shields.io/badge/Traffic-Direct%20%C2%B7%20No%20Proxy-0ea5e9?style=flat-square)
![DNS Providers](https://img.shields.io/badge/DNS-78%20Providers-10b981?style=flat-square)
![HTTPS](https://img.shields.io/badge/HTTPS-Let%27s%20Encrypt%20Auto--Renew-6366f1?style=flat-square)
![Rust Nightly](https://img.shields.io/badge/Rust-Nightly%20%7C%20Edition%202024-orange?style=flat-square)

[它能做什么](#它能做什么) · [工作方式](#工作方式) · [快速开始](#快速开始) · [常见用法](#常见用法) · [管理接口](#管理接口) · [嵌入 Rust](#嵌入-rust-程序)

</div>

---

## 为什么用 Nifty？

把家里的 NAS、个人网站或自建服务安全开放到公网，通常很折腾：

- **自己拼脚本太脆**：要分别维护路由器转发、DDNS 和证书续签；一旦家里开了代理（Clash / Mihomo）或遇到运营商内网（CGNAT），域名就会被写成错误 IP，排查极耗时。
- **套反代或内网穿透又太重**：多了一层代理或公网中转，既拖慢速度、卡带宽，又让原本简单的架构变得复杂。

**Nifty 只负责把外围杂事全自动干完，绝不插手你的访问流量。** 它安静待在后台，帮你做好网络体检、向路由器申请端口、同步公网域名并自动续签证书；外部访客始终直接连向你自己的 Nginx、Caddy 或自建服务，不绕路、不限速。

## 工作方式

```mermaid
flowchart LR
    subgraph Background["Nifty 在后台自动维护（管理端口与业务流量分离）"]
        UI["网页控制台"]
        NET["网络体检与端口映射"]
        DNS["动态域名自动同步"]
        ACME["HTTPS 证书签发与续期"]
        UI --> NET
        UI --> DNS
        UI --> ACME
    end

    Router["路由器（UPnP / NAT-PMP / PCP）"]
    Provider["DNS 服务商（支持 78 家）"]
    CA["Let's Encrypt"]

    subgraph Direct["实际访问路径（全程直连，不经中转）"]
        Client["外部访问者"]
        App["你的服务（Nginx / Caddy / Axum / QUIC）"]
    end

    NET -. "自动开端口并续租" .-> Router
    DNS -. "同步 A/AAAA 与验证记录" .-> Provider
    ACME -. "自动申请与续签" .-> CA
    ACME -. "更新证书并通知重载 / 自动换新" .-> App

    Client ==>|"HTTPS / QUIC 直连"| Router
    Router ==>|"直达本机端口"| App
```

## 它能做什么

| 特性 | 解决什么问题 |
| --- | --- |
| **不沾流量，跑满原速** | 不替代你的 Web 服务器，也不做任何流量转发；Nginx、Caddy 或自研服务直接对外提供 HTTPS。同时支持 TCP、UDP 以及 TCP+UDP（适配 HTTP/3 / QUIC）。 |
| **懂家宽网络，不瞎写 IP** | 综合路由器、STUN、HTTP 与 IPv6 多路交叉检查，能识别运营商内网（CGNAT / 双层 NAT）、多出口冲突和透明代理干扰，绝不把代理 IP 错写进域名；还能一键从公网反向实测，确认外网真的连得进来。 |
| **78 家 DNS 服务商开箱即用** | 内置 Cloudflare、阿里云、腾讯云、AWS Route 53、华为云、火山引擎、百度智能云、Azure DNS、自建 RFC 2136 等 78 家服务商；主流厂商填完域名即可自动识别。 |
| **两种证书获取方式** | **DNS-01** 支持 `*.example.com` 泛域名证书，并顺带自动同步动态域名；**HTTP-01** 无需交出 DNS 密钥，自动向路由器临时借用 80 端口完成验证。 |
| **打开浏览器就能配** | 启动自带网页控制台（默认 `0.0.0.0:17890`），支持向导式配置、一键网络体检、实时进度与日志查看；保存后即时生效，首次启动自动生成管理密码。 |
| **单独运行，或嵌进 Rust 程序** | 独立运行时自动安全保存证书（`0600` 权限）并执行重载命令（如 `nginx -s reload`）；嵌入 Rust 服务时，证书到期直接在内存里自动换新，程序无需重启。 |

## 快速开始

### 下载预编译版本

| 平台 | 下载最新版 |
| --- | --- |
| Linux x86_64（glibc） | [nifty-linux-x86_64.tar.gz](https://github.com/socoldkiller/nifty/releases/latest/download/nifty-linux-x86_64.tar.gz) |
| macOS Apple Silicon | [nifty-macos-arm64.tar.gz](https://github.com/socoldkiller/nifty/releases/latest/download/nifty-macos-arm64.tar.gz) |

解压后在所在目录运行 `./nifty up`，参见[登录管理页](#登录管理页)。在 [Releases](https://github.com/socoldkiller/nifty/releases/latest) 可以下载 SHA-256 校验文件。macOS 版本未经 Apple 公证。

### 登录管理页

当前源码默认监听 `0.0.0.0:17890`。在本机打开 [http://127.0.0.1:17890](http://127.0.0.1:17890)，在同一局域网内请使用服务器的实际 IPv4 地址，例如 `http://192.168.1.20:17890`。

- 用户名为 `admin`。首次启动时自动生成密码，另开终端在启动目录执行 `cat nifty.toml.admin-password` 查看。使用 `--config /path/to/app.toml` 时，密码文件为 `/path/to/app.toml.admin-password`。
- 重启沿用原密码。需要重置时，停止服务，移走密码文件后重新启动。请保护好该文件，Unix 上仅允许文件所有者读写（`0600`）。
- 旧配置显式指定 `127.0.0.1:17890` 时仍只允许本机访问，免登录。要开放访问，将顶层 `api_bind` 改为 `"0.0.0.0:17890"` 并重启。已发布的 v0.1.0 仅支持本机访问。

> [!WARNING]
> 默认监听所有 IPv4 网卡，包括公网网卡。管理页能修改 DNS 凭证、证书路径和重载命令。HTTP Basic 认证不加密传输，请用防火墙限制来源，仅在可信私网或 VPN 内使用，切勿将管理端口映射到公网。只在本机使用时可运行 `./nifty up --bind 127.0.0.1:17890`。

### 从源码编译

> [!NOTE]
> **编译要求**：项目使用了 Rust 标准库的 IP 地址分类接口，需用 `rustup` 在项目根目录编译。[rust-toolchain.toml](rust-toolchain.toml) 会自动切换至 Rust nightly；嵌入 Nifty 的 Rust 项目同样需要使用 nightly。

### 方式一：打开网页向导（推荐）

编译并启动：

```sh
cargo build --release --locked
./target/release/nifty up
```

首次运行且尚无配置文件时，[登录管理页](#登录管理页)后按以下步骤操作。

1. 点击 **立即 Check**，先确认当前宽带出口与公网入站是否畅通。
2. 填入你的域名（首次推荐用单独的测试子域名）、验证方式、服务端口和 DNS 凭证。
3. 首次先选 **Staging（测试环境）** 并点击 **保存配置**，在页面下方实时观察各步骤状态与日志。
4. 确认证书申请成功、服务已加载且用手机流量等外网能正常访问后，再切回 **Production** 签发正式证书。

### 方式二：用配置文件直接启动

适合无界面服务器或自动化部署：

```sh
cp nifty.example.toml nifty.toml
# 编辑 nifty.toml，替换为你的域名与凭证
./target/release/nifty up
```

示例文件 [nifty.example.toml](nifty.example.toml) 默认使用 Cloudflare DNS-01，将外网 TCP `443` 映射到本机 `8443`。配置文件里的相对路径均以进程工作目录为准。

> [!IMPORTANT]
> **上手前请留意**
> - **Staging 只切换证书签发环境**（测试证书不受普通浏览器信任，但不会消耗正式申请额度）；Nifty 仍会执行真实的 DNS 修改和路由器端口映射。验证没问题后再把 `acme.staging` 改成 `false`。
> - 同一套证书与端口请只运行**一个** Nifty 实例。
> - 配置文件和私钥包含敏感信息，请限制本机其他用户的读取权限。

## 常用命令

```sh
nifty [--config /path/to/nifty.toml] <command>
```

| 命令 | 说明 |
| --- | --- |
| `nifty up [--bind 0.0.0.0:17890]` | 长期在后台运行：持续维护端口映射、动态域名和证书，并启动网页控制台与实时日志。已有配置时自动生效，否则等待网页提交。 |
| `nifty setup [--bind 0.0.0.0:17890]` | 只启动配置网页；保存配置后可另行启动 `nifty up`。 |
| `nifty check` | 做一次完整体检：检查公网出口、路由器状态、本地证书剩余有效期，并从公网反向测试端口是否真的连通（有 UPnP 时临时借用高位端口，测完立即清理）。 |
| `nifty renew [--force]` | 立即检查一次证书，临近到期则续签；加上 `--force` 强制重新签发。 |

退出后台进程时请使用 `Ctrl+C` 或发送 `SIGTERM`，让 Nifty 有时间自动清理路由器映射并排空事件队列。

## 常见用法

### 1. 泛域名证书 + 自动更新公网 IP（DNS-01，推荐）

适合需要申请 `*.example.com` 通配符证书，或希望公网 IP 变动时自动同步域名的场景。

- **78 家服务商可选**：在网页控制台直接选择，或访问本机 `GET /api/providers` 查看完整列表；TOML 中 `[dns].provider` 填接口返回的 `id`（例如 `cloudflare`、`ali_dns`、`tencent_cloud`、`route53`、`huawei_cloud`、`baidu_cloud`、`volcengine`），对应参数见 `fields`、`defaults` 与 `secrets`。
- **自动识别厂商**：填完域名后可自动识别 Cloudflare、阿里云、腾讯云与 AWS Route 53。
- **自动更新域名 IP**：支持地址记录的服务商会自动维护 `A` / `AAAA` 记录（会覆盖同名记录）；如果只配了泛域名，则自动去掉 `*.` 后为第一个主域名同步 IP。
- **自定义接口地址提醒**：部分服务商支持填写自定义 API 地址，请只指向可信服务；修改地址后需要重新填写凭证。

> [!WARNING]
> **单值 TXT 服务商限制**：`duck_dns`、`ddnss`、`free_my_ip` 和 `hurricane` 仅用于 DNS-01 证书验证，不会更新 `A` / `AAAA`。验证时会覆盖并在结束后清空对应的单值 TXT 记录，请使用专用记录，且不能在同一次签发中同时包含共享该记录的域名（例如同时填 `example.com` 和 `*.example.com`）。

### 2. 不交出 DNS 密钥也能拿证书（HTTP-01）

如果不方便配置 DNS API 凭证，且不需要通配符证书，可以改用 HTTP-01 验证，并直接删掉整个 `[dns]` 段（域名解析自行管理）：

```toml
[challenge]
mode = "http01_standalone"
local_port = 0 # 开启 UPnP 时填 0，验证期间自动借用外网 TCP 80 端口
```

- **关闭 UPnP 时**：需要指定非零 `local_port`，并自行保证公网 TCP `80` 能转发到该端口。
- **IPv6 环境**：请确认已配好 `AAAA` 记录，并在路由器放行 IPv6 入站防火墙。
- **限制**：HTTP-01 协议本身不支持泛域名证书。

### 3. 路由器端口映射与家宽体检

- **自动适配路由器**：优先使用 UPnP IGD，不支持时自动回退到 NAT-PMP / PCP；`[upnp].protocol` 可选 `tcp`、`udp` 或 `both`。有租期的映射会自动按「配置间隔」与「租期一半」中的较小值提前续租。
- **防止代理写脏域名**：后台每轮都会检查网络出口。IPv4 动态域名只信任路由器 WAN 或 STUN 拿到的地址——如果只有 HTTP 探针返回了 IP，会跳过 `A` 记录更新，避免误把代理节点 IP 写进域名。
- **确认外网真的连得上**：路由器显示映射成功，并不代表运营商放行了入站连接。执行 `nifty check` 或点击网页里的「立即 Check」，Nifty 会让 `ifconfig.co` 从公网主动回连本机临时端口进行实测（回连结果仅随本次检查返回）。

### 4. 证书更新后自动重载外部服务

在配置顶层添加 `reload_hook`，新证书落盘后会自动通过 `sh -c` 执行，命令里可直接读取环境变量 `NIFTY_CERT_PATH` 和 `NIFTY_KEY_PATH`：

```toml
reload_hook = "nginx -s reload"
```

- 在 `nifty up` 后台运行时，如果重载命令失败，会在下一次成功的证书检查时自动重试（重试状态不跨进程保存）。
- 运行单次 `nifty renew` 时若提示重载失败，请检查命令并手动重载你的服务。

## 管理接口

`nifty up` 和 `nifty setup` 共用[管理密码](#登录管理页)。监听 `0.0.0.0` 时，网页、API 和 SSE 均要求 HTTP Basic 认证，并检查 `Host`、`Origin` 和 `Sec-Fetch-Site`。例如，执行以下命令后按提示输入密码。

```sh
curl -u admin http://127.0.0.1:17890/api/tasks
```

| 接口 | 用途 |
| --- | --- |
| `GET /` | 内置单页网页控制台 |
| `GET /api/config` | 读取当前配置（密钥自动脱敏）及是否需要重启的提示 |
| `POST /api/config` | 保存配置；后台运行时自动热切换生效 |
| `GET /api/tasks` | 获取当前运行阶段、各后台任务状态与最近一次体检结果 |
| `GET /api/events` | 实时事件流（SSE，推送状态快照 `snapshot` 与任务日志 `task_event`） |
| `POST /api/check` | 立即执行一次包含公网入站回连的网络体检 |
| `GET /api/providers` | 获取全部 78 家 DNS 服务商的 `id`、字段定义、默认值与密钥字段 |
| `POST /api/detect-ns` | 根据域名 NS 记录自动识别主流 DNS 服务商 |

**配置热更新说明**：
- `POST /api/config` 返回的 `applied: true` 表示已提交给后台运行；新配置启动前会自动停掉旧实例。
- 若状态变为 `boot_failed`，可从 `GET /api/tasks` 或 `GET /api/events` 查看 Supervisor 错误，改好后重新保存即可。
- 修改 `api_bind` 监听地址需要重启进程才生效；命令行参数 `--bind` 优先级高于配置文件。

## 嵌入 Rust 程序

如果你的服务本身就是用 Rust 写的，可以把 Nifty 当作普通库直接嵌进去：不用额外部署守护进程，也不用折腾证书重载脚本。作为库引入时可以关闭默认的 `cli` 特性（`default-features = false`）。

### 证书自动换新的 HTTPS 服务（Axum 示例）

完整代码见 [examples/embed_axum.rs](examples/embed_axum.rs)：调用 `Nifty::start` 启动后台维护，用 `guard.resolver().server_config()` 拿到自动热更新证书的 TLS 配置（如果需要 QUIC / HTTP/3，可用 `server_config_tls13` 指定 ALPN），程序退出时调用 `guard.shutdown().await` 自动清理路由器端口映射。

如果示例配置占用了与独立后台相同的端口，请先停掉外部 `nifty up` 再运行：

```sh
cargo run --locked --example embed_axum
```

> 示例默认通过 IPv4 提供 HTTP/1.1 over TLS 服务。

### 接收状态事件（Webhook / MQTT / NATS）

嵌入时可以直接把 Tokio 有界通道注册到 `EventBus`，也可以连续调用 `.handler(...)` 挂载多个异步处理器（需在开启了 timer 的 Tokio 运行时中构建）：

```rust
use nifty::{Config, EventBus, Nifty, TaskEvent};

let (tx, mut rx) = tokio::sync::mpsc::channel::<TaskEvent>(128);
let bus = EventBus::builder().handler(tx).build()?;
let consumer = tokio::spawn(async move {
    while let Some(event) = rx.recv().await {
        tracing::debug!(worker = ?event.worker, "received task event: {}", event.message);
    }
});

let guard = Nifty::start_with_bus(Config::load("nifty.toml")?, bus).await?;
tokio::signal::ctrl_c().await?;
guard.shutdown().await;
consumer.await?;
```

如果要对接 **Webhook、MQTT 或 NATS**，实现 [EventHandler::handle](src/events/delivery.rs) 即可接入你自己的异步客户端。

**事件投递说明**：
- **内容与隐私**：任务事件包含结构化的 `status`、`summary` 和可选 `error`，并保留 `message` 供 SSE 与日志使用；普通事件不带任务状态。事件里可能包含域名、公网 IP 和错误详情，请只发往可信后端。
- **排队与隔离**：每个处理器各自按顺序消费，默认队列上限 `256`（可用 `.queue_capacity(n)` 调整）；队列满时只丢弃该处理器的新事件，不拖慢主流程。
- **超时与退出**：单次发送超过 5 秒会自动取消，失败、超时和丢弃都会记告警日志；事件不做持久化，默认不重试。正常关闭时最多等 5 秒并发排空队列；自行管理总线时可调用 `bus.flush_handlers().await?` 等待已入队的投递尝试结束（是否最终送达由处理器自行保证）。

---

## 进阶与维护

<details>
<summary><strong>扩展新的 DNS 服务商</strong></summary>

DNS-01 与 DDNS 共用 [src/workers/dns/providers.rs](src/workers/dns/providers.rs) 中的 `dns_providers!` 宏。参考 `Cloudflare` 或 `Route53` 加一条声明，就会同时支持配置文件、DDNS、DNS-01 和网页表单：

- `keys`：必填的公开字段
- `secrets`：密钥字段（接口读取时自动隐藏，网页保存留空则保留原密钥）
- `optional`：可选字段及表单默认值
- `bind`：服务端点等绑定字段（更改地址后要求重填凭证）

</details>

<details>
<summary><strong>旧版配置与接口迁移说明</strong></summary>

- 旧配置里的 `[deploy].reload_hook` 读取时会自动迁移为顶层 `reload_hook`；旧的 `deploy_hook` 与 `check_local_port` 已不再执行。
- 配置保存入口已统一为 `POST /api/config`，旧版 `/api/setup` 与 `/api/verify-dns` 已移除。
- Rust 嵌入入口已从旧版 `AutoExpose` 更换为 `Nifty::start` / `Nifty::start_with_bus`。

</details>

<details>
<summary><strong>本地开发与测试验证</strong></summary>

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets --all-features
cargo check --locked --no-default-features --lib
```

本地测试使用模拟后端、临时目录和回环端口。实际部署上线后，仍建议核对路由器端口转发规则、权威 DNS 记录以及业务服务实际返回的证书。

</details>
