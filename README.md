# Nifty

Nifty 为家宽或小型服务器维护端口映射、动态 DNS 和 Let's Encrypt 证书。业务服务自行监听端口并处理 HTTPS。可用 CLI 管理外部服务，也可以在 Rust 应用内直接使用动态证书。

## 快速开始

使用 rustup 在项目根目录运行以下命令。[rust-toolchain.toml](rust-toolchain.toml) 会选择 Rust nightly，以使用标准库的 IP 地址分类接口。嵌入 Nifty 的应用也需要用 nightly 编译。首次启动建议用独立的测试子域名。

```sh
cargo build --release --locked
./target/release/nifty up
```

没有配置时，打开 [本机控制台](http://127.0.0.1:17890)，填写域名、验证方式、业务端口和凭证，首次选择 **Staging** 再保存。已有 `nifty.toml` 时，`up` 会直接应用配置。

也可以复制 [nifty.example.toml](nifty.example.toml) 到 `nifty.toml`，替换域名和 Cloudflare Token。示例将外部 TCP 443 映射到本机 8443。相对路径以进程工作目录为准。请限制配置文件和私钥的读取权限。

**Staging 只切换签发环境**，程序仍会修改真实的 DNS 记录和路由器映射。确认签发成功、业务服务加载了证书，并用外部网络测试连通性后，再将 `acme.staging` 改为 `false`。测试证书不受普通浏览器信任。

| 命令 | 用途 |
| --- | --- |
| `nifty setup` | 仅运行配置界面，保存后另行启动 `up` |
| `nifty check` | 检查出口、网关、磁盘证书，并执行公网入站回连检测（有 UPnP 时临时借用高位端口并立即清理） |
| `nifty up` | 持续维护映射、DDNS、证书，提供本机 API 和 SSE |
| `nifty renew` | 单次检查和续签，使用 `renew --force` 强制签发 |

指定配置文件可用 `nifty --config /path/to/config.toml up`。同一套证书和端口只运行一个管理实例。用 Ctrl+C 或 SIGTERM 停止守护进程，给清理任务留出时间。

## 配置要点

- **DNS-01** 支持通配符。控制台列出 `dns-update 0.6.6` 的 78 个非测试后端。支持地址记录的后端还会维护 DDNS，可能替换同名 A 或 AAAA 记录。只有通配符时，会使用第一个去掉通配符的域名同步地址。
- **单值 TXT** `duck_dns`、`ddnss`、`free_my_ip` 和 `hurricane` 仅用于 DNS-01，不更新 A / AAAA。验证时会替换对应 TXT，完成后清空，请使用专用记录。不能同时验证共享同一记录的域名，例如根域名和它的通配符。
- **HTTP-01** 将 `[challenge]` 改为 `mode = "http01_standalone"` 并设置 `local_port = 0`，由 UPnP 临时借用外部 TCP 80。可删去整个 `[dns]` 并自行配置解析。禁用 UPnP 时要指定非零本机验证端口，自行确保公网 TCP 80 可达。IPv6 还需检查防火墙及 AAAA 记录。此模式不支持通配符。
- **端口映射** 支持 UPnP IGD 和 NAT-PMP/PCP 回退。`protocol` 可选 `tcp`、`udp`、`both`。有限业务租约的续租间隔取配置值和租期一半中的较小值。路由器接受映射并不能保证公网可达。
- **网络检查** 后台每轮检查出口。IPv4 DDNS 以 WAN 或 STUN 为准，只有 HTTP 返回地址时跳过 A 记录更新。`nifty check` 和控制台「立即 Check」还会请求 `ifconfig.co` 发起 TCP 回连，在本机临时监听并核验连接。回连结果仅随本次检查返回。
- **外部重载** 在根级设置 `reload_hook`，命令由 `sh -c` 执行，可读取环境变量 `NIFTY_CERT_PATH` 和 `NIFTY_KEY_PATH`。守护进程内执行失败会在下一次成功的证书检查时重试。重试标记不跨进程保存。单次 `renew` 返回重载错误时请检查并手动重载业务服务。
- **配置更新** 保存后可从 `GET /api/tasks` 或 `GET /api/events` 查看进度。响应里的 `applied` 表示已提交给运行时。若为 `boot_failed`，查看 Supervisor 的错误，修正后重新保存。新实例启动前会停止旧实例。修改 `api_bind` 需要重启，命令行 `--bind` 优先。控制面只应提供给可信本机用户。
- **旧版迁移** 文件中的 `[deploy].reload_hook` 读取时迁移为根级 `reload_hook`，旧的 `deploy_hook` 和 `check_local_port` 不再执行。配置入口为 `POST /api/config`，旧的 `/api/setup` 和 `/api/verify-dns` 已移除。

## 扩展 DNS 服务商

在控制台手动选择后端，或访问本机 `GET /api/providers` 查看完整列表。TOML 的 `[dns].provider` 使用返回的 `id`，例如 `huawei_cloud`、`baidu_cloud`、`volcengine`。字段见 `fields`，可选项见 `defaults`，所有密钥字段见 `secrets`。NS 自动识别仍覆盖 Cloudflare、阿里云、腾讯云和 Route 53。自定义 API 地址只应指向可信服务，更改地址时需要重新填写凭证。

DNS-01 和 DDNS 共用 [dns_providers!](src/workers/dns/providers.rs)。参考 `Cloudflare` 或 `Route53` 添加声明。`keys` 填必填的公开字段，`secrets` 指定密钥字段，`optional` 指定表单默认值，`bind` 指定变更后要求重填凭证的服务地址字段。

## Rust 嵌入

[Axum 示例](examples/embed_axum.rs) 用 `Nifty::start` 替代旧的 `AutoExpose` 启动流程。应用持有 `RunningService`，通过 `guard.resolver().server_config()` 获取可热更新证书的 TLS 配置，退出时等待 `guard.shutdown().await`。使用示例配置的 TCP 端口时，在未运行独立守护进程的情况下执行：

```sh
cargo run --locked --example embed_axum
```

示例通过 IPv4 提供 HTTP/1.1 over TLS。只嵌入库时可关闭默认 `cli` 特性。

### 接收任务事件

嵌入时可以直接注册 Tokio 有界通道。多个外部处理器可连续调用 `.handler(...)` 注册。下面的代码在启用计时器的 Tokio 运行时中执行。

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

对接 MQTT、NATS 或 Webhook 时，实现 [EventHandler::handle](src/events/delivery.rs) 即可使用自己的异步客户端。任务事件提供 `status`、`summary` 和可选的 `error`，保留 `message` 供 SSE 和日志使用。普通事件不带任务状态。事件可能包含域名、IP 和错误详情，只发送到可信后端。

每个处理器独立顺序处理事件，默认最多排队 256 条，可用 `.queue_capacity(n)` 调整。队列满时丢弃该处理器的新事件。单次投递超过 5 秒会取消，失败、超时和丢弃均记录告警。事件不持久化，默认不重试。服务正常关闭时最多等待 5 秒并发排空所有处理器队列。自行管理总线时可调用 `bus.flush_handlers().await?` 等待已入队的投递尝试完成，消息是否最终送达由处理器负责。

## 本地验证

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets --all-features
cargo check --locked --no-default-features --lib
```

测试使用模拟后端、临时目录和本地监听端口。实际部署还需核对路由器规则、权威 DNS 记录以及业务服务实际返回的证书。
