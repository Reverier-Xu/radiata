# 公共 API 迁移说明

## 1. 无失败配置 setter

`RecoveryConfig` 与 `TraceMetadataLimits` 已在各自构造时校验，`NodeConfig` 不再重复返回 `Result`：

- `NodeConfig::with_recovery_policy(RecoveryConfig) -> Self`（原 `Result<Self>`）
- `NodeConfig::with_trace_metadata_limits(TraceMetadataLimits) -> Self`（原 `Result<Self>`）

迁移时删除对应的 `?` / `.unwrap()`：

```rust
let config = NodeConfig::new()
  .with_recovery_policy(recovery)
  .with_trace_metadata_limits(limits);
```

## 2. 借用式 accessor 与 `tokio::join!` / `tokio::spawn`

`node/api.rs` 中的资源 accessor 方法由消费 `self` 改为借用 `&self`，可重复使用同一个 accessor：

`Members::{get,list}`、`Resources::{get,list,select,put,put_expected,delete}`、`Listeners::{create,delete,list}`、`Sessions::list`、`Topology::list`、`Trust::list`、`Credentials::{issue,rotate}`、`Routes::get`、`Triggers::{register_time,register_event,remove}`。

- 同一 accessor 可并发发起多个调用（如 `tokio::join!(resources.get(...), resources.list(...))`），不再需要为每次调用重新构造 accessor。
- 返回的 future 现在借用 accessor（此前调用消费 accessor，future 拥有它并可为 `'static`）；在 `tokio::spawn` 或 `'static` 任务中必须把 accessor 本体移入任务，不能只传 `&node` 或临时 accessor，否则会因借用生命周期不足而编译失败：

```rust
let resources = node.resources();
let task = tokio::spawn(async move { resources.put(write).await });
let outcome = task.await??.wait().await?;
```

- `Task<T>` 的 `id`、`kind`、`status` 对所有 `T` 可用；`TaskResult` 是 crate 内部的 sealed trait，未公开，下游无法引用或将其写入泛型 bound，`wait` 仅对内置结果类型可用。`Tasks::wait` 与 `Task::wait` 在已订阅后即使任务被历史淘汰仍保留结果；从未观察且已被淘汰的任务返回 `NotFound`。

## 3. `TransportStream` 自动 blanket impl

`TransportStream` 现在对所有满足 `AsyncRead + AsyncWrite + Debug + Unpin + Send + 'static` 的类型自动实现。迁移时删除手写的空标记实现：

```rust
// 删除：
// impl TransportStream for IpcStream {}

// 满足上述约束的流可直接装箱，不再需要只为标记 trait 存在的 newtype：
let stream: Box<dyn TransportStream> = Box::new(stream);
```

风险：下游已存在的显式 `impl TransportStream for MyStream` 会与 blanket impl 冲突（编译错误），必须移除；若 newtype 仍用于适配 I/O，只需保留其 `AsyncRead`/`AsyncWrite` 实现。

## 4. `FeatureTag::SESSION_CORE`

新增公开关联常量 `FeatureTag::SESSION_CORE`，表示内置 session-core 特性。原代码中解析字符串的写法可替换为常量，`FeatureTag::parse` 仍可用：

```rust
// 迁移前
let tag = FeatureTag::parse("radiata.woooo.tech/features/session-core")?;
// 迁移后
let tag = FeatureTag::SESSION_CORE;
```

## 5. `register_default` 幂等性与调用方冲突

- `ExtensionRegistry::register_default(&mut self)` 与 `CryptoRegistry::register_default(&self)` 改为幂等补齐缺失的内置项，不覆盖已有注册；`NodeBuilder::start` 每次仍会调用 `register_default`，因此手动预装后再启动不再产生 `Conflict`。
- 调用方在自有域名下重复注册同名项仍按 `insert_once` 规则返回 `ErrorKind::Conflict`。
- 向保留的内置域名注册仍被拒绝并返回 `ErrorKind::InvalidInput`；显式配置的 route policy 未注册时在启动阶段返回 `ErrorKind::InvalidInput`（不再延迟到数据面或误报内部错误）。

## 6. 类型化错误与容量边界

- `NodeConfig` 的队列/任务槽位数量除拒绝 0 外，还拒绝超过 `tokio::sync::Semaphore::MAX_PERMITS` 的值，返回 `ErrorKind::InvalidInput`：`with_session_queue_limits`（messages 计数）、`with_task_reconcile_slots`、`with_task_reconcile_extension_slots`、`with_task_reconcile_controller_slots`。这避免了运行时构造 Tokio semaphore/channel 时 panic。
- 触发器（时间与事件共用）每节点最多 256 个名称；满容量时注册新名称在返回的任务 `wait()` 上以 `ErrorKind::ResourceExhausted` 失败。已存在名称仍可替换或删除。此前允许无限登记、仅每轮评估前 256 条。另：未声明时区的 `sched` 表达式一直使用设备本地时区，本次仅修正文档，行为未变。
- `PageSpec::first` / `PageSpec::after` 现在在构造时将大于 64 的 `limit` 截断到共享上限（仍拒绝 0）；返回页大小的上限行为与之前一致。
- `OutboundStream::send_sync` 现在保留准入拒绝的原始 `ErrorKind`，不再把 `InvalidInput`、`ShuttingDown` 等折叠为 `Internal`，也不再把路由解析/策略失败统一改写为 `RouteUnavailable`；例如未注册的路由策略为 `InvalidInput`、调用方路径的首跳无可用会话为 `RouteUnavailable`、调用方路径中的未知后续跳为 `NotFound`、策略自身错误保留其 kind。

## 7. 显式 `StoreRequirements` 与 factory 生命周期

- `DurabilityLevel` 新增 `Ephemeral`（该枚举仍为 `#[non_exhaustive]`）。
- 新增 `StoreRequirements::ephemeral_metadata()`：在保留全部 metadata 能力要求的同时将持久性要求设为 `Ephemeral`。
- `radiata::extension::StorageFactory` 新增默认方法 `metadata_requirements(&self) -> StoreRequirements`，默认要求持久 metadata。`StoreCapabilities::satisfies` 现为公开方法。节点和存储契约套件在打开 metadata store 时先读取 factory 声明的要求，打开后验证 `capabilities().satisfies(...)`。能力不足时，`NodeBuilder::start` 返回 `ErrorKind::UnsupportedCapability`；测试工具 `run_storage_contract` 则以该错误触发 panic，不返回 `Result`。
- 声明易失能力的自定义 factory 必须重写 `metadata_requirements` 返回 `StoreRequirements::ephemeral_metadata()`。包装其他 factory 时，如需沿用其持久性要求，请同时转发 `metadata_requirements` 和 `open`。
- `adapters::memory_store()` 现在显式声明为易失存储：其状态只与 factory 或已打开的 store 同寿命，不再声称 `OsCrashDurable`。`open<'a>(&'a self, requirements)` 的 future 借用 factory，factory 与打开的 store 共享底层状态。该内置内存存储仅用于测试和本地调试，不适用于生产；生产节点应使用默认 `redb` 特性提供的持久后端 `adapters::redb_store`。

## 8. `KemKeyPair` 构造

新增 `radiata::extension::KemKeyPair::new(secret: KemSecretKey, public: KemPublicKey) -> Result<Self>`，供外部 `KemScheme::generate_keypair` 组装自有关键材料；构造时校验二者算法标识一致，不一致返回 `ErrorKind::InvalidInput`。`secret()` / `public()` 访问器不变：

```rust
let pair = KemKeyPair::new(secret, public)?;
```

注意：注册自定义 KEM 只影响节点的 `CryptoRegistry`，不改变 TLS provider 或其 cipher suites。

## 9. 文件密钥存储升级

`adapters::file_key_store` 使用目录内的 `.custody.lock` 协调并发访问和中断恢复。即使只读取密钥，进程也需要对该锁文件的读写权限。升级时先停止访问同一目录的旧版进程，再启动新版；不要在运行期间删除或替换锁文件。
