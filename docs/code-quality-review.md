# Radiata 代码质量与 API 审计

基线：`main@4f309d5`。**基线结论：NOT-PASS**。这是修复前的审计记录，不是当前版本的通过证明。除特别注明外，路径相对于 `crates/radiata/src/`，行号以该提交为准。并发风险由执行顺序推导，并非全部经过复现。五个只读审查分区覆盖身份和协议、连接和数据面、元数据收敛、存储和执行、公共 API 与跨模块扫描；部分大分区只审查了重点路径。

## 设计取舍

- 保留领域模块自持的 metadata family、任务策略、事件、编解码和 factory。允许独立业务有相似代码，不为去重引入薄封装。共享的是必须一致的业务决定，不是外观相同的语句。
- 在拥有状态的模块建立不变量。下游直接消费上游的结果，不用特殊分支补救上游表达能力不足。执行所有权、可淘汰的观察历史和可重建的派生状态要分开。
- 变更追溯、API 差异及版本演进交给 Git、GitHub Actions 和外部检查。不维护重复的字节金向量、完整签名清单或错误文案钉子。保留能证明原子性、取消、崩溃恢复、资源释放、授权、错误传播、收敛和一次性交付的行为证据。
- 近几次变更中，领域声明归位（`c29a259`）、删重复测试（`822964f`）、移除完整 API 快照（`07fe823`）、模拟器独立（`cf5a406`）和术语统一（`4f309d5`）方向合理。不建议重写架构。

## 优先修复：正确性与所有权

| ID | 基线证据 | 风险与修复目标 |
|---|---|---|
| P1-01 | `task/mod.rs:814,916,1126`、`node/api.rs:436` | 等待者已观察到终态，仍需二次查表取输出。按准入顺序淘汰时，慢任务刚成功就可能被清掉。已订阅的等待者应持有结果，历史查询仍有界，凭证只能领取一次。 |
| P1-02 | `runtime/task_manager.rs:847,1088,1239,1313` | leave 已替换身份和拆网，关闭决策却依赖可淘汰记录。让完成报告直接传递生命周期决定，保留晚到观察者失败时的成功语义。 |
| P1-03 | `keys/file.rs:59,247,440` | 50 ms 空文件不能证明写者死亡。原子发布或互斥所有权必须覆盖文件创建、写入、恢复和错误清理。`tests/key_store.rs:148` 的 `join!` 对同步写入不产生真正并行。 |
| P1-04 | `keys/metadata.rs:137,326` | 跨异步读取的缓存回填可能晚于删除。必须有明确的加载、发布和删除顺序；运行时可达交错需验证。 |
| P1-05 | `keys/metadata.rs:174,244,357` | 未决对账被误报为损坏，使调用者的 Unknown 分支不可达。保留不确定性，区分矛盾证据。 |
| P1-06 | `identity/lifecycle.rs:465,491`、`identity/leave.rs:611` | 首次创建、恢复和替换对算法一致性的判定不同。在创建结果进入身份记录时统一判定。 |
| P1-07 | `identity/leave.rs:633,741`、`identity/deletion.rs:76` | 旧 handle 被复用时，交换并清理后才发现不能删除。不可逆操作前应明确替换所需的身份独立性。 |
| P1-08 | `storage/redb/store.rs:489,562,589,645` | 同一交易 ID 的多个执行共用可覆盖的登记，提前解除对账或 flush 等待。按执行计数或持有独立登记。 |
| P1-09 | `runtime/task_effects/listener.rs:72,147,202`、`runtime/listeners.rs:105` | 先启动 accept 再执行可失败的准备，失败后可能遗留监听；停止只 abort 不等待。绑定、登记、释放应由同一生命周期控制。 |
| P1-10 | `session/stream.rs:622,662,703`、`runtime/dial.rs:104` | `()` 同时表示发布成功、失败和交叉拨号。传递真实的注册结果。 |
| P1-11 | `session/inbound.rs:250,325`、`routing/forward.rs:150,304,374` | 后续转发和清理必须保持建立记录时的会话归属；不要把 trace 标识等同于执行所有权。 |
| P1-12 | `resource/retention.rs:88,207`、`resource/lane.rs:65`、`reconcile/plane.rs:1146,1189` | 容量清理可淘汰未过期删除记录，派生修复只识别时间过期，可能重新写入并追加 feed。让回收和修复使用一致的决定，不能把从未见过的删除当成回收。 |
| P1-13 | `reconcile/plane.rs:574,684,720` | 异步扫描前消费强制扫描和待修复集合，失败后可能失去重试。成功后再确认，保留并发新增工作。 |
| P1-14 | `trigger/mod.rs:126,530,643` | 只执行前 256 条，但允许无限登记。新名称在写入边界遵守容量，满额时仍允许替换。 |
| P1-15 | `trigger/mod.rs:174,784` | 调度器保存捕获自身状态的回调，形成 Arc 环。只捕获发送端及声明数据。 |

## API 人体工学与横向质量

| 优先级 / 维度 | 基线证据 | 建议 |
|---|---|---|
| P1 扩展可用性 | `crypto.rs:142,268`、`lib.rs:157` | 外部 `KemScheme` 无法组装 `KemKeyPair`。提供消费自有密钥的构造入口；说明注册 KEM 不改变 TLS provider。 |
| P1 能力语义 | `lib.rs:201`、`provider.rs:193,210`、`storage/memory.rs:101` | 内存存储声明 `OsCrashDurable`，无法表达真实寿命。应允许明确选择易失存储，不降低默认持久要求，不按 factory 类型特殊处理。 |
| P1 数值边界 | `config.rs:205,376`、`runtime/task_manager.rs:79`、`session/queue.rs:111` | 仅拒绝零值不能保证 Tokio 可表示该容量。配置形成时排除会 panic 的值。 |
| P1 有损转换 | `packet/mod.rs:357,870`、`runtime/packets.rs:157,326` | `send_sync` 将本地 InvalidInput、ShuttingDown 等映射成 Internal。分离 wire 状态转换和本地错误。 |
| P1 有界性 | `resource/feed.rs:421,456` | 首次 next 物化整个匹配历史；只检查递增而非连续。按有界批次扫描，保留消费和扫描位置，缺失历史不得静默跳过。 |
| P2 薄封装 | `transport/registry.rs:194`、`examples/chat/src/unix_transport.rs:54` | 空标记 trait 使外部流需要手写 IO 转发。允许破坏性变更时考虑 blanket impl，评估已有显式 impl 冲突。 |
| P2 生命周期 | `extension_registry.rs:123,424`、`node/builder.rs:63` | 手动默认安装后 start 再次安装必然冲突。默认安装应有唯一所有者。显式路由策略应在启动时解析，不能把合法 defer 诊断成未注册。 |
| P2 配置 | `config.rs:196,281,340` | 已验证领域值的无失败 setter 不应要求多余的 `?`。改变签名前评估调用方兼容性。 |
| P2 访问器 | `node/api.rs:51,416`、`task/mod.rs:954,1074` | 统一考虑 accessor 重用与 spawn 生命周期；不依赖解码的 Task 方法无需私有类型约束。 |
| P2 取消与观察 | `node/event.rs:147,191`、`node/handle.rs:101`、`node/revision.rs:55` | 取消 recv 后 try_recv 不应永久 Empty；新订阅应以创建时的版本为基准。 |
| P2 重复及特判 | `resource/select.rs:40,62`、`view.rs:58`、`runtime/views/session.rs:14` | 同一资源的查询和事件应共享保留标签解析；PageSpec 自身应持有合法上限。独立原始输入边界仍自持约束。 |
| P2 过度抽象 | `extension_registry.rs:79,530,624` | 仅构建期间写入的 hook、reconciler 使用普通 map；保留确有后期注册的 protocol 同步。 |
| P2 字符串 | `protocol/feature.rs:44`、`examples/{chat,cluster}/src/main.rs` | 外部接入确实需要的 session-core 标识由领域所有者公开，避免示例复制内部字符串。 |

## 基线证据与缺口

| 声明 | 关键断言 | 可定位测试 | 结果 |
|---|---|---|---|
| 默认注册和覆盖 | 显式 transport 覆盖有效 | `caller_registration_serves_the_builtin_scheme_over_the_caller_medium` | PASS |
| 模拟器独立 | 工作区执行固定矩阵及种子回放 | `simulation_network_fault_matrix_gate`、`simulation_network_fault_matrix_replay_exact_seed` | 有空跑步骤及 manifest 警告 |
| 恢复调度 | shutdown 等待拨号结束，panic 后释放槽位 | `shutdown_aborts_and_awaits_an_in_flight_recovery_dial`、`a_panicking_transport_future_releases_its_recovery_slot` | PASS |
| 内置算法和 TLS | 签名、封装往返，TLS 1.3 和指定组 | `ml_dsa_65_signs_and_verifies_with_deterministic_seed`、`ml_kem_768_encapsulates_and_decapsulates`、`tls_transport_provider_offers_only_tls13_cipher_suites` | 内置通过，外部 KEM 构造缺口 |
| 任务和资源 | 历史淘汰、过期清理 | `terminal_history_eviction_shapes_get_wait_and_status`、`a_swept_removal_row_never_resurrects` | 未证明活跃等待者和容量清理的交错 |
| 外部 API | 外部调用编译 | `tests/public_api.rs` | 独立 ABI 工具不可用 |

基线 `tombi format --check`、nightly rustfmt、workspace check、clippy 均通过。全特性锁定测试 1038 通过、0 失败、19 忽略，`crates/simulation/Cargo.toml:11-12` 有两条未使用依赖警告。soak、evidence-validator、simulation-artifacts、1000 个模拟种子和 7 项 fuzz 回放通过；本机缺少 `cargo-public-api` 和 `cargo-fuzz`，ABI 和 live fuzz 未完成。

`verify-simulation-artifacts.sh:15` 的旧 golden fixture 过滤实际执行零项，应删除，不恢复金向量。`verify-release.sh` 对已删除的 `static_invariants.rs`、ABI 快照等说明过期。`fuzz_adapters.rs:343,431` 将成功提交后的验证失败静默丢弃，应区别于 fixture 无法初始化。逐步收缩 `tests/public_api.rs` 的逐签名枚举、`tests/public_abi.rs` 的历史名称清单、任务目录副本及精确错误文案断言，不删除真实行为验证。

## 修复顺序

先处理任务结果和生命周期、密钥和存储执行所有权、监听和会话，再处理回收与收敛、触发器、公开能力和错误语义；最后收敛 API 噪声与验证脚本。优先改源头，不以扩大历史、延长 timeout、增加重复校验或下游补丁代替修复。
