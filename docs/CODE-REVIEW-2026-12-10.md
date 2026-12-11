# TrFileTransfer v2 全项目评审报告（第 10 轮核验）

| 项 | 内容 |
|------|------|
| 日期 | 2026-12-10 |
| 基线提交 | b65bbe2（main，评审期间工作区干净） |
| 范围 | 全项目：架构、传输正确性、安全、并发、测试、发布就绪度；重点核验第 9 轮（docs/CODE-REVIEW-2026-11-23.md）6×P1、20×P2、18×P3 修复是否真实落地 |
| 方法 | 实测 cargo test / clippy / release 构建；逐项回读源码核验修复点；生产代码 panic 面重算；抽查 unwrap_or_default 上下文、安全关键路径与文档数字 |
| 覆盖声明 | 本轮为「修复核验 + 定向抽查」，非 35,656 行逐行重审。未做：真实 C# 二进制互通复跑、断电耐久性实测、GUI 交互驱动、fuzz/渗透测试（既有证据引用见 §7） |

---

## 0. 结论摘要

- **无 P0。** 第 9 轮 6 个 P1 已在源码逐一确认修复（含判别测试命名与断言），本轮抽查未发现新的可远程触发的静默数据损坏或内存不安全问题。
- **发布判断：0.3.0 可面向局域网/小团队分发（GO，带条件）。** 条件项为 N-1 一处小修、2 项文档订正（N-3/N-6）与 1 次 cargo audit（N-4，见 §7），均非阻断项。
- 本轮新发现：1×P2（可观测性不一致）、5×P3（锁 expect 级联面、文档数字漂移、供应链审计缺席、上帝文件与 dist 直供、互通表述需加日期限定）。无新增 P1。

## 1. 实测基线（本轮运行，非文档转抄）

| 检查 | 结果 |
|------|------|
| cargo test --workspace | 退出码 0；各套件汇总相加 **363 passed / 0 failed**（含 trft-core 库 215、e2e 系列、trft-server web 24、CLI 退出码等）。与第 9 轮修复记录（§八:361）差 +2，已对上：git diff 4fb5399..HEAD 显示其后恰新增 2 个测试（crates/trft-core/tests/e2e_tcp.rs 的 chunked_recv_reports_single_progress_card 与 trft-gui 的 text_history_roundtrip_preserves_newlines_and_flags_truncation） |
| cargo build --release --workspace | 退出码 0；产物 trft.exe 9.5 MB、trft-gui.exe 23.1 MB、trft-server.exe 2.3 MB |
| cargo clippy --workspace --all-targets | **0 error**；warning 均为风格项（type_complexity、field_reassign_with_default、too_many_arguments、nonminimal_bool、needless_return 等；增量输出口径，不作精确排名断言）。输出按目标重复打印，唯一 warning 数不作精确断言；第 9 轮记录为 53 个 |
| TODO/FIXME/XXX/HACK/unimplemented!/todo! | 全仓 0 命中 |
| unsafe 块 | 全仓仅 3 处，均有界：crates/trft-core/src/publish.rs:30（MoveFileExW，宽字符串由 Path 构造并以 0 结尾）、crates/trft-gui/src/commands.rs:102（SetThreadExecutionState）、crates/trft-gui/src/main.rs:251（MessageBoxW）。无裸指针生命周期外溢 |
| cargo audit / cargo outdated | 本机未安装、CI 未配置；Cargo.lock 共 595 个包（含 Tauri 依赖树）。供应链审计未执行（见发现 N-4） |

规模基线：67 个 .rs 文件共 35,656 行。最大文件：transfer/cswire.rs 4,569 行、trft-gui/src/commands.rs 2,692 行、transfer/udp.rs 2,259 行、transfer/udt.rs 2,198 行、transfer/rudp.rs 1,857 行。

## 2. 第 9 轮 P1 核验（6/6 落地）

| 条目 | 核验结果 | 源码证据 |
|------|------|------|
| P1-1 RUDP 接收器单包即死 | ✅ 已修复 | 公共判定 crates/trft-core/src/transfer/udp.rs:36-39（10040/90/40/97/10054）；RUDP 服务端 crates/trft-core/src/transfer/rudp.rs:1488-1490 改走该判定继续收包；UDT 服务端 crates/trft-core/src/transfer/udt.rs:1664-1666 同口径；判别测试 udp.rs:1694 transient_udp_errors_are_classified |
| P1-2 UDT 握手 flight_flag 未钳制 | ✅ 已修复 | SendState::new 入口统一钳制 crates/trft-core/src/transfer/udt.rs:138（clamp(2, UDT_FLIGHT_FLAG)），ACK 路径另有钳制 udt.rs:540；判别测试 handshake_flow_window_is_clamped（udt.rs:2150，HS_RESP 报 i32::MAX 须钳到 25600），旧 ACK 测试 ack_flow_window_is_clamped 保留（udt.rs:2120） |
| P1-3 0x03「已完整」只核长度不比哈希 | ✅ 已修复 | CsResumeState 新增 verified_hash（crates/trft-core/src/transfer/cswire.rs:1239），赋值于 cswire.rs:2774，Done 分支比对在 cswire.rs:2491、不符时清会话按新传（cswire.rs:2518）；判别测试 crates/trft-core/tests/e2e_interop.rs:542 resume_done_must_match_hash_not_only_size |
| P1-4 0x04 读失败当不符删既有文件 | ✅ 已修复 | 增量复核改 spawn_blocking + ??（读失败报错保留文件）：cswire.rs:3073-3078（P1-4 注释 3073-3074，spawn_blocking 计算在 3076-3078），同方针先例见 0x03 路径 cswire.rs:2750-2752；sync_hash_of（cswire.rs:1400）返回 Option、读失败不写缓存/journal（注释 1398-1399，spawn_blocking 在 1426-1428）；P2-2 的追加前 sync_all 在同函数稍早处（cswire.rs:3066） |
| P1-5 分块空闲逐出删组装中半成品 | ✅ 已修复 | crates/trft-core/src/transfer/chunked.rs:182-202：TTL retain 跳过 assembling && !assembled 的组，try_lock 失败视同组装中；判别测试 ttl_eviction_skips_assembling_group（chunked.rs:1264） |
| P1-6 Web 上传无 fsync/写透发布 | ✅ 已修复 | crates/trft-server/src/lib.rs:964-967 发布前 flush + sync_all；退化拷贝分支另有 dst.sync_all（lib.rs:1014）。发布走 publish::move_noreplace（crates/trft-server/src/lib.rs:983，说明注释见 974-975） |

## 3. 第 9 轮 P2/P3 抽查（抽样全部落地，1 项部分落地）

已回读确认落地的样本：

- P2-2（0x02/0x04 发布前 sync_all）：chunked.rs:410、cswire.rs:2006/2373/2718/3017/3066、resume.rs:650 多处在位。
- P2-4（清单预算 + checked_add）：cswire.rs:2853、2857。
- P2-7（单向 UDP 按来源分桶）：udp.rs:110 MAX_SESSIONS_PER_PEER=8、udp.rs:789 逐出判定，测试 session_eviction_is_per_source（udp.rs:1712）。
- P2-9（QUIC 首字节读超时）：quic.rs:392-394（30s timeout 包 read_u8）。
- P2-19（0x03 offset==size 时 sync_all）：resume.rs:420-423，sync_all 已移出条件分支。
- P3-15（--bind 非法 panic）：crates/trft-server/src/main.rs parse_bind 改 Result，非法绑定 exit 2、运行异常 exit 1，含单测 invalid_bind_is_reported_as_error。
- P3-18（journal 攒批落盘）：提交 2532bd1 已落地并在本轮测试全绿范围内。

**部分落地一项：P2-20（连接任务 panic 隔离）。** C# 方言服务器已在收割处打印 JoinError（cswire.rs:1897-1901，「[连接任务异常]」）；但三处仍静默丢弃：rudp.rs:1479、udt.rs:1658、quic.rs:347 均为 while try_join_next().is_some() {} 直接抛弃结果。全仓无 catch_unwind。详见发现 N-1。

## 4. 生产代码 panic 面重算（本轮脚本实测）

方法：遍历 crates/*/src 共 48 文件，以首个 #[cfg(test)] 为界截断测试模块，统计生产区 unwrap/expect/panic!/unwrap_or_default。此为近似口径（模块内 #[cfg(test)] 子模块之后的 #[cfg(not(test))] 代码会被误截），用于量级判断。

| 指标 | 数量 | 主要分布 |
|------|------|------|
| unwrap() | 30 | trft-gui/src/main.rs 8、trft-server/src/lib.rs 5、protocol/rudp.rs 4、protocol/udp.rs 3、cli main.rs 2、crypto/cipher.rs 2、protocol/io.rs 2，其余零星 |
| expect( | 268 | cswire.rs 75、trft-gui/commands.rs 62、udt.rs 59、rudp.rs 40、compress.rs 4、chunked.rs 3、resume.rs 5 等 |
| panic! | 0 | — |
| unwrap_or_default() | 49 | commands.rs 19、trft-server lib.rs 10、cswire.rs 7（均为调用点；1398/3073 两行注释提及旧实现，因无点前缀不计入）、resume.rs 4、monitor.rs 2 等 |

抽查结论：

- unwrap_or_default 高风险候选经上下文核验均为良性回退：冲突改名取扩展名失败回空串（cswire.rs:171/190/200、monitor.rs:413）、0x0B 查询无 tracker 时回空区间（cswire.rs:1838）、空文件统计标签取名（resume.rs:806）、GUI 请求 Option 字段缺省（commands.rs 19 处，含 514/526/536/544 请求字段与 2540-2568 队列表格字段）、Web 端登录码缺失回空串后走恒时比对失败（trft-server/src/lib.rs:420）、CSRF Cookie/表单缺失回空串且有非空守卫（lib.rs:1127-1135）、目录列举失败回空表（lib.rs:532）、父路径缺失回空串走根视图（lib.rs:539/1103/1149）。cswire.rs 中 pairing_code.clone().unwrap_or_default()（1628/1646/3186 行）以空串为「未配置」哨兵，正确性依赖下游 fail-closed 设计（轮 6 已确立：任一侧要求配对码而另一侧未配置即拒绝），本轮未逐行追踪该调用链，建议维护者顺手加注释锚点。
- expect 中 195 处（73%）为 .lock().expect( 形式（脚本精确计数：commands.rs 57、udt.rs 53、cswire.rs 39、rudp.rs 34、devices.rs 6、progress.rs 3，main/state/server 各 1），如 cswire.rs:1838 tracker 锁、sync_hash_of 内同步缓存锁/journal 锁。风险不在 expect 本身，而在「持 std Mutex 期间 panic → 中毒 → 后续 expect 连锁 panic」。当前生产区 panic! 为 0 且未发现网络输入可达 panic，但缺少最后一道隔离（见 N-1/N-2）。

## 5. 安全与架构抽查（正向结论）

- 加密：cipher.rs:68 先验 HMAC tag（绑定 seq/iv）后解密；kdf.rs:55-56 ct_eq 走 subtle 恒时比较；HMAC 密钥长度不限、expect 安全（kdf.rs:49）。
- 更新器：update.rs:63 verify_strict 验签内嵌 ed25519 公钥；https 强制、明文仅回环（轮 9 复核结论仍成立，本轮抽查签名与 scheme 分支在位）。
- Web：会话 TTL 12h、容量 1024 满时 fail-closed 签发（trft-server/src/lib.rs:35-36、331-335），CSRF 双提交 + SameSite=Strict（既有测试覆盖）；本轮 web 套件 24 项全绿（含登录锁定、CSRF、穿越、慢速 body 408）。
- 架构：core 零 UI 依赖、GUI/CLI/server 共享逻辑层的分层成立（crates/trft-core/src/lib.rs 模块清单；crates/trft-core/Cargo.toml 依赖清单无任何 UI 栈，含 tokio/serde/quinn/rustls 等传输与加密栈）；Tauri CSP 收紧至 default-src self（tauri.conf.json）；前端 dist 四文件入库直供 frontendDist，无构建步骤校验 Rust 命令面与 JS 的一致性（见 N-5）。
- 已声明残余风险不变：单向 UDP 无认证、QUIC 无 --pin 不防主动 MITM、摘要缓存 FNV 非 MAC、无配对码时 LAN 可直发——均与既有文档登记一致，不重复计为缺陷。

## 6. 本轮发现（按严重度）

### N-1（P2，可观测性/故障隔离不一致）P2-20 未完全落地

- 证据：cswire.rs:1897-1901 已打印 JoinError；但 rudp.rs:1479、udt.rs:1658、quic.rs:347 仍静默吞 JoinError；全仓 catch_unwind 0 处。
- 影响：RUDP/UDT/QUIC 接收器内连接监督任务若 panic，日志无痕、UI 状态可能滞后（与 P2-20 原始风险同型，只是触发面已因 panic 面收敛而变小）。
- 修复建议：三处收割循环改为与 cswire 同口径打印 Err；如需更强隔离，再考虑接收任务级监督（catch_unwind 或外层 respawn）。成本约 10 行。

### N-2（P3，锁中毒级联）生产区 195 处 .lock().expect( 无中毒恢复

- 证据：§4 统计（生产区 expect 共 268 处，其中 .lock().expect( 195 处、占 73%：commands.rs 57、udt.rs 53、cswire.rs 39、rudp.rs 34，其余 73 处为长度/解析等不变式 expect）。
- 影响：当前无可达 panic 前提下风险低；但一旦某持锁路径新增 panic（如未来改动引入 unwrap），服务端状态锁中毒后所有后续连接连锁 panic，接收器「假运行」。
- 建议：对服务端状态类锁提供统一 helper：lock 后 match Poisoned 时 into_inner 恢复（或至少记录日志）。GUI 侧锁同理可顺手收敛。

### N-3（P3，文档数字漂移）

- docs/CODE-REVIEW-2026-11-23.md 同文档内 warning 数两处不一致：头部记 50、§八记 53。
- docs/REVIEW-LOG.md 头部「全程 0 警告」指 rustc 编译警告，与 clippy 风格警告口径不同，易误读；建议加注口径（rustc 0 / clippy 风格项另计）。
- TECH-STACK.md 里程碑表中的 75/121/128 等为各里程碑历史快照、无当前基线行；本轮实测 363 与轮 9 记录 361 仅差其后新增测试。建议在 TECH-STACK 补一行当前基线（363 passed、clippy 0 error）防后续漂移。

### N-4（P3，供应链）无自动化漏洞审计

- 现象：cargo audit 本机未装、CI（.github/workflows/ci.yml）无审计任务；Cargo.lock 595 包。
- 建议：CI 加每周 cargo audit（或 cargo deny），本地发布前跑一次。本轮不构成任何已知漏洞结论——是「未检查」而非「检查未过」。

### N-5（P3，可维护性）两个上帝文件 + dist 直供无校验

- cswire.rs 4,569 行集方言客户端/服务端/续传/同步/分块查询于一体，commands.rs 2,692 行集全部 GUI 命令。轮 9 之后每轮改动仍集中于此二文件，回归风险随体积上升。
- crates/trft-gui/dist 入库直供（tauri.conf.json frontendDist），所见提交 b65bbe2/c9aa866 直接改 dist/app.js 而无前端构建门；建议至少加一条冒烟：构建后比对 dist 关键函数与 commands.rs 命令名一致，或引入轻量前端构建（非必须）。

### N-6（P3，文档表述）互通声明需日期限定

- README.md:15「与原 C# 版 2.14 直接互传（实机双向验证）」与 docs/QA-RESULTS-2026-11-23.md:105「未覆盖 C# 2.14 客户端互通（宿主无 C# 侧二进制）」并存。核对 TECH-STACK.md §7.30（260-264 行）：2026-11-13 确有 C# 2.14.0.0 实机双向对打记录（明文/加密/目录/压缩 SHA-256 一致），故 README 声明有据、QA 文档仅表示该轮未复跑，不构成矛盾。建议 README 表述加日期「（2026-11-13 实机双向验证）」，避免读者误以为持续验证中。

## 7. 发布就绪度

判定：**GO（局域网/可信小团队分发，0.3.0）**，条件如下（均为非阻断建议，48 小时内可清）：

1. N-1 三处 JoinError 加日志（10 行级改动 + 一个人肉触发验证）。
2. N-6 README 互通表述加日期限定；N-3 补当前基线一行。
3. 发布前本机跑一次 cargo audit 并留存输出（N-4）。

不满足项提示：若改为面向公网陌生用户分发，需另行处理：代码签名（SmartScreen）、N-2 锁中毒恢复、单向 UDP 模式的显式风险提示文案复核。本轮未覆盖项：C# 真机互通复跑、GUI 交互全路径、跨机弱网实测、断电耐久复测——既有证据（QA-RESULTS 两份、CODE-REVIEW §4 复核区）本轮未推翻，但亦未重验。

## 8. 总评

这是本项目第 10 轮评审时序上的核验轮。结论：前 9 轮的纪律（发现即修 + 判别测试 + 全量回归）真实在册——6 个 P1 全部在源码与测试命名中可复核，抽样 P2/P3 无一落空，唯一的半成品是 P2-20 的日志一致性（N-1）。当前代码质量的主要风险已从「正确性/安全」转移到「体积与一致性」：两个上帝文件、零星文档数字漂移、无供应链审计。对 LAN 工具定位而言，0.3.0 达到可发布水准；建议将 N-1/N-3/N-6 作为发布前小修包处理，N-2/N-4/N-5 列入下一里程碑技术债清单。

---

附：本轮执行命令与结果索引

- cargo test --workspace → 363 passed / 0 failed（含各套件明细汇总）
- cargo build --release --workspace → exit 0，三产物在位
- cargo clippy --workspace --all-targets → 0 error，风格 warning
- grep TODO/FIXME 类 → 0 命中；grep catch_unwind（crates 源码）→ 0 命中
- 生产 panic 面脚本（48 src 文件、#[cfg(test)] 截断口径）→ unwrap 30 / expect 268 / panic! 0 / unwrap_or_default 49
- git log：基线 b65bbe2，轮 9 修复提交 4fb5399，其后 10 个提交均为 GUI 小修与文档（无核心协议再改动）
