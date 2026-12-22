# qtransport

握手成功的 QUIC 连接 API 与数据传输组件。依赖 qtls、qprotocol、qbase、qrecovery、qcongestion；不依赖 qconnection。

## 应用 API

从 crate 根导入 `ArcConnection`、`StreamReader`、`StreamWriter`、`StreamId`、`ArcParameters`、`Role`、`VarInt`、`Error`、`StreamError`、`StopSending`、`CancelStream` 即可。

| 方法 | 结果与语义 |
| --- | --- |
| `alpn()` | 同步只读；ALPN 是协商选中的单个字节串 |
| `open_bi_stream().await` | `Result<Option<(StreamId, (StreamReader, StreamWriter))>, Error>` |
| `open_uni_stream().await` | `Result<Option<(StreamId, StreamWriter)>, Error>` |
| `accept_bi_stream().await` | `Result<(StreamId, (StreamReader, StreamWriter)), Error>` |
| `accept_uni_stream().await` | `Result<(StreamId, StreamReader), Error>` |
| `close(self, code, reason)` | 消费一个句柄，终止全部克隆与已有流的业务使用 |

流数量额度不足时 `open` 等待；`None` 只表示流编号耗尽。每个方向使用一个 `accept` 循环。
取消等待不取走流。正常流结束/重置不会关闭连接。关闭唤醒开流、接流及未完成流的读写等待者，保留原错误与固定参数。已收齐的流可继续读完至 EOF，已完成发送的流保留原终态。
使用独立读写端期间保留至少一个连接句柄；最后一个句柄释放会立即关闭流并通知生命周期驱动。Connection 只持有 DataStreams、ALPN 和关闭信号，协议任务持有各收发组件。

## 协议集成

这些模块是 qconnection 的构建接口，不是额外的应用连接 API：

| 模块 | 责任 |
| --- | --- |
| `space` | Initial/Handshake 使用 `Space<K>`；独立的 `DataSpace` 还持有 `DataStreams` 和 `ArcReliableFrames`，负责三类帧的恢复；分别实现 `ReceiveFrame<AckFrame>`，Data 内部处理密钥确认；ACK 延迟在帧解析时按对端指数解码；没有父级回指 |
| `keys` | Result<K, KeyRetired>、同步取材与退役、1-RTT 代次、认证与 AEAD 用量；OpenPacket、SealPacket、私有 open_with 包保护基础实现 |
| `packet` | qtls 密钥驱动的 `CipherPacket<H>` / `PlainPacket<H>`；`channel` 提供四个加密级别的 typed channel |
| `router` | Signpost → Inbox；CID registry、未知包 channel |
| `path` | 每路径一个 CC、路径验证/重试、反放大信用、按实例退役 |
| `send` | 每路径一个 Sender，分空间组包、Burst 批量提交 |
| `recv` | Initial/Handshake 与 1-RTT 收包、解密与帧分发。qconnection 启动 `tick(paths)` 驱动路径调度 |
| `send/write` | 四种包型共用的 Packet、含 datagram.msg 的 buffer、带约束和记录的 PacketWriter、消费式 seal |
| `qrecovery::journal` | 每个包号空间共享一份 `ArcSentJournal`，负责分配 PN、保存恢复帧和处理 ACK |

建立连接的外部驱动按以下顺序工作：

1. 使用 `let (inbox, rcvd_pkt) = packet::channel::new()` 创建四级 channel。通过 `router.insert(signpost, inbox, issued_cids)` 注册路由，用返回的 registry 构造 LocalCids，并将 `rcvd_pkt` 传给 qconnection。独立 Router 由调用者传入 connectless sender；全局 Router 的 listener 用 `take_connectless_packets()` 取得唯一 receiver。
2. growing 从 TLS 取得密钥后，创建 `ArcKeys::new(keys)` 或 `ArcOneRttKeys::from(material)`，Initial/Handshake 通过 `Space::new(epoch, keys)` 构造空间，Data 通过 `DataSpace::new(keys, streams, reliable_frames)` 构造。`try_get()` 返回 `Result<K, KeyRetired>`，密钥层不再维护 Pending 或 Waker，也不实现 Future。取得密钥后直接使用 opening/sealing；收包用具体解密函数接线。
3. `rcvd_pkt.initial / handshake / zero_rtt / one_rtt` 分别具有对应 header 类型。qconnection 启动 `qtransport::recv` 的接收循环，直接消费各空间的 typed receiver，完成解密、去重与完整帧解析后，再接纳路径、记账和投递帧；不经过统一 Packet 队列和二次分流。
4. 参数和 1-RTT 密钥就绪后构造 MaturePhase、streams/flow 和 Data 空间，再发布阶段并启动 Data 收包。`MaturePhase::new` 返回 `Arc<MaturePhase>`；从 Data 空间克隆 streams，将它与选定 ALPN、同一个关闭信号传给 `ArcConnection::new`。Connection 直接调用 streams 的开流/接流接口，不持有 DataSpace；构造函数不重复握手校验。
5. 每路径创建 Sender，传入 QuicProtocol、Pathway、CC、共享 AntiAmplifier 和 send_waker。Sender 不持有 Path、flow 或 keys；STREAM 源从 MaturePhase 取得发送流控，握手阶段无需预建零额度流控。外部闭包同步 try_get 密钥（Ok(keys) 可用，Err(KeyRetired) 禁止继续使用该层发送），向 assemble_initial_packet / assemble_handshake_packet / assemble_0rtt_packet / assemble_1rtt_packet 传入 header、journal、Constraints 和 Package 源；burst 收集批次，poll_send 提交，或用 run 驱动两者。
6. 应用关闭立即通知 DataStreams，并发送共享关闭信号；接收错误、对端 CLOSE 也通知生命周期驱动。qconnection 的 `Paths::finish` 终止 CRYPTO、streams 和连接流控，驱动 Closing/Draining；同一收包引擎继续解密，只投递 CLOSE。Closing/Draining 结束后 qconnection 取消四级接收任务、清理 CID registry 并释放路由守卫；最后一个 `Inbox` sender 释放后 receiver 关闭。

Initial/Handshake 实例、TLS、角色淘汰规则、关闭发送与定时器、CID/token 管理实例由外部驱动持有；QuicRouter 实现在 qtransport，支持独立实例和显式取得的全局实例。

路由保留 `Signpost` 和 `QuicRouterRegistry`，不包含 `QuicRouterComponent`、admissibility 或 handler。`Way = (Pathway, Link)`。`receive` 解析 datagram 并为同一连接的 CID 别名只记一次字节数；未知包直接 `try_send` 到 connectless channel。`packet::channel::Inbox` 将 Data packet 按 header 类型投递，满 channel 时直接丢包。

1-RTT 的 `PacketKeys` 只保存固定一代的双向包密钥、代次和共享的加密次数；头保护
`HeaderKeys { opening, sealing }` 在更新时保持不变，由 `ArcOneRttKeys` 共享持有。
`ArcOneRttKeys` 管理 `PacketKeyRing` 中各个 `PacketKeyState` 的代次记录、更新权限和淘汰，
`get()` 返回 `Result<keys::short::ArcKeys, PacketError>`，组合固定的头保护密钥和选定的 `Arc<PacketKeys>`，接近使用上限时
在允许的情况下更新。Data 密钥随最后一个持有者释放，不维护独立的退役状态；收发与恢复任务由连接生命周期停止。
`qtls::DirectionalKeys` 实现 `Open`、`Seal`；`ArcOneRttKeys` 实现 `Open`，负责接收时
选择旧代、当前代或验证下一代；固定的 `keys::short::ArcKeys` 实现 `Seal`，返回 `(u64, KeyPhaseBit)`。
Data 接收使用 `ArcOneRttKeys::open_packet` 产出 `PlainPacket<OneRttHeader>`，ACK 通过
管理器的 `on_ack` 授权后续更新。密钥层不接收 journal，也不分配包号。
`DataSpace::pn_and_keys()` 持有发送 journal 的 guard，先取得固定代次密钥，再调用
`SentJournal::next_pn()`；普通发送和打洞共用这一入口。组帧和加密不持有 journal 锁。
AEAD 用量在 `keys::short::ArcKeys::seal` 中以 `PacketKeys` 内的原子计数限制，未使用的密钥句柄不消耗加密次数；
同代的所有句柄共享限制，已经取得的旧代句柄也不能超限。
包密钥用一个 `VecDeque` 保存成对的 opening/sealing，发送快照持有队尾的 `Arc<PacketKeys>`，
`next_secret` 独立保存后续派生材料。主动更新直接派生一对入队；被动更新先临时派生，
认证成功才入队并推进 secret，失败不改变正式状态。双方同时更新时使用已有队尾 opening，
不重复入队。队列最多三对；收到新代认证包后，旧对按 3 PTO 淘汰。已领取包的密钥和相位固定，旧密文可以晚于新代包提交。
主动更新仅用 `can_update` 表示许可：qconnection 在握手确认时调用 `allow_update()`，实际更新
发送密钥后清零，当前非初始发送代次获 ACK 后重新开放。被动接收更新不受本地许可限制，
也不会因解密成功而重新开放许可。qconnection 的正式握手授权接线仍属于后续集成。
这不是 0-RTT 恢复材料；ticket/PSK 由 qtls 独立管理。

每个空间只有一个接收者，单 Path 只有一个发送 owner。路由和空间 channel 都有界，满时丢弃未处理密文；可靠帧已经交给组件后发生错误则关闭连接。CRYPTO 缓冲预算及队列等待寿命由 qconnection 的握手/TLS 驱动管理。发送侧已支持 0-RTT 包编码和 DATAGRAM 帧源；TLS 早期数据接受/拒绝及 DATAGRAM 的接收与应用 API 尚未接入，握手配置不得启用未接入能力。

实际接线与客户端/服务端 Space 淘汰时机见 [logic.md](../design/qtransport/logic.md)。本轮没有迁移 qconnection 的 Incoming/Connecting、Endpoint 交付及完整关闭流程，也没有修改旧版 qconnection。

## 与底层组件的兼容

- qtransport 导出的 `ArcParameters` 位于 `qbase::param`，由完整双方参数构造，同步只读。remembered 由它保存，CID 校验要求由握手阶段独立创建的 `Requirements` 保存；不再保留旧参数等待状态和连接错误状态。
- DataStreams 持有完整 ArcParameters，开流/接流直接读取本地和对端限额。关闭通过原有 input/output/listener 传播；Listener 管理 accept 的唤醒，不额外增加 DataStreams 关闭订阅或登记已移除的流端点。
- qprotocol 的 `poll_send` / `send` 接受一批 IoSlice，每项是一个 UDP datagram，返回成功提交的前缀数量。Sender 按累计 CC/反放大信用组包；部分成功保留原密文后缀，后续续发；Pending 不记账。每批上限复用 qudp::BATCH_SIZE。
- 一次非阻塞提交先借用本路径 CC，再按 Epoch 顺序借用涉及的 journal；成功前缀的 journal/反放大/CC 记账完成后释放数据锁。ACK 同样先借用接收路径 CC，再访问 journal；不增加空锁或 pending ACK。组包、加密、等待可写和发送回调都不持这些 guard。Space/Path 停止只更新状态并唤醒任务，已通过本轮许可检查的批次允许完成，后续提交清理停止层的 pending。
- 组包按 ACK → CRYPTO → Path 帧 → reliable frames → streams 依次读取异构 `Package` 源，不设来源配额；装不下的数据留待后续包。流数据通过已有 `Repeat` 使用剩余容量，不同流的公平调度由 streams 组件负责。发送等待只订阅本次阻塞所需的信号，避免退还流控信用导致空闲空转。
- 路径 CC 负责判丢和 PTO。路径退出时，CC 立即交回该路径尚未确认的数据。有健康路径可接手时，`Paths::schedule` 在首次 Data PTO 最多交回两个带恢复帧的原包，后续 PTO 交回余下的包。提前交接保留原包在 CC 中的在途记账。
- `pn_and_keys()` 在 journal 锁内检查控制包预留位、确定密钥代次并领取唯一 PN。领号后用 `has_capacity()` 判断能否携带恢复帧。普通记录或帧槽位用尽时，仍可组装 ACK、PING 和路径验证帧。组包和加密期间不持有 journal 锁。
- `on_sealed` 将每包的 `GuaranteedFrame` 存入共享帧队列。取消未提交的包会归还帧并记下跳过的 PN。ACK 可以早于提交结果到达，此时先确认帧，保留包的元数据直到提交完成。未分配的 PN 和仍在跳号记录中的 PN 不接受 ACK。
- `on_sent` 从成功提交时起计算三倍基础 PTO 的保留期。在途数据不会因包龄而重传或释放。`SentJournal::resend` 只在首次交回恢复帧时返回 `true`，因此重复通知、未提交的包和无恢复帧的包都不占交接名额。
- 已交回的原包和没有恢复帧的在途包保留到迟到 ACK 到达或记录到期。分配 PN、检查容量和处理完 ACK 时清理过期记录，容量不足时可提前释放这类记录。帧队列通常只回收连续的空前缀，达到容量上限时才整理被旧包挡住的空槽。
- qcongestion 按各路径发送队列中的位置间距判断包阈值丢失。Data ACK 在共享 journal 中只确认一次，随后各发送路径通过 `on_data_ack` 处理自己的包。只有收到 ACK 的路径可以采样 RTT，且该路径新确认的包中必须包含 ACK 指定的最大包号和至少一个 ack-eliciting 包。
- 实际发送先扣除反放大信用，再交给 CC 设置定时器；信用耗尽时暂停 PTO，收到新 datagram 恢复信用后重新设置。

## 验证

`cargo test -p qtransport -p qprotocol -p qrecovery -p qcongestion -p qbase -p qtls --offline`

`cargo clippy -p qtransport --all-targets --offline --no-deps -- -D warnings`

测试包含真实 qtls 密钥的流收发、本地 UDP 提交、关闭唤醒与终态端点、跳号/跨路径超越、重传流控记账、ACK/提交竞态、路径验证、去重认证、密钥更新与退役、组包容量及空闲任务让出。UDP 测试需要允许绑定本地 socket。完整 qconnection 握手/Closing 的接线与端到端互操作验收属于后续集成。
