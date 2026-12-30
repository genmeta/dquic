# qconnection

顺序 TLS 成长与收发接线。连接资源由 `Paths` 与各组件持有，发送任务直接读取已发布的包空间。

## 组件归属

- `Paths`：持有 CID 注册表、包空间、恢复跟踪器、Puncher、路径表、验证、空闲计时和关闭状态。
- `Path` 通过 `is_active`、`enable`、`disable` 管理自身激活状态。握手确认时，选中的路径保持激活，其他路径开始验证。备用路径仍可发送 ACK、路径验证帧、心跳和关闭响应。调度器优先使用已验证的高优先级路径，待发送数据持续超过 1 MiB 时，每个基础 PTO 最多再启用一条路径。
- `Progress`：串行处理首次 Initial 接收、空间安装与退休、路径选择及握手确认。`qbase::handshake::HandshakeFacts` 在 InitialSpace 之前创建，由所有 CryptoStream、Progress 和路径拥塞控制器共享；多路径握手标志由它持有。
- `Spaces`：只发布可以发送的空间。Handshake keys 到达后安装 Handshake；客户端 Data 资源就绪后安装 Data，服务端在客户端 Finished 验证成功后安装 Data。
- `DataStreams` 持有连接级流控，在 STREAM 封装时预留和结算共享额度，接收 STREAM/RESET_STREAM 时记账，并处理 MAX_DATA/DATA_BLOCKED。构造时传入 `paths.metrics.clone()`，让调度器读取同一份待发送字节计数。
- ACK 生成日志持有本地 delay exponent；DataSpace 持有对端 exponent。growing 协程验证并分发参数，Paths 和 Burst 不保存参数表。
- `client_growing`、`server_growing`：消费 TLS 密钥和结果，组装组件，推进接收拓扑与关闭流程。
- 路径发送任务：每轮 Burst 直接读取已发布的空间，结合 ACK、路径验证、心跳、拥塞和反放大预算组包，再批量发送。路径激活通过 `Path::send_waker` 唤醒任务，调用者也可显式使用 `Paths::wake_all_to_send()`；首次 peer SCID 由 `Progress` 记录，CID cell 只唤醒等待该 CID 的选中路径。
- `Paths::add_path`、`get_or_create_path`：登记或复用同一 Pathway 的路径，启动该路径唯一的发送任务。`del_path` 删除路径并停止其任务。

## 全局入口

`qprotocol::Dock::global()` 提供唯一的 Dock/Topology；`QuicProtocol::global()` 返回其中的 QUIC 协议实例。

`qtransport::router::QuicRouter::global()` 首次取得时将自己接到全局协议收包入口；也可由外部用 connectless sender 创建独立 Router。全局 listener 通过 `take_connectless_packets()` 取得未知包 receiver。qprotocol 不反向依赖 qtransport。

路由表由 `Signpost` 索引，非空 CID 按 CID 查找，空 CID 按对端地址查找。`packet::channel::new()` 返回 `Inbox` 和 `RcvdPacket`：前者包含四级 sender，后者暴露 `initial / handshake / zero_rtt / one_rtt` 四个 typed receiver。`QuicRouter::insert` 插入路由并返回 `QuicRouterRegistry`，由 `LocalCids::clear` 或析构撤销本地 CID 与服务端 ODCID 路由；退休 CID 时不会删除指向另一组 channel 的新路由。`Way` 为 `(Pathway, Link)`；`ReceivedPacket` 用 `Option<usize>` 表示该包是否承担整个 datagram 的收包记账。

`qtransport::router::QuicRouterRegistry` 为 ArcLocalCids 提供 CID 占位注册、撤销和 NEW_CONNECTION_ID 可靠帧投递。服务端用 `insert(signpost, inbox, issued_cids)` 返回的 registry 构造 LocalCids；客户端用 `registry_on_issuing_scid` 构造 registry，无需插入 ODCID 路由。

## 使用

### 具名端点与匿名建连

`Endpoint`、`Option<Endpoint>` 及其 Arc 形式、`Anonymous` 均可通过 `.into()`
构造 `ArcQuicEndpoint`。所有端点统一调用 `ArcQuicEndpoint::connect(server_name)` 建连。
`QuicEndpointRegistry` 按 DNS 名共享具名端点，忽略 ASCII 大小写。首次注册的凭据会一直保留，
即使调用方释放所有句柄。换证前先调用 `endpoint.dismiss()` 注销并停止监听，再用新凭据构造端点。
旧句柄无法撤销或重新监听新的同名注册项。

`ArcQuicEndpoint::anonymous()`、`Anonymous.into()` 和两种 `None` 转换共享注册表中键为 `None` 的匿名端点。
`get(None)` 查询这个端点，调用 `dismiss()` 后再次构造会恢复默认配置。
`listener(None)` 用于没有 SNI 的连接，仅在恰好有一个端点监听时返回它。
只有具名端点可以监听。匿名端点调用 `listen` 会返回 `std::io::ErrorKind::Unsupported` 错误。
`listen` 回调只在握手成功时接收 `Accepted`；握手失败由内部记录日志并关闭清理，
不触发回调。`listen` 自身的 `Result` 仍用于报告本地监听配置错误。

匿名连接不提交客户端证书，但仍验证服务器名称、证书及 OCSP。匿名客户端的
`Connected.0` 为 None，服务端的 `Accepted.0` 为 None；客户端握手失败返回 Err，
无效凭据不会降级为匿名。连接的身份以握手结果为准。

端点字段私有，通过 `set_alpn(protocols)?` 配置 ALPN（同时用于客户端和服务端，默认 `h3`），
通过 `set_parameters(role, id, value)` 配置传输参数。取消尚未交付的 connect future
会请求连接关闭；客户端生命周期停止解析并按现有 Closing/Draining 流程清理路径和 CID。连接交付后
由连接句柄管理生命周期，包括匿名连接。

`ArcQuicEndpoint::keep_alive(duration)` 设置每条路径在有效活动后发送保活 PING 的时长，默认 60 秒。设置 `Duration::ZERO` 可关闭主动保活。客户端和服务端默认都宣告 60 秒的 `max_idle_timeout`。

同一端点的所有句柄共享配置。主动建连在首次轮询 `connect` 时读取配置，被动建连在处理 ClientHello 时读取配置。
修改 ALPN、密钥日志、保活时长和传输参数后无需重新调用 `listen`。再次监听会替换作用域和接收回调。
已读取配置的连接继续使用原来的设置。

### 本地多流文件传输测试

在 IPv4 loopback 上建立一条 QUIC 连接，同时打开 1024 条双向流，每条流从客户端
向服务端传输同一个 10 MiB 文件，总计 10 GiB。测试生成临时文件，读取后共享内容，
以 64 KiB 分块发送；每条流就绪后立即传输自己的数据，逐字节验证内容、长度和 EOF，
并逐流返回完成确认。结束时输出耗时和有效载荷吞吐量，删除临时文件并撤销 socket 注册。
使用仓库内的测试证书和系统 localhost 解析，不需要另外启动服务端。

此压力测试默认忽略，显式运行：

```sh
cargo test --release -p qconnection --test local_transfer -- --ignored --nocapture
```

默认传输超时为 600 秒，握手超时为 15 秒。可通过 `DQUIC_TEST_TIMEOUT_SECS`
调整传输超时。快速验证可以减少流数量（`1..=1024`，每条流仍传 10 MiB）：

```sh
DQUIC_TEST_STREAMS=4 cargo test -p qconnection --test local_transfer -- --ignored --nocapture
```

可运行的 client/server 示例见 [STUN 与 QUIC 打洞](examples/traversal/README.md)。examples 的 `network` 模块扫描网卡并配置 factory、bootstrap，随后由 Dock 自动探测和发布地址。客户端通过 `NameServices::global()?` 使用全局解析服务。`ArcConnection::validated_paths()` 提供已验证路径快照。

网络所有者通过 `Dock::global().use_socket(addr)` 创建常驻 socket；需要 STUN 探测时，先通过 `Dock::global().bootstrap4(nodes)`、`bootstrap6(nodes)` 分别配置所需地址族的远端节点，不需要时省略。迭代器元素分别为 `SocketAddrV4`、`SocketAddrV6`，每个方法保存全部输入，保留顺序和重复项；输入为空时仅清空本地址族数组。Dock 自动登记 STUN、Direct QUIC 和本地地址簿记录；内网与回环 self Link 登记为 FullCone。公网、内网统一保留 Direct(sock_addr)，取得 STUN 映射后再登记一个 Mediate(agent, outer)，即使是公网 IP、FullCone 或映射地址等于本地地址，也保留 agent 转发路径。对应地址族数组的首个节点作为 agent，NAT 分类沿它的 CHANGED-ADDRESS 找到同地址族的第二、第三个辅助节点；公网 socket 同样执行完整 NAT 探测，Candidate 使用实际分类结果，不根据分类结果撤销 Mediate。

初次探测完成后，每 20 秒向 agent 发送一次 Binding Request，响应等待最多 3 秒。连续失败 3 次撤销该映射的端点、QUIC 路由和 Candidate，保留本地通信记录并继续心跳；响应恢复后重新登记。映射变化时先撤销旧映射，再以已有 NAT 类型登记新映射。外部网卡发现通过 `with_socket_factory` 提供接口索引，默认值为 0。接收或 STUN 发送出现 socket 致命错误时停止接收和探测，撤销地址簿记录和协议路由，最后调用 `on_socket_closed`。临时 socket 通过 `Dock::global().ephemeral_socket(addr)` 创建，drop 后异步注销并释放，不启动自动探测和保活，不进入地址簿，也不调用关闭回调。

`ArcQuicEndpoint::connect(server_name)` 使用 `NameServices::global()?.resolve(&server_name, None, None)`。
每个成功后端交付一张完整的 `HashMap<HostId, AddrByIp>`，允许空表。`AddrByIp` 按本地 IP 分组，`None` 表示不限制出口。
每组 `AddrResult` 的 `addresses` 保留地址顺序和重复项，`expire_at` 表示整组的缓存期限。
系统解析、组播和手工映射返回的 `expire_at` 均为 `None`，表示调用方不应缓存这组地址。
系统域名交给 `getaddrinfo`，沿用系统超时和重试。
DHTTP 域名的数字后缀指定证书序号，普通域名的后缀指定端口。TLS 使用去掉后缀的主机名。

手工指定中转或测试地址时，调用 `NameServices::global()?.insert("localhost", std::iter::once(addr))`。
映射按完整查询名精确匹配，包括端口或 DHTTP 序号。命中时按给定顺序交付同一批中的所有匹配地址，地址族均不符时交付空表。
TLS 身份验证仍使用原域名。`services.insert("localhost", std::iter::empty())` 撤销映射，后续查询恢复系统或组播解析。

客户端在首个能创建路径的批次中优先选择主证书，再按序号升序尝试。后续批次仅补充同一主机的路径。
未指定本地 IP 时通过 `ArcAddrBook::matches` 配对，组播结果通过 `mdns_query(ip, ifindex)` 选择实际绑定。IPv6 链路本地地址的 scope ID 必须与接收接口索引一致。
流结束且没有可用路径时返回 `NoViablePath`。连接终止会释放未完成的解析流。

Endpoint 列表与 NAT 分类独立，outer 就绪即可用于普通通信。握手确认并交付连接后，客户端和服务端调用 `puncher.observe_addr_book(scopes, terminator)`。Puncher 等待打洞模式确定，启用后才订阅全局地址簿，按连接 scopes 过滤候选快照和后续变化。NAT 刷新与候选撤销只更新对应完整 Link 的通告和打洞事务，不自动退休已有路径。临时打洞 socket 不加入地址簿。

`ArcAddrBook::watch_endpoints()` 返回全量地址快照的 watch 接收端。先用 `borrow_and_update().clone()` 取当前列表，再等待 `changed()`。使用方按需过滤范围，处理前释放借用。

### mDNS

先配置 `RootCerts`，在长期运行的 Tokio 运行时内取得 `let services = NameServices::global()?;`。
网卡上线调用 `services.mdns().join(ifindex, ip)?`，地址退出调用 `services.mdns().leave(ifindex, ip)?`。
发送和收集共享 300 ms，正常发送但无人响应时交付空表。

收到 DHTTP 查询后，通过 `QuicEndpointRegistry::global().listener(Some(name))` 精确查询监听项。
仅当监听允许内网且入接口有有效的内网 Direct 绑定时，才用该监听项的 `Endpoint` 签发 E 记录。
地址可见。收到带签名记录时，dmns 先验签并核对证书域名和主机身份，验证失败的记录直接丢弃。
无签名记录可用于发现，建连时仍执行 TLS 身份验证。

### 底层接线

客户端调用者准备 TLS context、本地参数、Initial keys 和 `Paths`，向 Router 注册 SCID，并通过 `Paths::add_path` 添加可用路径。`client_growing` 接收同一份 `Paths`。服务端收到第一条 Initial 后创建 `Paths` 并添加来源路径；原始 DCID 仍由 listener 通过同一 Router 注册，listener 保留其 entry 至成长协程退出。

`Paths::new` 创建连接共享的 `ArcIdleTimer`。客户端在首次发包前、服务端在根据 SNI 选定端点后，调用 `set_local_timeout` 设置本端空闲超时和保活时长。双方校验对端的连接 ID 后，调用 `set_peer_timeout` 应用协商后的空闲超时，保留本端保活时长和已有活动记录。

任一路径成功接收并处理包都会重置连接空闲计时，包括 ACK-only 和 PING。本端首次发送 ack-eliciting 包以及每次收包后首次发送 ack-eliciting 包也会重置计时。发送纯 ACK 不影响计时。

每条路径的 `ArcHeartbeat` 独立记录有效活动，ACK-only 和 PING 不会延长保活窗口。握手确认时，已有路径调用 `ArcHeartbeat::start`，使用本端配置的保活时长。服务端此时已根据 SNI 选定监听端点。之后新增的路径在创建时启动心跳。心跳间隔默认 20 秒，按协商超时的三分之一缩短，最短 1 秒。非零超时不超过 1 秒时不启动心跳。路径退休时停止自己的心跳，连接关闭时取消空闲计时和全部心跳。

客户端和服务端都在创建连接任务时，将成长协程与 `recv::tick(paths.clone())` 放进同一个 `tokio::join!`。直接使用底层成长协程的调用者也需要这样接线；取消连接任务会同时取消 tick。

```rust,ignore
let (inbox, rcvd_pkt) = qtransport::packet::channel::new();
let router_registry = QuicRouter::global()
    .registry_on_issuing_scid(inbox, reliable_frames.clone());
let cid_registry = qconnection::CidRegistry::new(
    qconnection::ArcLocalCids::new(Role::Client, original_dcid, scid, router_registry),
    qconnection::ArcRemoteCids::client(original_dcid, reliable_frames.clone()),
);
let facts = Arc::new(qbase::handshake::HandshakeFacts::with_role(Role::Client));
let mpbuf_states = qrecovery::mphs::ArcMultiBufMap::new();
let initial_space = Arc::new(InitialSpace::new(
    scid, initial_keys, None, facts.clone(), mpbuf_states.clone(),
));
let paths = qconnection::Paths::new(
    initial_space.clone(), facts, mpbuf_states, cid_registry, reliable_frames,
);
paths.idle_timer().set_local_timeout(max_idle_timeout, defer_idle_timeout);

paths.add_path(pathway);
let tick = qconnection::recv::tick(paths.clone());
let growing = qconnection::client_growing(
    initial_space,
    server_name,
    client_params,
    paths,
    rcvd_pkt,
    tls,
    tokens,
    |result| {
        // 回调只调用一次：TLS 验证后交付身份和连接，失败时交付建连错误。
        deliver(result);
    },
);
tokio::spawn(async move { tokio::join!(growing, tick).0 });
```

服务端调用 `server_growing` 并从 SNI 注册项取得服务端参数。双方各自先创建 `param::Requirements`，客户端初始化原始 DCID；Initial 包解密和解析成功后，在交付 CRYPTO 数据前记录包头 SCID。双方参数齐备后构造 `param::ArcParameters`，由 growing 调用 `authenticate_cids(requirements)` 验证 CID，再将各参数分发到具体组件。Retry 的 CID 记录和校验接口已具备，完整 Retry 握手仍未接入。

## 阶段与退出

客户端首先启动 Initial 接收与 TLS/CRYPTO 接线。取得 Handshake keys 后才建立 Handshake space，退役 Initial CRYPTO 两端，启动 Handshake 收包及 CRYPTO 输入。TLS 输出任务等待各 level 的 CRYPTO stream 就绪，不负责组包或发送。

可靠帧队列、CID 管理和 Puncher 从连接创建起存在。server parameters 到达后创建 DataStreams 及其流控；1-RTT keys 到达后组装并发布客户端 Data space。TLS 验证完成后退役 Handshake CRYPTO recver 并交付应用连接。Handshake CRYPTO sender 保留 Finished 的恢复能力，直到 HANDSHAKE_DONE 才退休。客户端实际发送 Handshake 包后退役 Initial 包空间。

外层 select 覆盖每次 TLS 等待、HANDSHAKE_DONE 等待和成熟阶段，close 可在任一阶段打断成长。关闭只处理已经建立的空间，不为清理预建 Handshake 或 Data。

恢复跟踪器由 `Paths` 持有，与包空间一同安装和退休。各路径发送任务在被唤醒后重新读取已发布的空间，尚未发布的空间不参与组包。

Initial、Handshake、1-RTT 各自持有 typed receiver 并独立等待该空间密钥；没有统一 Packet 队列或中间分流任务。Closing 期间这些任务继续接收 CLOSE；Draining 结束后 growing 取消接收任务、淘汰密钥并释放 CID 与路由守卫。额外 ODCID entry 的拥有者在协程退出后释放它。

## 范围

### Puncher 接线

客户端和服务端默认声明 `enable_nat_traversal` 和 `active_candidate_limit`。调用 `endpoint.set_parameters(role, ParameterId::EnableNatTraversal, false)?` 可关闭指定角色的打洞。关闭后握手省略 `enable_nat_traversal`，仍发送已配置的 `active_candidate_limit`。连接不订阅候选，也不响应打洞帧。

本端启用时，每条连接只根据本次握手和认证后的 1-RTT 帧选择一次格式。

- 双方都声明打洞且都显式携带上限时，发送带 `retire_prior_to` 的 `NEW_CANDIDATE`。显式上限 2 也算声明。
- 双方都声明打洞，但任一端缺少上限时，沿用 `ADD_ADDRESS`。旧格式只显式撤销地址。接收窗口跳过队首连续撤销的序号，超出窗口的旧版通告直接忽略。
- 对端两个参数都缺失时，按普通 QUIC 传输，`connect` 和 `accept` 正常返回。收到合法的旧版 `ADD_ADDRESS` 后才启用旧格式。若 v0.12.0 对端一直没有候选可通告，本端也不会主动通告。
- 对端只发送上限时，关闭该连接的打洞。未发布的、在旧帧号中加入 `retire_prior_to` 的格式不在兼容范围内。

`Paths` 持有 `ArcPuncher`，复用连接的可靠帧队列。`ProbeEncoder` 持有共享 Spaces 和握手 CID 句柄，在实际编码时查找 Data space，复用其 1-RTT 密钥和包号。解密认证并完整解析后，连接将两种地址通告、`RETIRE_CANDIDATE` 和 `PUNCH_*` 帧交给 Puncher。`PUNCH_HELLO` 和 `PUNCH_DONE` 保留收到数据报时的实际 `Link`。连接关闭时取消打洞事务并释放临时 socket。

Puncher 不接收 STUN server 参数。应用在创建常驻 socket 前调用 `Dock::bootstrap4(nodes)`、`bootstrap6(nodes)`，对应地址族的节点供自动映射探测和 NAT 分类使用。`StunProtocol::global()` 不做 DNS 查询，`stun_servers4(&self)`、`stun_servers6(&self)` 分别返回 Arc<[SocketAddrV4]>、Arc<[SocketAddrV6]> 快照，未配置时为空数组；DNS 和接口发现由外部负责。动态打洞创建临时 socket 后，从同一 STUN 实例取得对应地址族数组的首个节点并主动探测其映射。打洞本地端口统一传 0，由系统分配。

接收流程当前先通过 `path_for` 取得或创建路径、记入接收字节，再进行解密认证。认证成功后才接纳新的被动路径（第 7 项）已回退，仍待后续处理。

ArcAddrBook 的 Candidate 订阅已接入客户端和服务端生命周期。地址撤销后的路径退休和恢复不由地址簿承担。

真实 UDP 测试覆盖匿名/双向身份、丢失 ServerHello/Finished、成熟后新增路径及接替原路径、流传输和 detached 任务释放。阶段测试覆盖 Handshake keys 前不创建 Handshake space，以及等待参数、1-RTT keys、HANDSHAKE_DONE 时关闭；交付时检查 Handshake recver 已退役而 sender 仍可用。

0-RTT、Retry、版本协商、Stateless Reset、Endpoint/listener 策略尚未接入。路由提供 0-RTT 队列，但成长协程尚未启用 0-RTT。
