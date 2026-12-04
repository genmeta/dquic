# ESP32-C3、ESP32-C6 / ESP-IDF 验证

工程位于 `dquic/esp-idf/`，与 `dquic/examples/`、`dquic/interop/` 平级。
保留独立 Cargo workspace，隔离 ESP-IDF 的工具链和目标配置，使用 `std`、
单线程 Tokio 和现有 `qrustls + ring`。包含三个可执行固件：

- `dependencies`：Tokio UDP 回环、带证书验证的 QUIC TLS 握手。
- `echo`：ESP UDP 后端的报文边界/截断/缓冲复用、32 位指标回绕及采样差值、完整 dquic 握手、一个双向流的回显及双向 FIN。
- `wifi`：SoftAP 网页配网、STA 自动重连、网络/IP 变化监听、双栈 STUN bootstrap、名称服务、根证书及裸 h3x HTTP/3 灯控。

两端均运行于同一芯片的 ESP-IDF/lwIP 回环接口。C3 使用官方 QEMU，
C6 使用 USB 连接的实物开发板；Wi-Fi 联网收发需要另行验证。

## 构建

需要 Rust 1.88.0 的 `rust-src`、Python 3.11、`ldproxy`、CMake 3、Ninja
和 libclang。目录中的 `rust-toolchain.toml` 固定 Rust 版本，`Cargo.lock`
固定 Rust 依赖。首次安装 SDK 应从非虚拟环境的 Python 启动，或使用已有
ESP-IDF 环境。SDK 和工具放在 `.embuild/`；完整首次安装建议预留至少 6 GiB。

```sh
cargo install ldproxy --locked
cd dquic/esp-idf
python3 tools/build.py dependencies
python3 tools/build.py echo
```

默认构建 C3；构建 C6 时增加芯片参数：

```sh
python3 tools/build.py dependencies esp32c6
python3 tools/build.py echo esp32c6
```

C3 的 Rust 目标为 `riscv32imc-esp-espidf`，C6 为
`riscv32imac-esp-espidf`。两者共用 Rust 工具链、SDK 和应用代码，生成的
SDK 配置分别存放在 `target/esp32c3/`、`target/esp32c6/`。

`build.py` 先构建 SDK，再让 ring 使用其 GCC。它还生成含绝对分区表路径的
本地 sdkconfig defaults。Rust 1.88 通过 `RUSTC_BOOTSTRAP=1` 使用 `build-std`；
应用代码使用稳定 Rust。使用该版本可避开本机较新 nightly 已复现的 ESP-IDF
`std`/libc 文件时间字段不兼容。

`.cargo/config.toml` 对此目标启用 `espidf_time64`，并为 Espressif GCC 14
补充与 `-mabi=ilp32` 一致的 `__ILP32__` 宏，供 ring 识别 CPU 字宽。
C 库关闭调试信息以控制临时磁盘占用；Rust ELF 保留调试信息。

## QEMU 执行

使用 ESP-IDF 官方安装器安装 `qemu-riscv32`，并满足本机动态库依赖。
安装与主机平台要求见 [ESP-IDF QEMU 指南](https://docs.espressif.com/projects/esp-idf/en/v5.4.2/esp32c3/api-guides/tools/qemu.html)。

使用 `.embuild/espressif/python_env/idf5.4_py3.11_env/bin/python` 运行：

```sh
python tools/qemu.py dependencies
python tools/qemu.py echo
```

这里的 `python` 指 SDK 的 Python 环境。脚本生成 4 MiB 完整 Flash 镜像，
使用 SDK 提供的 C3 revision 0.3 eFuse 默认值，禁用模拟网卡，并检查所有
成功标记以及 `Returned from app_main()`；超时或缺少标记返回失败。
串口日志与镜像在 `target/qemu/`。

本机已准备的临时工具可这样复跑：

```sh
export PATH="/private/tmp/dquic-esp-tools/bin:/private/tmp/dquic-wifi-tools/bin:$PATH"
export DYLD_LIBRARY_PATH="/private/tmp/dquic-esp-tools/qemu-libs/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
python3 tools/build.py echo
.embuild/espressif/python_env/idf5.4_py3.11_env/bin/python tools/qemu.py echo
```

临时目录可能在系统清理后消失；标准 SDK/工具安装可按前面的步骤重新准备。

## C6 Wi-Fi 配网与联网示例

```sh
python3 tools/build.py wifi esp32c6
python tools/flash.py wifi PORT
python tools/monitor.py PORT
```

`python` 指 SDK Python，`PORT` 使用 USB Serial/JTAG 串口，例如本次的
`/dev/cu.usbmodem1411401`。Wi-Fi 固件按体积优化构建 release，产物在
`target/wifi/riscv32imac-esp-espidf/release/`，使用 16 MiB Flash 分区表。
本机实测重新打开 USB 串口会触发一次设备复位；建议先打开监视器，再进行
手机配网。NVS 中保存的凭据不受普通复位影响。

配网使用 ESP-IDF Wi-Fi SoftAP、HTTP server 和一个固件内置网页。
不启用 Bluetooth/NimBLE，也不依赖官方配网 App 或 protocomm。
每台设备的热点密码在首次启动时由硬件熵源生成并保存到 NVS；
固件不包含家庭 Wi-Fi SSID、密码，也不打印收到的家庭 Wi-Fi 密码。

1. 在手机或电脑的 Wi-Fi 设置中连接 `DQUIC_` 开头的热点，输入串口
   `PROVISIONING: SoftAP` 一行的 `password`。提示没有互联网时选择继续连接。
2. 浏览器打开 **http://192.168.4.1**，无需 App，也无需等待自动弹窗。
3. 填写家里 **2.4 GHz Wi-Fi** 的名称和密码，点击“保存并连接”。
   支持开放网络（密码留空），SSID 按 UTF-8 字节数限制为 32。
4. 页面显示“已连接 Wi-Fi”和设备 IP 后，设备热点将在 15 秒内关闭。
   手机切回原 Wi-Fi；设备开始双栈 STUN 和 QUIC 初始化。
   失败时热点保持开启，页面显示原因码，可以重新提交。

首次切换到 SoftAP 固件会保持热点，等待网页提交配置，不删除旧 Wi-Fi 凭据。
完成一次网页配网后，凭据保存在 NVS，以后开机自动连接；启动时仍短暂提供配网页面，
拿到 IPv4 后自动关闭热点。已有凭据无法连接时，热点会保留，允许修改配置。
APSTA 配网时设备可能跟随路由器切换信道；手机若掉线，重新连接设备热点
并刷新页面即可。没有实现强制门户 DNS，使用上述 HTTP 地址访问。

重新配网：正常上电、等设备启动后，按住 **BOOT（GPIO9）至少 3 秒再松开**。
设备会重启并保持热点等待网页提交，热点名称和密码保持不变。
必须在松开后才重启，避免 [GPIO9 在复位时拉低进入下载模式](https://docs.espressif.com/projects/esptool/en/latest/esp32c6/advanced-topics/boot-mode-selection.html)。

需要彻底清除配置时，停止串口监视器并执行下列命令，再重新上电。
这会清除 Wi-Fi 凭据和设备热点密码；新热点密码从串口获取：

```sh
python -m esptool --chip esp32c6 --port PORT erase_region 0x9000 0x6000
```

联网流程：

- `WIFI_EVENT`、`IP_EVENT` 通过 Tokio watch 通知应用；定时复查处理 IPv6
  地址生命周期及绑定重试。IPv6 link-local 带接口 scope，全球地址取决于路由器 RA。
- Wi-Fi 关联或拿到 IP 都不表示公网可用。配网完成后，请求
  `http://www.msftconnecttest.com/connecttest.txt`，要求 HTTP 200 且正文严格
  匹配 `Microsoft Connect Test`；重定向、门户页、超时或正文异常均继续等待。
  原理见 [Microsoft NCSI](https://learn.microsoft.com/en-us/windows-server/networking/ncsi/ncsi-overview)。
  DNS 按系统超时结束，TCP/HTTP 阶段超时 8 秒；失败后定时重试。
  该检查证明探测点可达；若此域名被单独屏蔽也会等待，实际 UDP 通路由后续
  STUN 确认。探测不需要 TLS 校时，也不添加依赖。
- 首次探测成功后才初始化 RootCerts、NameService、地址簿发布及 Dock；
  初始化只执行一次，网络地址变化后重新探测，再登记新地址，保留已有 socket。
- 注册 `NameService::add(SystemDNS)`，分别查询 `nat.genmeta.net:20002` 的
  A、AAAA，调用 `bootstrap4`、`bootstrap6` 后，把已分配 IPv4、IPv6 地址
  以 UDP 4433 登记到 `Dock::use_socket`。此处是仓库的 dquic STUN 协议，
  不是 Google 等通用 RFC STUN 服务。
- DNS 暂时失败时重试，准备好 bootstrap 后再登记新 socket。同地址已存活的
  socket 直接复用；地址变化及 STUN 节点更新不主动关闭已有 socket。
  socket 的退出、路由撤销和资源回收沿用 dquic 原有的收发错误处理。
- 地址簿变化发布给已注册 NameService；串口打印本地/公网映射和 NAT 类型。
  SystemDNS 的发布操作为空实现，不会向公共 DNS 写记录。
- 使用现有 `examples/keychain/ca.der` 注册 RootCerts；SNTP 校时后启动
  示例身份 `localhost` 的 HTTP/3 灯控，携带样例证书、私钥及 OCSP。
  这些是仓库示例身份，接入实际服务时应换成对应的信任根和设备身份。
- HTTP/3 一次最多接纳一个已握手连接，限制流控窗口、请求头 2 KiB；
  两个双向请求流，三个 HTTP/3 必需单向流，QPACK 动态表容量为零。
  配网阶段与 QUIC 业务阶段错开，联网固件不启用回环测试的 SAR 熵源或编译时钟。

串口依次可见 `READY: SoftAP browser provisioning`、`PROVISIONING: complete`、
`NETWORK: addresses`、`NETWORK: Internet reachable (HTTP probe verified)`、
`NETWORK: RootCerts and SystemDNS registered`、`STUN: bootstrap4=... bootstrap6=...`、
`NETWORK: registered`，校时后显示 `READY: HTTP/3 lamp server`。
未获得 IPv6 地址或 STUN 服务没有 AAAA 时，相应列表为空，IPv4 可独立工作。
构建和配网就绪检查不等于已经验证真实 Wi-Fi、STUN 或 IPv6 公网连通性。

此前的 SoftAP 固件已在 C6 revision 0.2 / 16 MiB Flash 上验证网页配网和公网探测。
已用保存的凭据自动连接家庭 Wi-Fi，
验证公网 HTTP 探测通过之后才注册 RootCerts/SystemDNS，再完成双栈 bootstrap
解析、STA IPv4/link-local IPv6 socket 登记、SNTP 校时及公网 STUN 映射。
h3x HTTP/3 灯控已使用我们自己的 dquic+h3x 客户端完成实际 Wi-Fi 请求，
开灯/关灯均返回 HTTP/3 200，GPIO6 数字回读分别为 1/0。生成组件列表及最终 ELF
均检查过，不含 BT/NimBLE、wifi_provisioning 和 protocomm 驱动。

| 项目 | 实测/分区预算 |
| --- | --- |
| 旧版 debug 应用镜像 | 4,333,456 字节（4.133 MiB） |
| release 应用镜像（`z`、fat LTO） | 2,315,072 字节（2.208 MiB） |
| 相比 debug 版减少 | 2,018,384 字节（46.58%） |
| 系统区预留（应用前） | 64 KiB，含 bootloader、分区表、NVS 和 PHY 区域 |
| 16 MiB Flash 中应用分区剩余 | 14,396,608 字节（13.730 MiB） |
| 默认可分配堆总量 | 405,788 字节（396.3 KiB） |
| Wi-Fi 启动前空闲堆 | 320,696 字节（313.2 KiB） |
| HTTP/3 就绪时空闲堆 | 220,944 字节（215.8 KiB） |
| release 串行开关灯 20 次期间最低空闲堆 | 117,448 字节（114.7 KiB） |

同样使用 fat LTO 时，`s` 版应用镜像为 2,602,672 字节。
就绪时约有 180.5 KiB 总堆已占用，其中约 97.4 KiB 是从 Wi-Fi 启动前到灯控就绪的增量。
公网 IPv4 STUN 已收到映射及 NAT 类型；网络只分配了
IPv6 link-local 地址，IPv6 公网收发尚未验证。当前板上保留本版联网固件。
BOOT 长按入口已构建进固件，尚未进行人工按键验证。
日志和镜像仅保存在受 Git 忽略的 `target/hardware/esp32c6/`。

## HTTP/3 GPIO6 灯控

接线：**GPIO6 → 220 Ω 电阻 → LED 正极；LED 负极 → GND**。
上电默认低电平关灯。配置为输入输出模式，可读取 GPIO6 数字电平确认写入。
两条接口由 h3x core 直接处理，没有 Hyper、Axum 等 Web 框架：

| 请求 | 作用 | 成功正文 |
| --- | --- | --- |
| `POST /lamp/on` | GPIO6 高电平 | `{"lamp":"on","gpio":6,"level":1}` |
| `POST /lamp/off` | GPIO6 低电平 | `{"lamp":"off","gpio":6,"level":0}` |

未知路径返回 404，已知路径的其他方法返回 405（`Allow: POST`），非空请求体
返回 413，不改变灯状态。GPIO 写入/回读异常返回 500。连接最多保持 60 秒，
单次请求最多 8 秒。

在 dquic 仓库同级检出 h3x 的 `feat/esp_wifi` 分支。示例从 `../h3x` 读取
h3x 0.7.0，通过 `src/http3/transport.rs` 对接 dquic 0.8 的流接口。两个灯控
路由使用 h3x 的 `H3Connection` 和标准 `http::Request` / `Response`。
示例使用工作区的 `qbase` 和 `qrecovery`，使两个库共享 QUIC 类型及 TLS 依赖。

运行我们自己的 dquic+h3x 客户端（Mac Intel；其他主机替换原生 target）：

```sh
cd dquic/esp-idf
cargo run --locked --target x86_64-apple-darwin --features lamp-client --bin lamp-client -- 192.168.5.183:4433 on
cargo run --locked --target x86_64-apple-darwin --features lamp-client --bin lamp-client -- 192.168.5.183:4433 off
```

若在仓库根目录执行，给 Cargo 加 `--manifest-path dquic/esp-idf/Cargo.toml`，
避免选中不包含 `lamp-client` feature 的主 workspace。

IP 以串口 `NETWORK: IPv4` 为准。客户端显式绑定正确本地接口，保持 TLS
身份 `localhost` 并验证样例 CA，不关闭证书校验。客户端收到响应后发送并
确认 HTTP/3 GOAWAY，然后打印结果并退出。连续测试时由脚本在两次调用间
执行 `sleep 3`，为 C6 回收连接留出时间。电脑与 C6 需要能够相互访问。

本机真实 QUIC/HTTP3 回归同时覆盖开关灯、405、404、413、错误请求不写 GPIO，
以及连接终止错误一致性：

```sh
cargo test --locked --target x86_64-apple-darwin --features wifi --lib
```

本次标准 curl/ngtcp2 的报错已通过解密后的实际报文定位：握手后收到
`0x3d7e90`（dquic 的 IPv4 ADD_ADDRESS 打洞扩展），随后发回 transport
`FRAME_ENCODING_ERROR`。本示例用 `use_socket` 发布地址、启用打洞通告；
标准互操作程序使用 `ephemeral_socket`。因此此 P2P 配置使用上述自家客户端，
不能把 curl 的失败归为 HTTP/3 响应编码错误，亦未为适配 curl 修改任何库。
本地诊断记录仅保存在忽略目录中。

### 间歇性超时与内存修复

曾实板捕获客户端握手无 ACK，以及握手后请求无响应。原始只读 USB 日志随后
捕获 `memory allocation of 34816 bytes failed`、`abort()` 和 `SW_CPU` 自动重启。
对照同一固件 ELF 的崩溃栈，失败分配来自 h3x 的 `RingChannel::new`：
DHTTP 为 256 个待处理请求预分配队列，而灯控只允许两个请求流。
设备自动重启后还需重新完成联网检查；因此客户端可能在这期间握手超时。

h3x 0.7 由应用调用 `accept_bi()` 接收请求流，移除了这条后台请求队列。
此前在旧固件中将队列改为按需分配后，仍复现 16 KiB 分配失败及自动重启。
临时分配诊断与主机完整调用栈进一步定位到 `Paths::send_via`：每条路径预分配
256 个 `GuaranteedFrame` 临时槽，在 C6 上占 16 KiB。ESP 改为按需增长，
非 ESP 保留原来的预分配；不限制帧数量或改变收发/重传逻辑。
ESP 堆日志按默认分配能力统计总量、当前空闲、历史最低空闲和最大连续空闲块。
客户端区分 QUIC 握手与 HTTP/3 请求响应超时。如需解密
客户端抓包，可显式设置
`SSLKEYLOGFILE`；其中包含会话密钥，只保存在本地诊断目录。

ESP-IDF 的 UDP `sendto()` 在 Wi-Fi TX 缓冲暂满时也可能返回 `ENOMEM`。
ESP-IDF 上的 `UdpSocket::send().await` 遇到 `ENOMEM/ENOBUFS` 时等待 10 ms
再提交同一批报文。直接调用 `poll_send` 时按原有逻辑返回错误。见
[ESP-IDF lwIP 限制说明](https://docs.espressif.com/projects/esp-idf/en/release-v5.4/esp32c6/api-guides/lwip.html#limitations)。

### ESP 内存预算

以下为 ESP 专用默认值，非 ESP 平台保留原值。数据和记录按需分配；
流控额度不是预分配的 RAM，表中限制也不能直接相加当作总堆占用。

| 项目 | ESP 预算/行为 |
| --- | --- |
| CRYPTO 发送 | 每加密级别 16 KiB 滑动窗口，随连续 ACK 回收的数据前移 |
| CRYPTO 接收重组 | 前向跨度 16 KiB、最多 64 段，超过返回资源错误 |
| TLS 握手 / 待发 flight | 各 16 KiB |
| TLS 证书链 / OCSP / session | 12 KiB、最多 4 张证书 / 4 KiB / 4 KiB |
| TLS 输入与 ClientHello 转接缓冲 | 每协程 1536 字节，原为 4096 |
| DataStream 接收 | 默认每流 4 KiB；读取后保持约 4 KiB 滚动窗口，移除原约 2 MB 扩窗 |
| 默认连接额度 / 并发流 | 16 KiB / bidi 2、uni 3；灯控的 bidi 初始额度显式为 8 KiB |
| 发包记录（每 PN space） | 64 条；恢复帧记录阈值 256，跳过的 PN 记录 128；满后等待 ACK/回收 |
| 收包记录（每 PN space） | 64 个 ACK 区间，不是只记 64 个包 |
| 收包 inbox | 每包类型 8 项 |
| UDP 传输缓冲 | ESP 每次一报，接收 1536 字节，QUIC 组包暂用 1200 字节 |
| 收包帧解析 | 复用初始容量为 8 帧的临时缓冲，整包解析成功后再交付 |
| 路径发送临时帧数组 | 按需增长，移除 16 KiB 初始分配 |
| h3 帧缓冲 / 接收和发送 body 窗口 | 4 KiB / 2 KiB 和 4 KiB，DATA 按块读取 |
| h3 QPACK | 灯控宣告的解码表和阻塞流额度为 0。库的编码表、阻塞字段、待发反馈、未确认引用各有 4 KiB 预算 |
| 联网探测 | HTTP 读缓冲 512 字节，探测响应限 1 KiB |

CRYPTO 发送窗口用 `SendBuf::max_data` 表示右边界，`poll_write` 满窗时等待 ACK。
连续确认释放前缀后，CryptoStream 用回收的字节数调用 `extend()`，继续接收 TLS 输出。

此前烧录版已通过 C6 自检。实板 41 次请求（含两次空闲 65 秒后的重连）
均返回 200 且 GPIO6 回读正确，采集期间没有 OOM、超时或自动重启；退出
USB 日志读取后再执行一次开/关，均通过，最终 GPIO6 为低电平。主机基础/
恢复/TLS/连接回归 596 项、传输与 UDP 回归 237 项及裸 h3x HTTP/3 回归通过。
这些为本轮有界验证，日志保存在忽略目录，不能替代长期运行测试。

## C6 上板执行

使用原生 USB Serial/JTAG 接口，`sdkconfig.defaults.esp32c6` 将控制台输出到
同一 USB 端口。下面的 `python` 仍指 SDK Python；串口路径以实际枚举结果为准。
刷入前可用 `python -m esptool --port PORT flash_id` 确认芯片与 Flash 容量，
再用 `read_flash 0 SIZE backup.bin` 备份原固件。

```sh
python tools/flash.py dependencies /dev/cu.usbmodem142401
python tools/flash.py echo /dev/cu.usbmodem142401
```

脚本将所选 Rust ELF 转为镜像，按 SDK 生成的偏移写入 bootloader、分区表和
应用，然后复位并检查所有成功标记及 `Returned from app_main()`。串口记录、
应用镜像和烧录日志保存在 `target/hardware/esp32c6/`。分区及镜像仍使用
4 MiB 布局，也可用于实际 Flash 容量更大的板子。

### 2026-11-26 C6 实板结果

| 项目 | 结果 |
| --- | --- |
| 芯片 / Flash | ESP32-C6 revision 0.2 / 16 MiB |
| 目标 / SDK | `riscv32imac-esp-espidf` / ESP-IDF v5.4.2 |
| 依赖链固件 | 编译、链接、实板 UDP 回环与 QUIC TLS 握手通过 |
| dquic 固件 | 计数器回绕、UDP 边界/截断、证书验证握手、18 字节回显及双向 FIN 通过 |
| 正常退出 | 两份固件均出现 `Returned from app_main()` |
| 依赖链应用镜像 | 2,018,064 字节 |
| dquic 应用镜像 | 3,469,568 字节 |
| dquic 剩余堆 | 初始化 399,520 字节；最低 177,088 字节；完成时 197,760 字节 |

实板串口记录仅保存在本地 `target/hardware/esp32c6/`，分别为
`dependencies.txt` 和 `echo.txt`。该次验证结束时板上保留 `echo` 验证固件。
原始 16 MiB Flash 已备份到 `target/hardware/esp32c6/original-flash-16mb.bin`，
记录了 SHA-256，并通过 `esptool verify_flash` 与板上原始数据比对一致。
该备份仅保存在本机，受 Git 忽略规则保护。恢复命令为：

```sh
python -m esptool --chip esp32c6 --port /dev/cu.usbmodem142401 write_flash 0 target/hardware/esp32c6/original-flash-16mb.bin
```

增加 C6 构建选择后，默认 C3 的完整固件构建及 QEMU 回显回归均通过。

## 2026-11-26 C3 QEMU 验证结果

| 项目 | 结果 |
| --- | --- |
| 目标 | `riscv32imc-esp-espidf` / ESP32-C3 revision 0.3 |
| SDK / C 编译器 | ESP-IDF v5.4.2 / Espressif GCC 14.2.0 |
| Rust / 模拟器 | Rust 1.88.0 / Espressif QEMU 9.0.0 (`20240606`) |
| Tokio / Mio | 1.47.1 / 1.0.4 |
| TLS | qrustls 0.23.46 / ring 0.17.14 |
| 依赖链固件 | 编译、链接、QEMU 执行通过 |
| dquic 固件 | 编译、链接、QEMU 执行通过 |
| 回显 | 18 字节校验一致，双向 FIN，正常返回 |
| 依赖链应用镜像 | 2,072,064 字节 |
| dquic 应用镜像 | 3,534,128 字节 |
| dquic 仿真剩余堆 | 初始化约 247 KiB；最低约 26 KiB；完成时约 48 KiB |

完整串口记录仅保存在本地 `target/qemu/dependencies.log` 和
`target/qemu/echo.log`。Flash 分区表与 SDK 生成结果已比较一致。
镜像大小对应上述验证构建，不是去除所有可选功能后的最小体积。

桌面验证覆盖 `qudp` 20 项、连接/密钥 17 项、计数器 8 项、流发送 14 项、
解析器 7 项。指标切换到 `AtomicUsize` 后重跑了计数器和流发送的 22 项，
并重编译、运行了 C3 回显固件。接收预算改为 1536 后，`qbase`、`qudp`、
`qprotocol` 的桌面回归共 471 项通过，C3 固件再次通过回显验证。
GRO 容量与截断修正后，`qudp` / `qprotocol` 的本机 118 项测试和 C3 回显通过。
Linux 后端及 15/32/64 段聚合测试通过交叉类型检查；测试链接遇到本机 Zig
不支持的 Cortex-A53 链接参数，Linux 的实际 GRO 收发未运行。Windows
UDP 后端在此前已通过交叉编译，运行时收发测试未在本机执行。
桌面入口为 `src/loopback.rs`，由外层 `dquic` 包注册为 example，
与固件入口通过 `mod echo;` 共用同目录的回显代码。在仓库根运行：

```sh
cargo run -p dquic --example esp-loopback
```

## 使用范围

- ESP UDP 后端要求绑定具体本地 IP，接口索引为零；不支持通配绑定或通过
  packet-info 指定另一源地址。不支持的请求返回明确错误。
- 单报文默认预算和本端 `MaxUdpPayloadSize` 默认值均为 1536 字节。
  ESP 每次处理一个 UDP 报文，Dock 接收缓冲为 1536 字节。Linux/Android
  开启 GRO 时，每槽按内核 64 段上限分配 `1536 * 64`，8 槽共 768 KiB；
  其他无 GRO 的桌面后端为 8 槽、共 12 KiB。聚合容量与发送 burst 的
  8 包上限独立，`udp_offload_opt` 保持默认开启。GRO 段长直接写入
  `Line.seg_size`，不额外处理截断前缀。仍检查 `MSG_TRUNC`，将较小调用方
  缓冲或超长报文导致的截断内容整包丢弃。示例同时缩小流控窗口和并发流数，
  见 `src/echo.rs`。
- 连接指标使用 `AtomicUsize`，累计 ACK 字节数允许回绕。采样增量使用
  `current.wrapping_sub(previous)`；C3/C6 上两次采样之间须少于 4 GiB。
  pending/inflight 各自需能由 `usize` 表示。密钥安全限制仍使用 64 位计数。
- 验证固件把编译时间设为测试时钟，并在无 Wi-Fi 的回环测试中启用 SAR
  熵源。实际联网应用需要自己的时间同步和熵源初始化；Wi-Fi/BT 与 SAR
  熵源的使用约束见 [Espressif RNG 文档](https://docs.espressif.com/projects/esp-idf/en/v5.4.2/esp32c3/api-reference/system/random.html)。
- 主任务栈配置为 64 KiB，Tokio 阻塞任务栈为 8 KiB。最低堆余量来自同芯片
  双端回环，C3 使用 QEMU、C6 使用实板，均不包含 Wi-Fi。实物 Wi-Fi、吞吐、丢包、NAT 穿越、迁移、
  断线重连和长期运行尚未验证。
