# socksapi-selfhook

这个 Rust demo 用 Frida Gum 拦截本进程内 Tokio 创建 IPv4 TCP 和 UDP socket 的调用。Windows 通过 `IP_UNICAST_IF` 指定出站接口，Linux 通过 `SO_MARK` 参与策略路由，通过 `SO_BINDTODEVICE` 绑定网卡。两端都在联网前核对 hook 捕获的句柄，并从 Tokio 的 socket 读回选项。

## Windows 运行方式

实测平台为 Windows 11 x64。构建需要 Rust MSVC 工具链、Visual Studio C++ Build Tools、Windows SDK 和供 bindgen 使用的 libclang。项目使用 `x86_64-pc-windows-msvc` 目标和静态 MSVC 运行库。`frida-gum` 首次构建时会下载原生 Gum devkit。

在项目根目录打开 PowerShell。先运行本机回显测试，确认 hook 捕获了两个 socket，并且 TCP 和 UDP 都能收发数据。

```powershell
cargo run --locked
```

要验证出站接口，选择一个能通过 TCP 和 UDP 的 53 端口回答查询的 IPv4 DNS 服务器。对同一服务器先使用系统默认选路（索引 `0`），再使用指定接口。

```powershell
Get-NetIPInterface -AddressFamily IPv4 | Format-Table ifIndex, InterfaceAlias, ConnectionState
$ifIndex = Read-Host "输入待测网卡的 ifIndex"
$dns = Read-Host "输入 DNS 服务器的 IPv4 地址"
cargo run --locked -- 0 $dns
cargo run --locked -- $ifIndex $dns
```

每次运行都通过 TCP 和 UDP 查询 `example.com` 的 A 记录。输出先列出两个 socket 的句柄和读回的接口索引，收到匹配的 DNS 响应后再打印源地址和目标地址。每种传输限时 4 秒，任一失败都会以非零状态退出。

## Windows 实测

| 访问同一 DNS 服务器时的接口选择 | TCP | UDP |
| --- | --- | --- |
| 系统默认选路 | 查询成功，源地址属于以太网 | 查询成功，源地址属于以太网 |
| 指定以太网 | 查询成功，源地址属于以太网 | 查询成功，源地址属于以太网 |
| 指定没有目标路由的隧道或回环接口 | 网络不可达（10051） | 网络不可达（10051） |

切回以太网后，两项查询再次成功。这次验证依据是 DNS 往返、源地址和接口切换对照，未在物理网卡上抓包。

## Windows hook 的位置

[Windows 实现](src/windows.rs) 在 `WSASocketW` 入口筛选 IPv4 流式和数据报 socket，在返回回调中调用 `setsockopt(IP_UNICAST_IF)`。接口索引按网络字节序写入，在测试主机上按主机字节序读回。

两个客户端 socket 创建后，程序卸下 hook，把捕获的句柄与 Tokio 的原始句柄逐一核对，并通过 `getsockopt` 验证设置，然后才调用 `connect` 和发送数据。本例的覆盖范围是本进程中经过该 Winsock 入口的调用，监听器按单线程顺序创建 socket 的场景编写。

## Linux 运行方式

[Linux 实现](src/linux.rs) 拦截当前进程的 `libc.so.6!socket`。返回回调对新建的 fd 设置选项，覆盖本例中 Tokio 在单线程运行时创建 socket 的路径。实测环境为 WSL2、AlmaLinux 10.1 x86_64（glibc）和 Linux 6.6.87.2。

无参数运行 `cargo run --locked` 可做本机回显验证。指定 `--dns <IPv4>` 可用 TCP 和 UDP 查询该服务器 53 端口的 `example.com` A 记录。可独立添加以下选项。

- `--mark <数值>` 设置 `SO_MARK`，接受十进制或带 `0x` 前缀的十六进制。设置 mark 需要 `CAP_NET_ADMIN`，Linux 5.17 起也接受 `CAP_NET_RAW`。[socket(7)](https://man7.org/linux/man-pages/man7/socket.7.html)
- `--device <接口名>` 设置 `SO_BINDTODEVICE`。使用当前网络命名空间内的接口名。

### 复现双链路实验

构建需要 Rust、原生 C/C++ 工具链和 libclang，首次构建会下载 Gum devkit。实验脚本需要 Python 3.12+、iproute2，以及创建网络命名空间、veth 和抓包 socket 的权限。在项目根目录运行以下命令。

```bash
cargo build --locked --target-dir target
host=$(rustc -vV | sed -n 's/^host: //p')
sudo python3 tests/linux_routing.py "target/$host/debug/frida-socket-demo"
```

[实验脚本](tests/linux_routing.py) 将客户端与 DNS 服务端分别放进临时网络命名空间，用两对 veth 连接它们。主路由表优先选择 A，也有一条经 B 到同一目标的路由。表 100 选择 B。所有查询都访问同一地址。服务端用 `AF_PACKET` 捕获查询，通过 DNS 事务 ID 匹配本轮客户端，再核对实际入接口。

| 客户端设置 | 策略规则 | 对端实收 TCP / UDP |
| --- | --- | --- |
| 默认 | 尚未添加 | A / A |
| 仅 `--mark 0x42` | 尚未添加 | A / A |
| 仅 `--mark 0x42` | `fwmark 0x42 lookup 100` | B / B |
| 仅 `--device pathB`，mark 读回为 0 | 同上 | B / B |
| `--mark 0x42 --device pathB` | 同上 | B / B |
| 恢复默认，两个选项均省略 | 同上 | A / A |

六组 TCP 和 UDP 查询都收到有效 DNS 响应。客户端退出后，实验创建的命名空间、路由和接口随脚本结束释放。

## 状态转换与验证

[CLI 入口](src/main.rs) 依次准备目标、创建并核验客户端、执行探测。下表列出每个阶段持有的状态，以及允许进入下一阶段的条件。

| 环节 | 转换与约束 |
| --- | --- |
| [Linux 参数](src/linux.rs) / [Windows 参数](src/windows.rs) | 解析成功后得到平台设置和可选 DNS 目标。Linux 选项用 `Option` 区分省略和显式零，每个选项只接受一次。参数错误在创建 socket 前返回。 |
| [目标准备](src/probe.rs) | `PreparedProbe::Echo` 持有已绑定、尚未启动回显任务的两个服务端，`Dns` 持有目标地址。一次探测消费一个准备好的目标和一组 `VerifiedClients`。 |
| [Hook 生命周期](src/hook.rs) | attach 成功后由 `AttachedHook` 持有监听器，同时借用观察器。创建客户端的作用域结束时先 detach，包括提前返回和 future 取消。 |
| [单次 socket 调用](src/hook.rs) | 进入时把 `Configure` 或 `Ignore` 压栈，返回时弹出对应决定。只有需配置且创建成功的句柄才会记录选项写入结果。此配对用于单线程创建路径。 |
| [客户端核验](src/hook.rs) | 按 Tokio 句柄检查最近一次设置结果并读回选项。缺少记录、设置失败或读回不符都会在发包前退出。TCP、UDP 都通过后才生成 `VerifiedClients`。 |
| [协议探测](src/probe.rs) | 两种传输并发执行连接、发送、接收和验证。TCP 使用连接后返回的流，DNS over TCP 先读长度再读消息。每种传输独立进入成功、错误或四秒超时状态。程序依次报告 TCP 和 UDP，两者均成功才以零退出。 |
| [Linux 实验](tests/linux_routing.py) | 两进程按 `Ready.NAMESPACE → Ready.LINKS → Ready.DNS` 握手。每轮按客户端事务 ID 收齐 TCP 和 UDP 的 `CapturedQuery` 后核对接口。策略规则在第二轮后安装并保留到结束；客户端超时会被终止并回收。 |

运行 `cargo test --locked` 可检查回调配对和取消时卸载监听器。验证真实流量路径使用上面的六组双链路实验。
