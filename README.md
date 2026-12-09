# socksapi-selfhook

`socksapi-selfhook` 是一个同步 Rust 库，可为当前进程中新建的 IPv4 TCP 和 UDP socket 设置出站接口或路由标记。即使 socket 由第三方 crate 在后台线程创建，调用方也可以通过一个 guard 管理 hook。库本身无需 Tokio，workspace 中的 `frida-socket-demo` 使用 Tokio 验证 TCP 和 UDP 流量。

## 作为库接入

如果两个项目目录相邻，在消费方的 `Cargo.toml` 中加入依赖。

```toml
[dependencies]
socksapi-selfhook = { path = "../socksapi-selfhook" }
```

在启动需要指定出口的网络组件前安装 hook。下面用标准库创建 socket，工作线程返回后卸载 hook。

```rust
use socksapi_selfhook::{SocketHook, SocketOptions};
use std::{io, net::UdpSocket, thread};

fn main() -> io::Result<()> {
    let options = SocketOptions::default();
    let guard = SocketHook::install(options)?;
    let worker = thread::spawn(|| UdpSocket::bind(("127.0.0.1", 0)));
    let socket = worker.join().expect("socket worker panicked")?;
    drop(guard);
    println!("{}", socket.local_addr()?);
    Ok(())
}
```

Linux 的 `SocketOptions` 提供 `mark: Option<u32>` 和 `device: Option<String>`，默认均省略。Windows 使用 `index: u32` 指定 IPv4 出站接口，默认值 0 表示系统选路。

Windows x64 MSVC 的预构建 Gum devkit 使用静态 CRT。请在**消费方**的 `.cargo/config.toml` 配置构建目标和运行库。作为依赖引用此仓库时，Cargo 不会继承仓库内的配置。

```toml
[build]
target = "host-tuple"

[target.x86_64-pc-windows-msvc]
rustflags = ["-C", "target-feature=+crt-static"]
```

Hook 覆盖本进程经过 `libc.so.6!socket`（Linux glibc）或 `ws2_32.dll!WSASocketW`（Windows）的新建 IPv4 流式和数据报 socket。同一份库同时只允许一个 guard，重复安装返回 `AlreadyExists`。设置选项失败时，hook 关闭新句柄，创建方收到操作系统错误。需观测命中时，可用 `SocketHook::install_observed(options, sender)` 将成功配置的原始句柄发送到 `std::sync::mpsc::channel()`。句柄可能被复用，接收方不拥有它。长时间观测时需持续消费消息。

guard 析构时卸载监听器，已创建的 socket 保留选项。需要确保某批 socket 全部应用配置时，先等待创建完成再释放 guard。Gum 运行时在首次安装时初始化，保留至进程退出。

[独立消费示例](consumer/src/main.rs) 只依赖标准库和本库。运行 `cargo run --locked -p socket-hook-consumer` 可验证多线程创建、选项读回、错误传播和卸载。Windows 可追加 `-- <接口索引>`，Linux 可追加 `-- <网卡名>`。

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

[Windows 实现](src/windows.rs) 在 `WSASocketW` 入口筛选 IPv4 流式和数据报 socket，在匹配调用的返回回调中调用 `setsockopt(IP_UNICAST_IF)`。接口索引按网络字节序写入，在测试主机上按主机字节序读回。

两个客户端 socket 创建后，程序卸下 hook，把捕获的句柄与 Tokio 的原始句柄逐一核对，并通过 `getsockopt` 验证设置，然后才调用 `connect` 和发送数据。本例的覆盖范围是本进程中经过该 Winsock 入口的调用，demo 使用单线程 Tokio，库也支持其他线程并发创建 socket。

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

[CLI 入口](demo/src/main.rs) 依次准备目标、创建并核验客户端、执行探测。下表列出每个阶段持有的状态，以及允许进入下一阶段的条件。

| 环节 | 转换与约束 |
| --- | --- |
| [平台参数](demo/src/main.rs) | 解析成功后得到平台设置和可选 DNS 目标。Linux 选项用 `Option` 区分省略和显式零，每个选项只接受一次。安装 hook 时校验网卡名。 |
| [目标准备](demo/src/probe.rs) | `PreparedProbe::Echo` 持有已绑定、尚未启动回显任务的两个服务端，`Dns` 持有目标地址。一次探测消费一个准备好的目标和一组 `VerifiedClients`。 |
| [Hook 生命周期](src/hook.rs) | 安装成功后由 `SocketHook` 持有原生监听器引用，Gum 管理回调状态的生命周期。正常返回、提前退出和 future 取消均通过 Drop 卸载。 |
| [单次 socket 调用](src/hook.rs) | 进入时在 Gum 为本次调用分配的存储中记录筛选结果，返回时只处理匹配且创建成功的 socket。 |
| [客户端核验](demo/src/main.rs) | 按 Tokio 句柄核对成功通知并读回选项。缺少记录、设置失败或读回不符都会在发包前退出。TCP、UDP 都通过后才生成 `VerifiedClients`。 |
| [协议探测](demo/src/probe.rs) | 两种传输并发执行连接、发送、接收和验证。TCP 使用连接后返回的流，DNS over TCP 先读长度再读消息。每种传输独立进入成功、错误或四秒超时状态。程序依次报告 TCP 和 UDP，两者均成功才以零退出。 |
| [Linux 实验](tests/linux_routing.py) | 两进程按 `Ready.NAMESPACE → Ready.LINKS → Ready.DNS` 握手。每轮按客户端事务 ID 收齐 TCP 和 UDP 的 `CapturedQuery` 后核对接口。策略规则在第二轮后安装并保留到结束；客户端超时会被终止并回收。 |

运行 `cargo test --workspace --locked` 可检查多线程句柄匹配、设置失败和取消时卸载监听器。验证真实流量路径使用上面的六组双链路实验。
