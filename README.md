# socksapi-selfhook

这个 Rust demo 在 Windows 进程内用 Frida Gum 拦截 `ws2_32.dll!WSASocketW`，给 Tokio 创建的 IPv4 TCP 和 UDP socket 设置出站接口。Tokio 自己创建 socket，调用方只需在 hook 中拿到 Winsock 返回的句柄。

## 运行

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

## Hook 的位置

在 [src/main.rs](src/main.rs) 中，监听器在 `WSASocketW` 入口筛选 IPv4 流式和数据报 socket，在返回回调中调用 `setsockopt(IP_UNICAST_IF)`。接口索引按网络字节序写入，在测试主机上按主机字节序读回。

两个客户端 socket 创建后，程序卸下 hook，把捕获的句柄与 Tokio 的原始句柄逐一核对，并通过 `getsockopt` 验证设置，然后才调用 `connect` 和发送数据。本例的覆盖范围是本进程中经过该 Winsock 入口的调用，监听器按单线程顺序创建 socket 的场景编写。
