# LinkHub

用于 NetworkManager Wi-Fi 热点和有线/USB 网卡共享的 GTK4 客户端查看器，以及按设备配置 VPN 绕过的系统服务。界面和主服务以 C 编写，namespace 后端使用 Python 3 标准库。

- `nmctl-gtk4`：普通用户运行，通过 libnm 发现 Wi-Fi 和有线共享接口，通过 libnl/nl80211 直接读取无线客户端，不调用 `iw`。
- `nmctl-daemon`：通过系统 D-Bus 接收路由操作，以 Polkit 验证请求方；仅后台服务拥有网络管理权限。

![LinkHub 界面截图](docs/images/linkhub.png)

## 编译与运行

Debian 开发依赖：

```sh
sudo apt install build-essential meson ninja-build pkg-config \
    libgtk-4-dev libnm-dev libnl-3-dev libnl-genl-3-dev libnl-route-3-dev \
    libpolkit-gobject-1-dev libjson-glib-dev libcurl4-openssl-dev \
    libnetfilter-conntrack-dev iproute2 nftables conntrack dnsmasq-base libcap2-bin wireguard-tools ca-certificates python3 procps util-linux
meson setup build --prefix=/usr
meson compile -C build
meson test -C build --print-errorlogs
```

需要 GTK 4.10+、libnm 1.30+。界面只使用 GTK4，不依赖 libadwaita。

安装、启动后台，再以普通用户打开界面：

```sh
sudo meson install -C build
sudo systemctl daemon-reload
sudo systemctl enable --now nmctl-daemon.service
# 已安装旧版本时，安装后还需重启服务以加载新程序：
sudo systemctl restart nmctl-daemon.service
nmctl-gtk4
```

系统需要运行 NetworkManager、系统 D-Bus、Polkit，并在桌面会话中运行 Polkit 认证代理。安装文件包含 systemd 服务、D-Bus 激活与访问策略、Polkit action、桌面启动器。只允许管理员拥有服务总线名称；修改操作使用请求者的唯一 D-Bus 名称进行授权，不能由客户端伪造用户身份。

首次切换由 Polkit 检查 `org.nmctl.manage-bypass` 授权，默认活动会话需管理员认证。成功后，后台按发起请求的 **系统 D-Bus 唯一连接名** 保留授权，同一个界面连接后续切换不同设备均可复用，不再受 Polkit 临时授权缓存期限影响。取消或失败的认证不保留授权；网络规则安装失败不撤销已经获得的操作授权，重试无需重复认证。

授权仅保存在后台内存中，覆盖本次界面连接内的直连/VPN 管理操作。关闭界面、进程退出、D-Bus 连接断开或后台重启后失效；重新打开界面时重新经 Polkit 检查。不同连接（包括同一用户另开的界面）分别授权，不能使用调用参数伪造其他连接的身份。每次操作仍验证共享接口、设备关联/邻居映射及策略资源。后台记录授权结果，不保存密码。

`.policy` 中的 `auth_admin_keep` 仍可让 Polkit 在短时间内复用首次检查的认证，但它本身无法保证整个界面生命周期只认证一次。更新连接级授权功能需要重新安装并重启 `nmctl-daemon`；仅复制 `.policy` 文件不足以启用该功能。日志首次显示 `phase=authorization source=polkit`，后续应显示 `source=connection-cache`，界面退出时记录 `authorization-cache revoked`。

只读查询与界面演示不需要安装后台：

```sh
./build/nmctl-daemon --probe wlp3s0
./build/nmctl-daemon --probe-wired enx00e04c0b4440
./build/nmctl-gtk4
./build/nmctl-gtk4 --demo
```

`--probe` 使用与界面相同的 C 查询代码，不需要 root（前提是运行环境允许访问 Netlink）。没有后台服务时，界面仍可显示设备，但无法修改路由。`--demo` 使用明确标注的演示数据，不访问网络服务或修改规则。

## 显示信息

“有线共享 / Wi-Fi 热点”标题左侧显示实心三角形：`▼` 表示展开，`▶` 表示收起。点击标题或用键盘激活可切换设备列表；各接口独立，自动刷新保留本次界面的展开状态，重新打开默认展开。收起不停止后台采样，也不改变设备网络模式。

自动刷新按接口和 MAC 复用分组、设备行及按钮，仅更新变化的内容；设备上下线时才增删控件。保留列表的滚动位置和仍存在的按钮焦点，布局完成后恢复位置，避免跳回第一行。设备减少或收起分组导致内容变短时，滚动位置限制在新的有效范围内。

设备条目采用两行紧凑布局：第一行是名称、彩色网络状态与 LinkHub 配置，第二行是 IP 地址，右侧为切换按钮。将鼠标停在设备信息区域，可查看实际转发 IPv4/IPv6 及证据时间、MAC/接口、厂商/类型、连接信息、累计流量、实时速度和链路速率；这些详情通过 tooltip 展示并随采样更新。

Wi-Fi 和有线设备均需要有效 IPv4 邻居地址才能切换；仅有 DHCP 租约、失败的邻居记录或仅 IPv6 地址时，按钮禁用，并显示“等待设备地址（IPv4）”。后台再次校验，地址失效时返回明确提示，不调用网络配置后端，也不清除流量证据。`LinkHub：直连 / VPN · 待应用` 表示保存了选择但独立网络尚未就绪；后台通过 `Applied` 和 `PendingCount` 区分已应用与待应用，维护刷新期间持续提示待应用数量。后台不可用或旧版缺少应用状态时显示“应用状态未知”。配置应用状态不替代彩色流量观察状态。

每两秒读取一次热点客户端列表，显示 MAC、邻居表中已知的 IPv4/IPv6、信号、连接时长、累计上传/下载、采样计算的实时速度，以及无线链路速率。设备数以无线关联列表为准，不以 DHCP 租约数量计算。计数器重置或设备重新连接时重新采样。

从热点视角，RX 对应设备上传，TX 对应设备下载。链路速率不是实时吞吐量。IP 缺失不影响在线计数；空闲设备可能尚未出现在邻居表中。后台统一读取有线和 Wi-Fi 的 NetworkManager dnsmasq 租约，通过系统 D-Bus 将名称和设备信息传给普通权限界面，不需要放宽租约目录权限。Wi-Fi 在线列表仍以无线关联为准，不把历史租约当作在线设备；后台快照同时携带信号、速率、连接时长和采样时间。没有可用后台快照时回退本地扫描，可能无法读取租约；无名称时显示“未命名设备”，MAC 保留在详情中。

名称按 **DHCP 主机名 → mDNS 主机名 → 未命名设备** 的顺序显示，MAC 保留在详情中。没有手动备注入口，也不再读取旧的 `device-names.ini`（已有文件不会被删除）。命令行 `--probe` / `--probe-wired` 使用相同的名称查询逻辑，但直接查询本机数据；普通用户可能读不到租约，诊断 DHCP 名称时使用 `sudo`。

设备行的悬停提示还显示 **网卡厂商** 和 **设备类型推测**，不展示判断依据。识别逻辑如下：

- 网卡厂商：读取本机 IEEE MA-L、MA-M、MA-S、IAB 数据，按 36 / 28 / 24 位最长前缀匹配；Nmap 的本地 OUI 数据作为补充，IEEE 数据优先。
- 本地管理 MAC（可能随机或手动设置）不按前缀认定厂商；未匹配、无效地址或数据库缺失时显示未知。
- Apple 厂商登记只能作为“苹果设备”的硬件线索，不能区分 iPhone、iPad、Mac，也不能确认操作系统。
- 名称中的 `iPhone`、`iPad`、`MacBook`、`iMac` 等作为苹果线索；`android` 或 `Pixel-8`、`Pixel-4-XL` 等 Pixel 手机/平板型号名称作为 Android 线索（不按 Pixelbook、Pixel Watch 或泛化的 Pixel 字样推断）；`windows` / `win10` / `win11` 或 `DESKTOP-` / `LAPTOP-` 加七位字母数字的常见名称形式作为 Windows 线索。
- 类型标签显示“苹果设备”“Windows 设备”“Android 设备”或“未知”，不加“疑似”；悬停提示仅显示厂商和类型结果。名称中的平台线索优先于厂商线索：例如 Apple 网卡加 Windows 名称仍可显示“Windows 设备”。名称包含多个平台线索时显示未知。
- Intel、Realtek、三星等厂商名本身不推断 Windows 或 Android。USB 网卡的厂商也不能代表所连接设备的操作系统。名称可修改，推测结果仅用于展示。

数据库路径为 `/usr/share/ieee-data/{oui,mam,oui36,iab}.csv`，也兼容 `/var/lib/ieee-data/`；Nmap 补充路径为 `/usr/share/nmap/nmap-mac-prefixes`。数据库在每个进程首次使用时加载一次；更新数据库后重启后台、重新打开界面以重新加载。查询使用本地数据及已有名称信息。

Debian 可选安装厂商库：

```sh
sudo apt install ieee-data
```

缺少厂商库仍可使用名称线索推测类型。`--probe` / `--probe-wired` 的输出也会附带 `vendor` 和 `type`。

mDNS 使用 Avahi 的系统 D-Bus `ResolveAddress` 接口，限定设备所在网卡及组播查询，不发送普通反向 DNS 查询。查询在现有后台扫描线程中异步并行执行，每批最多 16 个地址，总超时 1.5 秒；更多设备或其他 IP 在后续轮询中继续尝试。缓存按接口名、接口索引、MAC、IP 隔离：成功缓存 5 分钟，失败缓存 30 秒。每次新扫描仍先读取 DHCP，DHCP 名称优先于 mDNS 缓存。

需要本机运行 Avahi，并允许它在共享网卡上使用 mDNS；可选安装：

```sh
sudo apt install avahi-daemon
sudo systemctl enable --now avahi-daemon
```

名称查询不会自动启动该服务或修改防火墙。设备网络后端为已接管设备保留下面说明的本地 mDNS 例外。Avahi 未运行、访问受限、设备不响应 mDNS 或超时时，仍正常显示设备与流量，仅名称可能为“未命名设备”。mDNS 得到的是主机名（例如 `desktop.local`），不保证等于设备设置中的名称。参考 [Avahi D-Bus 接口定义](https://github.com/avahi/avahi/blob/master/avahi-daemon/org.freedesktop.Avahi.Server.xml)。

默认配置下，同一共享链路内的 mDNS 保留原来的局域网路径，不进入设备 namespace 或公网出口：入口先放行目标 `224.0.0.251` / `ff02::fb`、对应组播 MAC、UDP 5353 的报文；本地单播查询和回应限定在该共享接口实际地址/网段内，兼容源端口 5353 返回查询方临时端口的旧式查询。发往网关 MAC、目标却不是本网关的单播报文仍走设备出口策略，不能仅凭 5353 端口绕过 VPN。IPv6 支持该链路的 NS/NA 邻居发现（hop limit 255）。Wi-Fi 热点客户端之间还保留同链路 IPv6 单播；发往公网的 IPv6 转发仍阻断。入口规则升级、共享接口地址/前缀变化通过维护自动更新，不清空已有连接或流量证据。

热点链路还保留 WS-Discovery（UDP 3702）、SSDP（UDP 1900）的标准发现组播和 NetBIOS（UDP 137、138）的本地广播。Windows 的“网络”列表需要设备自身启用发现服务。跨网段可直接用 Samba 地址，例如 `\\10.42.1.20\共享名`。

热点内互相发现还要求 AP 客户端隔离关闭。可对指定热点配置 `nmcli connection modify uuid <热点UUID> 802-11-wireless.ap-isolation 0`；当前连接的生效情况应另行核实，不能只根据保存的配置判断，也不应为了此项设置自动重启所有客户端连接。nmctl 不自动覆盖其他热点的隔离设置，也不启用 Avahi 跨接口反射。有线与 Wi-Fi 跨网段发现需要单独配置；mDNS 发现成功不保证服务的后续端口全部可达。协议依据：[RFC 6762](https://www.rfc-editor.org/rfc/rfc6762.html)，隔离属性：[NetworkManager 文档](https://www.networkmanager.dev/docs/api/latest/settings-802-11-wireless.html)。

## USB / 有线共享

支持 NetworkManager 管理、已激活、IPv4 方法为 `shared` 的物理以太网接口，包括 USB 网卡。无需按 USB 厂商单独适配。界面按接口分组，不会把作为上网出口的普通有线连接误当成共享接口，也不会把共享网卡选为直连出口。

设备来自该网卡的内核 IPv4/IPv6 邻居表及 `/var/lib/NetworkManager/dnsmasq-<接口>.leases`。租约只归属文件名对应接口；过期或无效租约忽略。设备以接口 + MAC 合并多个地址，新邻居映射与旧租约冲突时优先采用邻居映射。DHCPv6 的 DUID 不推测成 MAC，IPv6 设备地址来自邻居表。

界面分别统计 Wi-Fi 已关联设备、有线近期响应设备和有线待确认设备：

- **近期有响应**：内核邻居状态为 `REACHABLE`，表示近期确认过可达，不保证此刻仍连接。
- **在线待确认**：租约仍有效，或邻居状态为 STALE/DELAY/PROBE/PERMANENT 等；不计入近期响应数量。
- **邻居探测失败**：内核已标记 FAILED，可能离线。

不主动扫描整个网段或发送探测包，因此刚接入但尚无通信的静态 IP 设备可能暂未出现；未读到租约文件也不意味着没有设备。让设备访问一次共享网络通常会建立邻居记录。`--probe-wired IFACE` 可在普通终端中检查发现结果。

有线设备没有无线信号或可靠的关联时长，界面不会伪造这些字段。切换模式需要有效无线关联或有线邻居映射；离线设备保留既有模式，重新上线后可切换。停止服务可以清理全部路由选择。

后台每两秒更新有线设备快照及无线/有线设备路由预判，并自动在独立的 **inet nmctl_accounting** 表中维护命名计数器，无需启用 VPN 绕过：上传按入接口 + 源 MAC 统计，下载按出接口 + 已知邻居 IP 统计。链中只有计数规则，不设置 mark、不修改 NAT 或策略路由，也不添加放行例外。地址映射改变时原子更新规则，保留既有计数器；计数器重新创建或服务重启时重新建立速度采样基线。

统计最多支持同时发现 512 台有线设备；超过上限时报告统计不可用。累计值从后台发现设备并安装计数器后开始，代表经过该软件转发 hook 的 IP 流量，不包含同一交换机内直接交换的流量、与本机服务的通信或硬件/flowtable 卸载绕过的包，也不能保证后续防火墙没有丢弃。尚无邻居地址时下载统计显示不可用，避免把未知数据当作零。服务不可用或统计失败时仍可查看本地发现的设备，流量显示不可用。

计数器不跨服务重启保存。租约/邻居记录都消失的设备会删除计数器；共享关闭、USB 网卡拔出后在下一次轮询清理对应规则。统计表有单独的恢复日志 `/run/nmctl/accounting-owned`，停止后清理及下次启动会清理残留表；同名表被其他程序占用时拒绝接管。

交换机下的直接设备可以逐台显示；另一台 NAT 路由器后的设备只能显示为路由器本身。桥接共享当前仍不支持。

## 按设备切换直连 / Mullvad VPN

点击“绕过 VPN”将设备设为直连；点击“切回 VPN”将该设备显式设为 VPN 模式，不再只是删除规则、恢复系统默认路由。尚未选择模式的设备继续遵循系统默认策略。切换经 Polkit 授权，并重新确认共享接口和设备关联/邻居映射。

选择依据是 **共享接口 + 客户端源 MAC**。首次接管要求有有效 IPv4 邻居地址；地址续租后后台按邻居映射更新该设备的私有路由。随机 MAC 改变后视为新设备；MAC 选择不是身份验证或安全隔离机制。成功切换后将选择原子保存到 `/var/lib/nmctl/devices.ini`（目录 0700、文件 0600）。设备暂时离线、服务或机器重启后仍保留选择；服务启动后，在共享接口可用且发现该设备有效 IPv4 邻居映射时恢复独立网络，尚未发现的设备每 10 秒重试。停止服务仍清理运行时规则，恢复完成前适用系统默认策略；这不是启动阶段的全程 VPN 防泄漏保证。随机 MAC 或接口名改变后需重新选择。

主窗口中，已保存模式的离线设备行右侧只显示“忘记”。点击并确认后即可移除保存的模式。设备重新上线时，右侧恢复显示对应的路由切换操作。后台在授权后重新检查设备是否已回来。Wi-Fi 按关联列表判断，有线按有效邻居判断，只有 DHCP 租约的有线设备可忘记。共享接口已经停用或移除时也可以操作。成功后清理这台设备的独立网络和保存记录，下次连接使用系统默认策略。

设备名称旁的颜色现在来自**实际连接证据**，不再来自配置、WireGuard 接口存在或 `ip route get` 预判。无需下游设备安装软件或执行命令。

- 绿色“直连 · 已观察”：观察到经物理出口转发的连接及同一路径回包。
- 蓝色“VPN · 已观察”：观察到经 VPN 接口转发的连接及同一路径回包。
- 蓝色“VPN · 出口正常”：上述设备证据成立，并且对应地址族的主机 HTTPS 出口探测仍有效。
- 橙色“混合出口”：观察窗口内出现多个出口，包括 IPv4 经 VPN、IPv6 直连；即使第二条路径暂未回包也不显示单一 VPN。
- 橙色“通信未确认”：只观察到出站转发，尚无足够回包证据。其他接口显示“其他出口”。
- 灰色“未验证”：没有公网流量、证据过期、监测失败、发现 flowtable 卸载或发生已知记录丢失。旧后台仅提供路由预判时，新界面也显示未验证。

设备行显示彩色观察状态及 nmctl 配置模式，IPv4/IPv6 观察结果和证据时间移入悬停提示。按钮依据实际观察结果显示“切回 VPN / 绕过 VPN”；无法确认时提供“设为直连 / 设为 VPN”。仍检测并提示 `usb_vpn` 管理冲突。路由预判仅保留在后台诊断数据和日志中，不在 tooltip 展示，也不能为颜色提供依据。

### 实际流量证据

后台在独立的 `inet nmctl_observe` 表中记录 NFLOG **元数据**，不复制应用载荷、不修改 mark、NAT 或路由，也不增加绕过其他防火墙的放行规则。未接管设备的入口以共享接口和实际源 MAC 识别设备；namespace 设备则在宿主机实际出口路径上观察，通过各自独占的 veth 和源 MAC 映射回原始设备；使用 conntrack ID、zone、原始五元组关联 NAT 前后的连接。在 postrouting 观察原方向出口和返回方向入口，必须同一路径有新回包才确认为双向连接。TCP 还要求连接跟踪状态为 established；RST/拒绝不作为成功证据。UDP 回包只证明双向流量，不证明应用业务成功。

入口时间使用内核时间戳，积压旧包不会被当作新证据。每轮核对本程序监测规则，规则被删除或改写后重新建会话。观察窗口为 30 秒，快照超过 10 秒不再用于着色；每个快照还携带证据到期时间，UI 不会凭刷新时间延长证据。单设备切换仅清除该设备的证据，并用单调时钟截止时间拒绝排队旧包；其他设备的证据保留原到期时间。固定的 `nmc*` 监测钩子使新增 namespace 不必重启采集器。VPN 接口/地址/公钥/对端、物理出口或共享接口集合变化时仍重建全局观察会话，旧日志前缀不能进入新会话。已知 NFLOG 丢包、序号中断、解析失败或 8192 条连接容量耗尽后清空证据，并至少等待一个完整窗口。发现 nft flowtable 时不确认设备状态，不擅自关闭卸载。

这里只统计普通公网 TCP/UDP，排除局域网、53/853 端口、透明 DNAT 及配置的始终直连服务器（默认 `8.155.139.254`）。不把 WireGuard 的外层加密包经物理网卡发送误认为设备直连。NFLOG 组号为 `42422`，独占绑定失败时显示未验证；恢复文件是 `/run/nmctl/observe-owned`。停止服务及下次启动只清理带本程序所有权标记的监测表。

### VPN 出口探测

有共享客户端且能读取 WireGuard 接口身份时，后台约每 10 秒启动一轮探测（不重叠），IPv4/IPv6 分开保存结果。使用 `ipv4.am.i.mullvad.net/json` 和 `ipv6.am.i.mullvad.net/json`。HTTPS socket 和对 VPN DNS 的 TCP 查询都绑定指定 VPN 接口；解析结果通过 libcurl `CURLOPT_RESOLVE` 提供，不回退系统 DNS。禁用代理与重定向，验证 TLS 证书，限制超时及响应大小。必须是 HTTP 200、合法且地址族匹配的公网 IP、布尔值 `mullvad_exit_ip=true` 才确认。失败显示未验证，不等同于直连。

探测结果 20 秒过期，网络身份变化后废弃迟到结果。单设备切换不清空共享的 VPN 出口探测。namespace 创建/进入需要 `CAP_SYS_ADMIN`，服务另保留 `CAP_NET_ADMIN`，未增加原始抓包权限。可单独运行（不修改路由或防火墙）：

```sh
sudo ./build/nmctl-daemon --probe-exit
```

**公网 IP 明确属于主机的 VPN 出口探测，不冒充下游设备查询结果。** 该成功结果本身不会使任何设备变蓝。IPv4 成功不能代替 IPv6 成功，也不证明设备 DNS 无泄漏、任意网站可达或所有未来连接走相同路径。主机看不到设备通过其他 Wi-Fi/蜂窝网络发出的流量。标签说明的是近期已观察连接；物理出口上游仍可能有其他 VPN，不能由本机排除。高流量、第三方硬件/TC/BPF 转发等可能超出此观察机制的覆盖范围，不能声称设备所有网络行为“100% 已验证”。

可以在宿主机终端查看 usb-vpn 的最近应用记录：

```sh
usb-vpn status
```

也可替换下面的设备 IP 和共享接口，查询未受 nmctl 管理设备的内核 IPv4 路由：

```sh
sudo ip -4 route get 1.1.1.1 from 10.42.1.216 iif enx00e04c0b4440 mark 0
```

`dev enp5s0` 表示该路由使用物理出口，`dev wg0-mullvad` 表示使用 VPN 接口。namespace 设备的接入流量在路由之前已被转发至私有网络，不能用原始共享接口上的 `ip route get` 代替该设备的路径。需要根据 `/run/nmctl/namespaces.json` 中的 PID、传输接口和路由表分别检查私有网络及宿主机出口。`usb-vpn status` 仅报告最近应用记录，不能单独当作实时内核状态。

默认参数与现有 `usb-vpn` 对齐：

| 参数 | 默认值 / 行为 |
| --- | --- |
| VPN 接口 | `wg0-mullvad` |
| VPN DNS | `10.64.0.1` |
| 直连 DNS | 物理出口的第一个 IPv4 DNS，没有时使用出口网关 |
| 始终直连的服务器 | `8.155.139.254`，两种模式均生效 |
| IPv6 | 阻断受管理设备的 IPv6 转发，保留共享链路内 mDNS、必要的 NS/NA 和 Wi-Fi 热点客户端间本地单播；不修改全局 IPv6 设置 |

### 直连模式下通过 VPN 的服务

点击主窗口右上角的设置齿轮，可以分别为 USB 有线共享、Wi-Fi 热点及其他有线共享启用或关闭服务。开关显示后台保存的选择，每行显示当前已确认启用该服务的直连设备数和待确认数量。没有已接管的设备时也可预先设置。首次安装默认启用该类型的全部服务。规则覆盖已识别的 IPv4 目的地址，包括 TCP 和 UDP/QUIC。

设置经 Polkit 授权，保存于 `/var/lib/nmctl/vpn-services.json`。后台立即安排规则更新；物理出口暂时不可用时，等网络恢复后再应用。变更会重建相应类型直连设备的连接，清空该设备此前学习的分流地址。设备重新查询域名后会按新清单学习；关闭全部服务后，普通 DNS 继续按设备模式解析。后台升级后重新打开界面即可使用新开关。

| 共享接口 | 直连模式下经 VPN 的服务 |
|---|---|
| USB 有线网卡 | Google、OpenAI Codex |
| Wi-Fi 热点、其他有线网卡 | Google、X（Twitter）、Telegram、Instagram、WhatsApp、Proton Mail、Reddit |

USB 有线网卡按系统设备总线识别。Codex 的默认 ChatGPT 后端、OpenAI API 和登录域名由设备 DNS 学习。使用相同域名或 IP 的 ChatGPT 和 API 流量也可能走 VPN。自定义 API 代理、MCP 服务和 Codex 启动的外部命令按各自的目的地址选路。

普通公网连接继续使用物理出口。VPN 路由不可用时，已识别的这些服务目标不可达。共享局域网与显式直连服务器仍优先走原路径。界面的流量观察可能同时显示两个出口。

地址识别使用 Google 的 `goog.json` 扣除 `cloud.json` 中的 Cloud 客户网段。首次运行使用安装包中的 IPv4 快照。后台启动的 `nmctl-google-ranges.timer` 每天刷新一次；下载或校验失败保留上次结果，后台维护时原子更新设备规则。手动更新可执行 `sudo systemctl start nmctl-google-ranges.service`。[Google 官方网段说明](https://docs.cloud.google.com/vpc/docs/configure-private-google-access#domain-ips)

Telegram 原生客户端还可直接连接数据中心 IP，安装包附带其官方 IPv4 网段快照。其他新增服务按域名后缀学习地址，服务及规则收录在 `helpers/vpn-services.ini`。[Telegram 官方网段](https://core.telegram.org/resources/cidr.txt)

每台受管设备的 namespace 在直连和 VPN 两种模式下都使用带 nftset 支持的 dnsmasq。发给本共享网关和公网的普通 TCP/UDP 53 查询进入设备解析器。安装的 `google-domains.txt` 包含 Google 搜索的地区域名，以及 YouTube、Google APIs、Google 登录及静态资源等服务后缀。命中后缀的查询只向 VPN DNS 发送，返回的 IPv4 地址加入该设备的临时集合。VPN 模式下，其他查询也通过 VPN 发给 VPN DNS。直连模式下，其他查询发给直连 DNS；如果该解析器位于 VPN 分流网段，查询也经 VPN 发送。切换模式或修复分类链时，已有地址保留原来的到期时间。[Google 搜索域名](https://www.google.com/supported_domains) · [dnsmasq nftset](https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html)

客户端自带的加密 DNS、指定其他局域网 DNS 或客户端已有缓存可能跳过域名学习。已收录的网段仍参与匹配。未知直连 IP、点对点通话或第三方代理可能走物理出口，共用目的 IP 的其他网站可能走 VPN。公网 IPv6 转发继续阻断。此分流仅应用于 nmctl 已接管的设备。

直连及始终直连例外使用现有 Mullvad 排除标记：connection mark `0x00000f41`、packet mark `0x6d6f6c65`。VPN 流量清除 connection mark，使用内部 packet mark `0x4e4d0000`查询显式 VPN 路由表；该值不是 Mullvad 排除标记。宿主机策略规则限定该设备独占的出口 veth，避免影响本机或其他设备的流量。Mullvad 修改标记约定后需要重新验证适配。

VPN 接口必须为 UP，并在本程序之外的路由表具有该接口的 IPv4 默认路由，才启用 VPN 默认出口。接口或路由不可用时，VPN 表保留 `unreachable default`，转发守卫同时阻止走错出口；局域网连接网段和始终直连例外仍可访问。接口/默认路由存在不代表握手或互联网连通性正常。

后台每两秒采样流量证据和设备状态，每 10 秒核对 VPN、出口配置和待恢复设备。核对会读取实际路由、策略规则及自有宿主机 nft 表，不仅比较保存的配置；丢失的出口路由或策略规则、自有表中的规则变化会按设备修复。记录出口接口 ifindex，以识别两次轮询之间同名 VPN 接口被删除重建的情况。界面主要由后台变更信号触发状态读取，合并同时到来的请求，并在超过 5 秒未收到新状态时补查。后台维护不再把全部按钮显示为忙；维护期间的一个用户操作会排队，维护完成后再验证设备和授权。

网络变化时只更新相关路径：直连设备不会因 VPN 上下线或 VPN MTU 改变而清空连接；DNS 更新仅清理该设备的 53 端口连接，普通应用连接和观察证据保留；局域网路由变化只更新路由。真正影响当前模式的出口、MTU、接入地址或接口变化才清理该设备连接。路由重建时阻断正在更新的路径，最终 nft 规则原子替换；物理出口暂时不可用时保留已有规则。单设备核对失败会记录错误并将其显示为未验证，继续处理其他设备；未完成的首次创建保留恢复记录，停止服务时清理。

用户切换时，只清理该设备 namespace 内的 conntrack 和宿主机中该设备独占传输 IP 的连接；不按原始共享源 IP 清理其他设备的连接。DNS、路由和防火墙均在该设备的私有网络内更新，其他设备的连接、规则和验证证据不重置。

### 每设备独立网络

首次选择设备模式时，为该设备创建一个长期存活的 network namespace、三个 veth 对和独立的出口路由表。接入网卡、DHCP/ARP 和 Mullvad 隧道继续由原来的服务管理；不要求下游设备安装软件或修改网关。普通设备流量通过两级 NAT 返回，回包也穿过相同的私有网络。

```text
共享接口 + 源 MAC → nft netdev → 设备 namespace
                                ├─ direct veth → 物理出口
                                └─ vpn veth    → Mullvad 隧道
```

- 每台设备独立控制模式、TCP/UDP 53 DNS 转发、路由、连接跟踪和失败保护。已有设备切换不重建其他设备的路由或 nft 表。
- 切换公网出口不能延续原来的 TCP 会话。清理该设备的连接跟踪后，私有网络会对再次发来的旧 TCP 数据/ACK（`ct state new` 且不含 SYN/RST）返回 TCP reset，让应用尽快获知旧连接失效并重连；不重置正常已建立连接、新 SYN 或其他设备的会话。规则升级原子生效并保留现有连接和验证记录，无需重启后台。这是旧 TCP 连接的快速失败机制，不能强制应用自动重连，也不清理应用的 DNS 缓存或保证 UDP/QUIC 恢复。
- 私有出口 veth 的 MTU 跟随实际物理/VPN 接口（上限 1500），TCP SYN/SYN-ACK 的 MSS 双向限制为对应 MTU 减 40，且只降低、不增大原 MSS。避免小报文可通而 TLS/网页大报文在较小 MTU 隧道上卡住；不修改下游设备的网卡或 Mullvad 隧道 MTU。未使用的 VPN 出口 MTU 变化不会清理直连设备的连接和证据。
- IPv6 公网转发在接入处阻断；DHCP 仅允许客户端 68 端口向共享网关或广播地址的 67 端口通信，ARP 保持原路径。发给共享网关的 DNS 会转发到所选 DNS。仅允许有效邻居 IPv4 源地址进入设备网络。
- Wi-Fi 热点上的受管设备可用其已知 IPv4 地址访问该热点网关上监听的 TCP、UDP 服务（如 SSH 和 crShare），也可 ping 网关。服务仍受宿主机防火墙控制；DNS 53 保留设备 DNS 策略，DHCP 续租走原路径。后台为这些本机连接的回复设置选路标记，使其经热点返回。
- Debian 也可以主动用 SSH、SMB 等 TCP 服务连接受管热点设备的已知 IPv4 地址。本机输出规则会重新选择热点路由；若套接字已选用 VPN 源地址，出热点时会转换为热点地址。用新连接或在热点接口抓包验证实际路径；普通 `ip route get` 显示打标前的初次选路。
- 同一 Wi-Fi 热点内，发给对方单播 MAC、目标 IPv4 位于热点网段的流量保留在原链路；本链路 IPv6 数据单播、ping 和邻居发现也保留。设备模式切换期间的入口保护同样保留设备间直达路径。AP 的客户端隔离设置仍然生效。
- 独立网络以保活进程维持，并记录 PID 和 network namespace inode，进入前校验，防止 PID 复用。这样不依赖 `/run/netns` 挂载向 systemd 文件系统沙箱外传播。用 `sudo nsenter -t PID -n ip route` 检查，PID 从恢复文件取得。
- 保活进程退出、veth 消失或创建中断时，后台按设备恢复，不要求重启整个服务。先安装独立的 `netdev nmctl_guard_NNNN` 入口保护（保留 DHCP/ARP），核验资源归属后只清理并重建该设备，成功后解除保护；恢复需有有效 IPv4 邻居地址。失败按 5、10、20 秒等间隔退避，最长 300 秒；其他设备继续维护，连接和验证记录不重置。所有权冲突不会被自动覆盖。旧版未完成的记录使用已保存的模式恢复。
- 每轮维护核对入口/回程 nft 规则、namespace 内 DNS DNAT、mark、NAT、过滤/MSS 规则，以及独立策略路由；核验忽略规则 handle 和实时计数。规则丢失或语义变化后，只保护并修复受影响设备，清除该设备可能残留的错误 NAT 连接。升级旧版规则签名时保持现有连接；正常计数增长不触发重置。维护是周期性的，不能保证外部程序破坏规则后到下一轮核验之间绝无影响。
- 临时配置命令运行在独立进程组中，命令超时或后端退出时清理其临时子进程，避免后端返回失败后命令仍在修改网络。Python 单命令限时 6 秒，C 后端调用整体限时 35 秒；超时中断后根据恢复记录继续核验。namespace 保活进程使用独立会话，在归属记录落盘前通过握手管道绑定创建者生命周期，防止创建者中断留下未登记的长期进程。
- 所有权和中间状态记录于 `/run/nmctl/namespaces.json`；首次变更前写日志，原子替换并 fsync。只清理自己记录且所有权匹配的资源。服务停止或重启清理 namespace；模式单独持久保存，启动后按有效邻居映射恢复，原来的 TCP 会话不能跨重启延续。
- namespace 使用 `nmcNNNNl/d/v` 虚拟接口；udev 规则让 NetworkManager 忽略这些接口，物理共享接口不受影响。内核需要 network namespace、veth、nft netdev/fwd、conntrack/NAT，无需 TC 调度功能。
- systemd 服务新增 `CAP_SYS_ADMIN` 以创建和进入 namespace；允许网络 sysctl 操作，仅写私有 namespace 和本程序 veth 的参数。保留文件系统只读保护、ProtectHome、NoNewPrivileges 和地址族限制。
- VPN 重连、上游变化和监测丢包仍属于共享事件，可能要求多个设备重新验证；不能承诺共享物理链路和隧道完全无共同故障。


打开 **Settings → 物理出口**，可以选择所有直连设备共用的上联网卡。默认的“自动选择”显示当前推荐接口，按 IPv4 默认路由 metric 优先选择。候选项来自 NetworkManager 已连接且有 IPv4 网关的物理以太网和客户端模式 Wi-Fi，共享接口和 VPN 接口会被排除。

手动指定的网卡断开后，下拉框保留接口名并标注“接口不可用”。重新连接后后台会重新应用，也可以随时切回自动选择。设置经 Polkit 授权后保存到 `/var/lib/nmctl/uplink.ini`。首次在界面更改前沿用启动参数 `--uplink`；此后使用界面保存的选择，包括显式选择的自动模式。

**Settings → VPN 接口** 显示当前配置，候选项来自 `wg show interfaces`，并要求接口已启用且具有独立于 nmctl 的 IPv4 默认路由。选定接口断开后会保留名称并显示“接口不可用”。首次选择前沿用 `--vpn-interface`（默认 `wg0-mullvad`）。

更改时，后台先通过新接口向配置的 `--vpn-dns`（默认 `10.64.0.1`）发出 TCP DNS 查询。成功后将选择保存至 `/var/lib/nmctl/vpn.ini`，安排更新受管设备的路由与分流规则，并重新采集出口证据。查询失败会显示原因并保留原选择。公网出口探测仍按 Mullvad 检测服务的结果判断是否已验证。

可通过 systemd override 指定初始出口及 VPN 参数：

```sh
sudo systemctl edit nmctl-daemon
```

```ini
[Service]
ExecStart=
ExecStart=/usr/sbin/nmctl-daemon --uplink enp5s0 --vpn-interface wg0-mullvad --vpn-dns 10.64.0.1 --direct-server 8.155.139.254
```

可追加 `--direct-dns IP` 固定直连 DNS；程序不会读取或改写 `/etc/usb-vpn.json`，该文件后续修改时需要同步调整参数。修改后执行 `sudo systemctl restart nmctl-daemon`，并重新选择设备模式。

namespace 后端为每个设备分配两个独立宿主机路由表（从 50002 起），规则使用优先级 1 并同时限定设备独占 veth 和 packet mark；不同设备的规则匹配范围不重叠。设备的直连和 VPN 出站包都使用 packet mark `0x6d6f6c65` 跳过 Mullvad 的通用隧道选路，再按入 veth 区分出口；VPN 连接的 conntrack mark 保持 0，直连连接使用 `0xf41`，因此仍分别接受 Mullvad 的 VPN 防火墙检查和直连放行规则。反向 NAT 后，仅对返回本设备传输 IP 的 reply 包设置选路标记，使其通过主路由返回 veth，防止 Mullvad 优先级 0 的通用规则将回包重新送进隧道。不会删除或重新排序 Mullvad 的规则。每台设备的 `inet nmctl_ns_NNNN` 表检查实际出口并做 NAT，`netdev nmctl_ns_NNNN` 表负责接入与回程分流。VPN 路由表保留不可达默认路由，错误出口被守卫拒绝，不会回落物理默认路由。

分配前检查接口、表编号和传输地址段冲突；检测到 `usb_vpn` 表时拒绝双重接管。程序不删除 Mullvad 或其他管理器的规则，不执行 `flush ruleset`。旧版 `nmctl_bypass`、42420/42421 表和优先级 97/100 的自有规则仅由兼容恢复代码清理，不再用于新设备切换。

### Debian 本机访问局域网

NetworkManager 的 `93-nmctl-host-lan` 在联网、断开、续租和重配时读取主路由表。Debian 发往活动以太网、Wi-Fi、桥或 VLAN 直连网段的 IPv4/IPv6 流量，以及经这些接口有明确路由的私有子网，使用对应局域网出口。规则覆盖所有传输协议。局域网连接若最初选到了 VPN 源地址，会在发出时使用局域网接口地址。热点、USB 和其他接口收到的转发包继续使用原有策略。

安装到已联网的机器后，可立即应用并检查该规则，无需重启服务。以下路径对应 `--prefix=/usr` 安装：

```sh
sudo /usr/lib/NetworkManager/dispatcher.d/93-nmctl-host-lan --apply
sudo nft list table inet nmctl_host_lan
```

使用新建的 SSH 等连接验证结果。普通 `ip route get` 显示本机输出规则打标前的初次选路。`--clear` 可清除当前规则，下次网络事件会重新生成。

### 热点、有线共享与上游局域网双向访问

在 Debian 上指定两个 NetworkManager 共享接口。要同时接入上游局域网，附加上联网卡及其直连 IPv4 网段：

```sh
sudo /usr/bin/python3 /usr/libexec/nmctl-netns.py --connect-shares wlp3s0 enx00e04c0b4440 --upstream enp5s0 192.168.254.0/24
```

原有双接口命令仍可使用。命令会列出实际生效的接口和网段。共享接口的地址必须匹配 NetworkManager 的共享表，上游接口的直连前缀必须精确匹配配置。接口下线时，其他活动网段可继续互通。

Debian 和这些网段的设备之间可按 IP 使用任意 IPv4 单播协议和端口。跨网段转发保留客户端源地址。Debian 主动访问时按目标局域网选路，必要时把 VPN 源地址转换为出接口的局域网地址。设备可直接访问其他局域网 DNS。受管设备发往自己共享网关的 53 端口使用上述设备解析器。公网目的地址继续使用原有的设备出口和 DNS 策略。

在上游路由器添加两条 IPv4 静态路由，使上游主机能够发起连接并返回共享设备的报文。例如，若 Debian 在 `enp5s0` 上的地址为 `192.168.254.237`，将 `10.42.0.0/24` 和 `10.42.1.0/24` 的下一跳均设为 `192.168.254.237`。如果上游设备已经使用 Debian 作为网关，现有路由即可。可在上游端直接用 `\\10.42.0.61\共享名` 访问 Samba。

同链路 IPv4 广播、组播和本地 IPv6 单播、组播按地址范围放行。各接口仍有独立的广播域，跨网段访问用目标 IP 或 DNS 名称。热点设备互访也取决于 AP 客户端隔离设置。

nmctl 在自有的 `inet` 和 `netdev nmctl_shared_lan` 表里标记指定接口之间的单播，并在 NetworkManager 对应共享表的转发与 NAT 链首插入带有 `nmctl shared LAN v1` 注释的精确例外。其他防火墙仍可过滤连接。接口变更和后台维护会重新核对规则。启用状态保存在 `/var/lib/nmctl/shared-lan`。可手动核对或撤销：

```sh
sudo /usr/bin/python3 /usr/libexec/nmctl-netns.py --refresh-shares
sudo nft list table netdev nmctl_shared_lan
# 撤销双向互通并清除自有规则
sudo /usr/bin/python3 /usr/libexec/nmctl-netns.py --disconnect-shares
```

## 已知边界

- 规则已应用不代表端到端网络已验证。除 Mullvad 标记适配外，不修改其他 VPN、防火墙或全局 sysctl；其他 base chain、严格反向路径检查和 mark 改写仍可能阻止连接。
- NetworkManager 共享连接负责开启转发。建立/更新模式仍要求存在具备 IPv4 网关的物理出口；不支持纯 IPv6 出口、桥接共享或非 NetworkManager 共享接口。
- VPN 出口通过受限 HTTPS 主动验证；设备状态必须另有真实连接证据。WireGuard 握手不能单独证明出口正常。DNS 泄漏和物理出口上游 VPN 不在本次验证范围内。
- 服务停止会清理规则，适用系统默认策略；服务再次启动会读取保存的模式，并在取得有效设备映射后恢复。配置文件损坏时启动报错并保留文件，不静默覆盖。
- Flatpak、容器或其他沙箱可能禁止 Netlink / 系统 D-Bus。

## 验证与排查

```sh
meson test -C build --print-errorlogs
# 两个模拟下游设备的真实报文、DNS、TCP 重连、热升级、证据隔离、失败保护测试：
sudo sh tests/run-netns-test.sh
./build/nmctl-daemon --probe wlp3s0
./build/nmctl-gtk4 --smoke-test
sudo tail -n 200 /run/nmctl/daemon.log
```

授权生命周期测试使用独立的私有 D-Bus，覆盖首次授权前拒绝、授权复用、同用户不同连接隔离、断开撤销、迟到回调和后台重启清空；不访问主机系统总线或请求真实管理员认证。其余默认测试使用模拟命令执行器，覆盖有线共享识别、邻居/租约、计数与恢复、输入验证、直连/VPN 路由与 DNS、Mullvad 标记、VPN 不可用阻断、usb-vpn 冲突、实际路由结果/设备集合解析、未知状态下的明确切换动作、安装/更新失败与崩溃恢复；不会修改主机网络。`--smoke-test` 在图形会话下运行演示模式三秒后退出。

排查“点击后按钮没有变化”时，先安装包含诊断日志的版本，并重启后台：

```sh
meson compile -C build
sudo meson install -C build
sudo systemctl daemon-reload
sudo systemctl restart nmctl-daemon
```

关闭旧界面，以普通用户从终端重新打开并保存界面日志：

```sh
nmctl-gtk4 2>&1 | tee /tmp/nmctl-ui.log
```

点击一次按钮，完成授权后等待约 5 秒，在另一终端导出后台日志：

```sh
sudo tail -n 300 /run/nmctl/daemon.log
```

服务启动时先由 systemd 创建运行目录，再由后台打开日志并重定向 stdout/stderr（包括清理进程）；日志初始化之前的错误保留在 systemd 日志通道。服务单元不再使用 `StandardOutput=append:/run/nmctl/daemon.log`，避免重启后目录尚未创建时出现 `209/STDOUT`、后台反复启动失败。所有切换按钮同时变灰时，应先检查 `systemctl status nmctl-daemon`；按钮悬停提示会区分后台不可用、正在切换、外部管理及设备缺少有效 IPv4 地址。

后台日志写入 `/run/nmctl/daemon.log`，不依赖 journald；常规 GLib 日志达到 2 MiB 时保留最多 2 MiB 的 `.1` 文件并截断当前文件，同一 inode 保持 stdout/stderr 重定向有效。命令直接写入 stderr 的异常输出在下一条受管日志到达时纳入大小检查。日志在 `/run` 中，重启机器后重新生成。后台启动应包含 `diagnostics=1`。后台按 `request=N` 记录收到请求、Polkit 结果、设备验证、namespace 操作结果/错误、最终提交模式和路由采样；界面记录 `client_request=N`、D-Bus 调用结果及实际渲染出的按钮。`GetState` 返回的 `LastRequest` 让界面的状态及渲染日志关联后台请求号；点击入口还记录 D-Bus 调用者和设备，便于在首次状态回传前定位同一次操作。

后台路由快照额外包含 `RuleMode`、`QueryMark` 和 `RouteResult`。namespace 设备包含 `Namespace` 字段，并将原接口路由预判设为 unknown，避免将绕过 namespace 的查询误当作真实设备路径；颜色继续来自真实流量证据。未接管设备保留内核查询原始结果。据此可以区分规则应用失败、nft 集合识别错误、路由不一致、采样被丢弃和界面使用旧状态。命令输入/输出有长度上限；路由摘要只比较设备、配置模式和观察模式，忽略时间戳，避免每次采样重复写入完整快照；完整快照及逐条路由调试可通过 `G_MESSAGES_DEBUG=nmctl-daemon,nmctl-route` 启用。已接管的 namespace 设备跳过无意义的原接口路由查询。

复制上述后台文件日志输出及 `/tmp/nmctl-ui.log` 的内容用于排查。日志包含设备 MAC、内网 IP、DNS 和路由配置，不记录认证密码。

默认自动化测试包括 core、authorization、evidence、namespace-validation、ui、diagnostics 六组；ui 在无图形环境时跳过，可在 Xvfb 下运行。新增测试覆盖模式文件原子保存及损坏保护、观察证据并发清理、设备控件复用、滚动与焦点保留、折叠状态、名称更新和日志大小限制。namespace 内核测试还验证已有 TCP 连接跨越无关 VPN / DNS / 路由更新，以及单设备故障不阻止其他设备更新；覆盖 Mullvad 优先级 0 的回程选路、实际路由/规则缺失修复、重复选择同一模式时修复、回程规则变化修复，以及同名 VPN 接口重建后的 DNS/TCP 恢复。新增证据测试覆盖旧后台不着色、证据过期、双栈验证、异常出口 JSON、截断/错误 DNS 和不存在的 VPN 接口。隔离网络内核测试实际运行 NAT 转发，验证直连、VPN 接口、同连接换出口、IPv4 VPN + IPv6 直连、丢包降级、后续防火墙丢弃、探测 DNS 不回退物理出口及清理。测试中的 VPN 接口使用 veth 模拟，不等于实机 Mullvad 测试。另执行 AddressSanitizer/UndefinedBehaviorSanitizer（关闭 LeakSanitizer）及 Xvfb GTK 演示检查。真实设备的所有应用/目的地及 DNS 泄漏没有全面验证。

可选内核测试必须在新网络命名空间中运行，验证真实 nft 安装、按接口路由、VPN 断开及规则清理：

```sh
NMCTL_PARENT_NETNS="$(readlink /proc/self/ns/net)" NMCTL_KERNEL_TEST=1 \
    unshare -Urn ./build/test-nmctl -p /nmctl/kernel-policy
```

真实流量观察测试同样必须隔离运行：

```sh
NMCTL_PARENT_NETNS=$(readlink /proc/self/ns/net) NMCTL_KERNEL_TEST=1 \
    unshare -Urn ./build/test-evidence -p /evidence/kernel-observer
```

缺少命名空间或 Netlink 权限时不能将默认跳过视为内核验证通过。

停止并清理：

```sh
sudo systemctl disable --now nmctl-daemon
# 仅在服务已停止、需要手工重试清理时使用：
sudo /usr/sbin/nmctl-daemon --cleanup
```

## 源码结构

- `src/stations.c`：nl80211 查询、邻居表和可选租约名称。
- `src/network.c`：libnm Wi-Fi/有线共享及出口发现与连接网段。
- `src/names.c`：DHCP 优先的 mDNS 查询、响应校验和有界缓存。
- `src/identity.c`：离线厂商前缀查询、本地 MAC 判断、按名称和厂商线索推测设备类型。
- `src/wired.c`：有线邻居状态、按接口隔离的租约解析与地址合并。
- `src/accounting.c`：独立有线流量计数、JSON 读取与生命周期。
- `src/policy.c`：规则生成、事务、进程执行、回滚与恢复。
- `src/daemon.c`：D-Bus、Polkit、服务生命周期。
- `src/authorization.c`：界面连接级授权复用与断开后的撤销。
- `src/selections.c`：设备模式的校验、原子保存及启动读取。
- `src/diagnostics.c`：后台日志轮转和大小限制。
- `src/gtk.c`：异步查询、设备列表和路由操作。
- `data/`：系统服务和桌面集成。
- `src/observe.c`：NFLOG 元数据、连接关联及过期/混合出口判定。
- `src/exitprobe.c`：受 VPN 接口约束的 DNS 与 HTTPS 出口探测。
- `src/status.c`：界面的证据有效期与双栈出口判定。
- `tests/test-core.c`、`tests/test-evidence.c`：默认不改变主机网络的自动化测试。

参考：[NetworkManager libnm](https://networkmanager.dev/docs/libnm/latest/)、[Linux nl80211](https://www.kernel.org/doc/html/latest/networking/netlink_spec/nl80211.html)、[nftables 手册](https://netfilter.org/projects/nftables/manpage.html)、[Polkit](https://polkit.pages.freedesktop.org/polkit/)。

有线实现参考：[NetworkManager 的逐接口 dnsmasq 租约文件](https://github.com/NetworkManager/NetworkManager/blob/main/src/core/dnsmasq/nm-dnsmasq-manager.c)、[nftables 命名计数器](https://wiki.nftables.org/wiki-nftables/index.php/Counters)。
