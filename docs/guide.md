# System Good 使用指南

本页对应已发布的 v0.1.0 观察版。测试版 3 的[更新控制、后台检查验证与 MCP 说明](windows-controls.md)另列，实验功能尚未发包。

[返回项目首页](../README.md) · [下载 Windows 11 x64 绿色版](https://github.com/scrollsyou/system-good/releases/download/v0.1.0/SystemGood-v0.1.0-win-x64.zip) · [发布说明](https://github.com/scrollsyou/system-good/releases/tag/v0.1.0)

## 下载与校验

| 文件 | 用途 |
| --- | --- |
| [SystemGood-v0.1.0-win-x64.zip](https://github.com/scrollsyou/system-good/releases/download/v0.1.0/SystemGood-v0.1.0-win-x64.zip) | **运行软件选这个**。2.68 MiB，内含桌面程序和可选 MCP 程序 |
| [SHA256SUMS.txt](https://github.com/scrollsyou/system-good/releases/download/v0.1.0/SHA256SUMS.txt) | Windows 包与项目提供的源码包的 SHA-256 |
| [SystemGood-v0.1.0-source.zip](https://github.com/scrollsyou/system-good/releases/download/v0.1.0/SystemGood-v0.1.0-source.zip) | 仅供阅读代码或自行编译，不含 EXE |

本版未签名。请使用本仓库发布页提供的文件。在下载目录打开 PowerShell，运行以下命令。

```powershell
Get-FileHash -Algorithm SHA256 .\SystemGood-v0.1.0-win-x64.zip
```

Windows 绿色版的 SHA-256 应为 `b78256f1f5e43a8c07c9a6cfec242ccdeee982224ceae702a11140162e99dccd`。如不匹配，请勿运行。GitHub 自动生成的 Source code 归档与项目提供的源码 ZIP 分别打包，哈希可能不同。

## 常见问题

**打开哪个文件？** 完整解压到个人独占的目录，双击 `system-good.exe`。另一个程序 `system-good-mcp.exe` 由 MCP 客户端按需启动，无需手动打开。界面需要 Microsoft Edge WebView2 Runtime。

**为什么没有流量数字？** 先确认「静默记录」已开启，在应用有联网活动后等一个写入周期并刷新。若系统只允许 TCP 采样，连接快照不会产生字节统计。关机、休眠和退出期间可能出现记录空档。

**关掉窗口还能记录吗？** 默认停止。在「设置中心」打开「关闭窗口后继续记录」即可保持当前登录会话的采集。注销或重启后需要重新打开程序，软件不会自行添加开机启动项。

**如何搬迁或卸载？** 暂停记录、撤销 Agent 授权、移除对应的客户端配置，然后退出应用。如需迁移，请保留整个程序文件夹，包括 `data`。如果需要保留历史，请先备份该目录。确认无须保留后可删除解压目录。

## 观测范围

| 功能 | 本版行为 |
| --- | --- |
| 按应用记录 | 优先读取 Microsoft-Windows-Kernel-Network 的 TCP 和 UDP 事件。无权限时采用 TCP 表快照，显示已建立连接的采样次数。一次连接可能多次出现，短连接可能漏记，快照不能折算为流量 |
| 归属与代理 | 以进程路径区分应用。退出、受保护的进程和 PID 重用可能造成未归属或误归属。外部地址、局域网、回环按地址特征估计，回环有可能是代理入口。不要把各段相加作为整机外网总量 |
| 历史 | 按写入时刻以 UTC 分桶，默认保留 180 个日历日，可设 1–730 天。最近 7 天按小时，之前按天。启动和跨日清理，缩短范围立即清理。关机、休眠、退出前未写入的批次和故障可能造成空档。数据库主文件默认上限约 512 MiB，临时日志及 WebView2 缓存另计。空间不足可能停止采集 |
| 自启 | 展示 Run、RunOnce、启动目录、部分自动服务。登记不代表实际启动。未覆盖全部计划任务或打包应用，无法判定某项一定无用 |
| 联网与更新器 | 新安装程序和更新进程同样参与采集。提供程序路径和高级防火墙手动操作指引。没有首连拦截、自动跟随路径变化、限制全部更新器或代理穿透防护 |
| Windows 更新 | 显示功能、质量更新暂停诊断和复核时间，可记录长期暂停意向。**没有自动续期或永久停更**。需在系统设置操作，注册表诊断可能与实际状态不同 |
| 安全与推荐 | 手动发起 Defender 和防火墙状态检查，读取部分广告和推荐偏好，提供系统入口。检查调用系统自带 Windows PowerShell，不安装运行时 |
| Agent | 默认关闭，脱敏汇总、受限提案、本机审批、审计、撤权。没有任意命令、文件、SQL 或系统策略写入工具 |

[微软关于暂停更新的说明](https://support.microsoft.com/en-us/windows/deployment/updates-lifecycle/pause-updates-in-windows)列出了支持日历的版本每次最多可选从当天起 35 天，可再次延长。暂停可能延迟安全修复。此工具不会禁用更新服务或 Defender。

## MCP

在「Agent 接入」选择可查询天数和是否允许提案，生成配置。将生成的 JSON 仅交给受信任的本机客户端。客户端需支持 [MCP stdio](https://modelcontextprotocol.io/specification/latest/basic/transports) 和本地进程环境变量。各宿主的配置格式可能不同。使用 [官方 Rust SDK](https://github.com/modelcontextprotocol/rust-sdk)，无需 HTTP 端口。

- 进程为同目录的 `system-good-mcp.exe`。配置包含一次显示的 `SYSTEM_GOOD_KEY`，不要把它发给模型、贴进聊天或提交到 Git。授权 30 天后过期，新授权替换旧授权。
- `capabilities_list`、`settings_get`、`coverage_get`、`usage_top`、`usage_series`、`startup_list`、`updates_status`、`security_check`、`promotions_list`、`audit_list` 提供查询。历史查询可传 `days`、`app`、`page`。应用用编号代替真实路径，每页最多 100 条。
- `change_plan` 支持 `enabled`、`retention`、`interval`、`background`、`pause_goal` 和仅收紧的 `agent_limit`。提案 5 分钟后失效，用户需在桌面端刷新并逐一复核。用 `change_status` 查询结果。授权和提案不会自动弹窗。
- 数据库只保存配对密钥的哈希。使用系统文件权限保护存储目录。历史库内的程序路径是明文。拥有同一 Windows 用户文件读写权限的进程可以绕过应用内权限，切勿把本程序当作隔离沙箱。ETW 可能观察到其他会话的活动，仅在获准的个人电脑上使用。客户端可能把查询结果交给外部模型。

## 从源码构建

使用 Windows x64、Rust 1.89 或兼容的更新版本、MSVC C++ 工具和 Windows SDK。界面使用 Wry 和 Tao，静态资源内嵌，无需 Node.js。

```powershell
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked --release
```

在独立目录运行测试副本 `system-good.exe --smoke-ui`，检查 `data/ui-test.json` 中的十页加载结果。`--sample-once` 进行短时真实网络采集并在本地写入汇总。请在获准的设备上运行。

源码采用 [MIT](../LICENSE) 许可证。发行包中的依赖各自遵循上游许可。
