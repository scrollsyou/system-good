# System Good

面向 Windows 11 x64 的本地网络活动记录器与系统检查工具。Rust 编写，提供中文桌面界面和独立的 MCP stdio 程序。

**v0.1.0 预览版**以只读诊断为主。可修改本软件自己的配置。不会自动设置 Windows 防火墙、更新服务、启动项、注册表或广告偏好。未签名，不附带安装程序。

## 使用

1. 下载发行包及 SHA256SUMS.txt。在 PowerShell 中运行 `Get-FileHash .\SystemGood-v0.1.0-win-x64.zip`，核对哈希。
2. 解压到本人独占、可写的本地目录。保留两个 EXE 在同一文件夹，启动 `system-good.exe`。界面使用系统 WebView2 Runtime，无需另装 .NET SDK。
3. 默认开启静默记录。首次汇总通常需要一个写入周期。关闭窗口默认停止采集，可在「设置中心」启用关闭后继续记录。重启或注销后需重新打开软件，不添加开机自启。
4. 卸载前先暂停记录并撤销 Agent 授权，移除客户端对应配置，退出应用。数据保存在程序旁的 `data` 目录。按需保留个人备份，勿将该目录公开。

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

源码采用 [MIT](LICENSE) 许可证。发行包中的依赖各自遵循上游许可。
