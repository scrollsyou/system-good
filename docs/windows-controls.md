# Windows 11 控制功能验收记录

**当前结论为暂缓发包。** 程序直接出站限制已验证，指定启动入口可关闭和恢复。Windows 11 家庭版是否长期停止自动更新仍未确认。

本页对应 `feature/windows-controls` 测试分支。公开下载的 v0.1.0 预览版不含这些控制功能。截图来自新版 WebView2，程序名、路径和日期均为演示数据。

## 只限制选中的程序

[![按完整路径选择进程，创建或移除出站规则](images/controls/firewall.png)](images/controls/firewall.png)

在「联网规则」从当前进程选择程序、粘贴本地 EXE 完整路径，或从「联网历史」的应用详情发起限制。确认后写入 Windows 防火墙，程序退出后规则继续保留。「解除限制」仅移除匹配本工具描述、名称、路径、方向和动作的规则。

- 规则适用于域、专用和公用网络，局域网访问也会受影响。新程序默认仅记录。重新启动软件或新建连接后核验。
- [Windows 防火墙按应用路径匹配](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules)。升级换路径、独立更新器、共享服务、经本机代理转发的流量都需另行检查。界面会显示已找不到原程序的规则。
- 工具根据路径和名称保护常见的系统、远控、代理、安全和管理程序。名单覆盖有限，确认前仍要核对完整路径。

## 历史中显示「未归属」时怎么配规则

[![未归属记录详情及从运行进程选择程序的入口](images/controls/unattributed.png)](images/controls/unattributed.png)

「未归属」汇总了没有可靠程序路径的事件。一个条目可能对应多个程序。旧记录没有原始路径，不能把这些流量追认给某个应用。

1. 重新打开想要限制的应用，在「联网历史」中选择未归属记录。
2. 点「从运行进程选择」，核对目标 EXE 的完整路径。若已退出，可在「联网规则」粘贴自己核实的路径。
3. 点「阻止联网」并复核。若无法确定目标，先等待下一次观测，避免误拦。

测试版 2 在收到网络事件时查询程序路径，并在权限允许时用 ETW 进程启动和退出事件补足短进程信息。只有进程生存时间覆盖相关事件时才归属。临时缓存随写库批次释放，不把原始 PID、进程生命周期或命令行写入历史库。无进程编号、无法读取、进程已退出或时段不符时，仍可能显示未归属。MCP 返回的 `attributed` 可用于排除此类记录。

历史、应用、分时明细、自启、出站规则、Agent 提案和操作记录根据可用窗口高度分别分页。搜索应用时覆盖所选时间范围，返回列表保留搜索条件和位置。

## 关闭容易遗漏的自启入口

[![按来源查看自启项，在同一位置关闭或启用](images/controls/startup-controls.png)](images/controls/startup-controls.png)

「自启管理」支持筛选应用名或入口类型。一个应用可能登记多处。禁用一个入口后，手动启动和其他触发器仍可能拉起它。

| 来源 | 如何关闭和恢复 |
| --- | --- |
| [Run 与 Run 32](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys) | 原始类型和字节转存到同范围的 `SOFTWARE\SystemGood\DisabledStartup`。恢复时不覆盖同名项。 |
| 启动目录 | 在同级 `SystemGood.Disabled.v1` 目录备份 EXE 和可解析的程序快捷方式。 |
| 登录或开机任务 | 切换任务启用状态，影响该任务的所有触发器。仅扫描有限层级，跳过 Microsoft 目录和隐藏任务。 |
| 自动服务 | 支持满足路径和依赖检查的 vivo 同步、vivo 设备服务与 Everything。改为手动不停止当前进程，仍可能被应用按需启动。其他服务、RunOnce、受保护项目只读，点「查看原因」了解限制。 |

删除绿色版目录前请先恢复不再需要的规则和启动设置。Windows 配置和自启备份独立于历史库。

## 核对 Windows 实际做过什么

[![按时间核对后台扫描和下载、安装记录](images/controls/update-verify.png)](images/controls/update-verify.png)

1. 进入「更新管理 → 验证实际效果」，无需在 Windows 设置中点击「检查更新」。界面显示本地时间。默认从最近一次成功修改或恢复自动更新策略、更新服务开始，最多查看含今天的 7 个 UTC 自然日。没有近期操作时显示整个可用窗口。
2. 在「检查明细」查看扫描时间和完成状态。只统计同时匹配更新协调器、Windows Update 服务、在线、非交互四项的检查。用同一活动标识关联开始和结束。在线检查请求可能失败，成功完成也未必下载补丁。
3. 看「下载与安装记录」。Windows 11 系统补丁、Defender、商店应用和其他事件分别统计。分类根据服务标识和中英文标题推断，其他语言及未知格式可能归入其他。事件数包含重试，不能断定由哪次扫描触发，也不代表独立补丁数量。
4. 隔夜或重启后重新验证，同时检查服务是否被恢复。暂停期间缺少安装记录无法单独证明关闭策略生效。日志轮换、权限、时间格式、Windows 版本均可能影响读数。未发现后台检查时结论仍为证据不足。

仅在用户或获授权的客户端请求时读取 [Windows Update ETL](https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-logs) 和 WindowsUpdateClient 事件 41、19、20。最多读取最近 48 个 ETL 文件、合计 64 MiB，每个事件通道最多 2048 条。明细保留最近 64 个时间和完成状态，每页 6 条。不导出更新标题、日志原文、机器名或路径，不创建新跟踪会话。

## 分开调整策略、服务和暂停日历

[![分开控制更新策略、服务和驱动](images/controls/update-policy.png)](images/controls/update-policy.png)

「更新管理」在管理员确认后设置 [NoAutoUpdate 策略](https://learn.microsoft.com/en-us/windows/deployment/update/waas-wu-settings)。记录原值是未配置还是 0。「恢复原配置」还原此值。检测到已有 WSUS 配置、AUOptions 或不同的关闭策略时不会直接覆盖。遇到配置冲突时需复核。

Windows 11 家庭版实测中，策略能写入，但[旧版 Windows 更新代理的通知级别](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/ne-wuapi-automaticupdatesnotificationlevel)未随之变化。没有足够证据认定自动检查、下载或安装已经停止。长期停止更新可能延迟安全修复。

| 操作 | 范围与恢复 |
| --- | --- |
| 更新服务 → 限制启动（实验） | 仅针对已停止、手动启动、服务类型和宿主命令符合预期的 `wuauserv`。通过[服务控制管理器](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-changeserviceconfigw)改为禁用。运行期间等待自然停止后刷新。不停止服务，不操作 BITS、UsoSvc、修复服务或计划任务，不删除缓存。**可能影响手动更新、商店、系统安全修复和部分安全情报来源。** 恢复为手动后 Windows 可以按需启动。若 Windows 已自行恢复为手动，仅可清理原标记。 |
| 排除驱动（实验） | 仅配置 [ExcludeWUDriversInQualityUpdate](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-update#excludewudriversinqualityupdate)。官方支持版本表未列出家庭版。此策略针对质量更新中的驱动，可能错过驱动修复。还原时区分未配置和原值 0。 |
| [暂停日历](https://support.microsoft.com/en-us/windows/deployment/updates-lifecycle/pause-updates-in-windows) | 单次最多选到从当天起 35 天内，可再次手动延长。「到期前 7 天提醒」仅在运行概览提示，不会自动续期。 |

新开关默认不启用。每行各自保存原配置，恢复一行不会撤销其他行。若要恢复更新能力，先恢复服务，再根据需要恢复策略和驱动，并核对暂停日历。程序不修改 Defender 配置、系统时间或已有暂停日期。不对配置进行后台反复写入。

### 参考项目和取舍

以下为 2026 年 12 月核对的源码快照，星数取近似值。实现为独立编写的 Rust 代码，未引入第三方脚本。

- [WinUtil，约 6.8 万星](https://github.com/ChrisTitusTech/winutil/blob/6d226a595713d75e18d9f9ca8a6de9b89d49208a/functions/public/Invoke-WPFUpdatesdisable.ps1) 同时调整策略、多个服务和计划任务，清理更新文件。考虑到[商店和 WinGet 受影响的用户报告](https://github.com/ChrisTitusTech/winutil/issues/3859)，本工具仅提供单独的更新服务启动限制。
- [Win11Debloat，约 6.6 万星](https://github.com/Raphire/Win11Debloat/blob/87e174e8db42b22ddcfdc4d67ae26d4adce376f6/Regfiles/Disable_Driver_Updates.reg) 把驱动更新独立处理。本工具只采用文档化的质量更新策略，保留其他驱动搜索和运行状态设置。
- [WuMgr](https://github.com/DavidXanatos/wumgr/blob/2f02767cc1b7882cb2f913cc2a5ab5cfed733203/wumgr/GPO.cs) 区分更新策略与驱动策略。本工具不重定向更新服务器。还对照了 [Winhance 的模式划分](https://github.com/memstechtips/Winhance/blob/05c24aeecb9cd225ad359558399e5e14d023a8a6/src/Winhance.Infrastructure/Features/Optimize/Services/UpdateService.cs)，该项目采用 [PolyForm Shield](https://github.com/memstechtips/Winhance/blob/05c24aeecb9cd225ad359558399e5e14d023a8a6/LICENSE.txt)，仅作公开源码参考。

## Windows 11 x64 实测结果

| 场景 | 观察结果 | 判定 |
| --- | --- | --- |
| 独立 Chrome 副本直连 | 每阶段使用新配置。测试页可访问 → 出站规则生效后无页面且 NetLog 报 `ERR_NETWORK_ACCESS_DENIED`（-138）→ 移除后恢复访问。最后匹配规则为 0 | 通过，限直接出站 |
| WPS 两项登录任务 | 分别启用 → 关闭 → 恢复，原有任务 XML 与恢复后完全一致 | 配置通过 |
| vivo 同步服务 | 自动 → 手动 → 自动，服务仍处于运行状态 | 配置通过 |
| Run 与启动文件 | Windows 私有注册表和临时启动目录内验证原值恢复及同名冲突保护 | 隔离测试通过 |
| 短进程识别 | 独立程序仅发送 1 KiB 回环流量后退出，ETW 记录匹配到完整程序路径 | 通过 |
| 自适应分页 | 137 个模拟应用，四种窗口尺寸，检查翻页、筛选和详情返回 | 通过 |
| 新增服务入口 | 仅检查服务类型、路径、依赖和确认提示，未修改 vivo 设备服务和 Everything 的启动类型 | 只读检查通过 |
| 自动更新策略 | 一次未配置 → 1 → 未配置，原有三处暂停日期不变，备份已清理 | 写入与撤销通过 |
| 自动更新实际效果 | 家庭版更新代理在写入前、期间、还原后均返回 4（计划安装）。测试机已有暂停，未主动触发扫描 | **未通过长期停更验收** |
| 后台在线检查 | 另一次用户配置关闭策略后，在已有 ETL 中检出两次协调器后台在线检查，Rust 和独立只读脚本结果一致 | 只读验证通过，关闭策略未阻止全部扫描 |
| 限制服务启动 | 实机只读核对服务运行和停止状态。模拟服务验证写入、恢复、拒绝访问、冲突、系统重置 | 未实机写入 |
| 排除质量更新中的驱动 | 在 Windows 私有注册表验证原值、恢复及与已有关闭策略隔离 | 未实机写入 |
| 桌面与 MCP | 十页读取、复核窗口、真实 stdio 配对、脱敏、拒绝、过期、版本失效和撤权测试 | 通过 |

实测调用桌面端使用的复核、执行与审计逻辑。系统写入测试在管理员环境下进行。没有在日常电脑注销、重启、主动安装更新或重新配置远程访问。尚需在可还原的 Windows 11 环境复测普通用户提权与取消、重新登录或重启后的启动行为，以及跨暂停到期日和正常更新周期的实际更新行为。仅靠注册表回读无法完成这些验收。

## Agent 提案

沿用本地 stdio 配对。只读客户端可用 `usage_top`、`startup_list`、`firewall_list` 和 `updates_status` 查看授权范围内的信息。允许提案的客户端可使用 `system_plan`。不接受任意程序路径、命令或脚本。

| kind | target |
| --- | --- |
| `block`、`unblock` | 历史授权范围内的数字应用 ID，作为字符串传入 |
| `disable_start`、`enable_start` | `startup_list` 返回的可操作入口 ID |
| `disable_updates`、`restore_updates` | 省略 |
| `restrict_update_service`、`restore_update_service` | 省略，不接受服务名 |
| `exclude_drivers`、`restore_drivers` | 省略 |

客户端可直接调用只读 `updates_verify`，无参数。它在授权天数内提供检查时间和分类计数。`background_observed` 表示识别到后台在线检查，`inconclusive` 表示未确认。检查 `partial`、`failed_sources` 和实际时间范围，切勿将零次推断为永久停更。

在「Agent 接入」查看和拒绝或复核。提案有效期 5 分钟，必须在本机确认，管理员操作还可能需要 UAC。更新策略的 applied 状态仅表示已完成配置。MCP 没有审批或直接执行工具。

## 测试说明

`cargo test --locked` 默认仅运行自动化测试，不改实际系统设置。另有三类 [Windows 实测](../tests/windows_live.rs) 默认标记为忽略，需在明确授权的环境单独运行。实测前记录原始状态，使用独立回滚保护，结束后通过 Windows 再核对。不要公开真实网络日志、应用路径或任务 XML。
