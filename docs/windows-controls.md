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

## 区分策略、更新代理和暂停日历

[![关闭策略、代理反馈和暂停到期时间分开显示](images/controls/update-policy.png)](images/controls/update-policy.png)

「更新管理」在管理员确认后设置 [NoAutoUpdate 策略](https://learn.microsoft.com/en-us/windows/deployment/update/waas-wu-settings)。记录原值是未配置还是 0。「恢复原配置」还原此值。检测到已有 WSUS 配置、AUOptions 或不同的关闭策略时不会直接覆盖。遇到配置冲突时需复核。

Windows 11 家庭版实测中，策略能写入，但[旧版 Windows 更新代理的通知级别](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/ne-wuapi-automaticupdatesnotificationlevel)未随之变化。没有足够证据认定自动检查、下载或安装已经停止。长期停止更新可能延迟安全修复。

Windows [暂停日历](https://support.microsoft.com/en-us/windows/deployment/updates-lifecycle/pause-updates-in-windows)单次最多选到从当天起 35 天内，可再次手动延长。「到期前 7 天提醒」仅在运行概览提示，不会自动续期。程序不修改更新服务、Defender、系统时间或已有暂停日期。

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
| 桌面与 MCP | 十页读取、复核窗口、真实 stdio 配对、脱敏、拒绝、过期、版本失效和撤权测试 | 通过 |

实测调用桌面端使用的复核、执行与审计逻辑。系统写入测试在管理员环境下进行。没有在日常电脑注销、重启、主动安装更新或重新配置远程访问。尚需在可还原的 Windows 11 环境复测普通用户提权与取消、重新登录或重启后的启动行为，以及跨暂停到期日和正常更新周期的实际更新行为。仅靠注册表回读无法完成这些验收。

## Agent 提案

沿用本地 stdio 配对。只读客户端可用 `usage_top`、`startup_list`、`firewall_list` 和 `updates_status` 查看授权范围内的信息。允许提案的客户端可使用 `system_plan`。不接受任意程序路径、命令或脚本。

| kind | target |
| --- | --- |
| `block`、`unblock` | 历史授权范围内的数字应用 ID，作为字符串传入 |
| `disable_start`、`enable_start` | `startup_list` 返回的可操作入口 ID |
| `disable_updates`、`restore_updates` | 省略 |

在「Agent 接入」查看和拒绝或复核。提案有效期 5 分钟，必须在本机确认，管理员操作还可能需要 UAC。更新策略的 applied 状态仅表示已完成配置。MCP 没有审批或直接执行工具。

## 测试说明

`cargo test --locked` 默认仅运行自动化测试，不改实际系统设置。另有三类 [Windows 实测](../tests/windows_live.rs) 默认标记为忽略，需在明确授权的环境单独运行。实测前记录原始状态，使用独立回滚保护，结束后通过 Windows 再核对。不要公开真实网络日志、应用路径或任务 XML。
