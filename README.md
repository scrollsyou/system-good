<h1 align="center"><img src="docs/images/mark.svg" width="31" alt=""> System Good</h1>

> [!IMPORTANT]
> **测试版 4 · 每天把暂停日期往后推一天**。进入「更新管理 → 暂停与顺延」，对照设置页和内部策略日期。还可在「验证实际效果」查看后台扫描、系统补丁、Defender 和商店更新。每日顺延默认关闭，仍需实机跨天验证，无法保证永久停更。测试分支暂未发包。[查看操作与验收记录](docs/windows-controls.md)
>
> [联网规则](docs/images/controls/firewall.png) · [自启管理](docs/images/controls/startup-controls.png) · [更新管理](docs/images/controls/update-policy.png) · [每日顺延](docs/images/controls/daily-pause.png) · [验证实际效果](docs/images/controls/update-verify.png)

| 限制程序联网 | 关闭应用自启 | 查看 Windows 后台检查 |
| --- | --- | --- |
| [![联网规则](docs/images/controls/firewall.png)](docs/images/controls/firewall.png) | [![自启管理](docs/images/controls/startup-controls.png)](docs/images/controls/startup-controls.png) | [![检查、下载与安装记录](docs/images/controls/update-verify.png)](docs/images/controls/update-verify.png) |

## 已发布的 v0.1.0 观察版

以下下载与介绍仅对应旧版，未包含上述新开关。

<p align="center"><strong>哪个应用在后台上传？它什么时候联网，又是从哪里自启的？</strong></p>
<p align="center">在 Windows 11 上按程序回看网络活动。默认静默记录，历史在本机保留 180 天。</p>

<p align="center">
  <a href="https://github.com/scrollsyou/system-good/releases/download/v0.1.0/SystemGood-v0.1.0-win-x64.zip"><img src="docs/images/download.svg" width="400" alt="下载 Windows 11 x64 绿色版，ZIP，2.68 MiB"></a>
</p>
<p align="center">
  <a href="https://github.com/scrollsyou/system-good/releases/download/v0.1.0/SystemGood-v0.1.0-win-x64.zip"><strong>直接下载 ZIP</strong></a>　·　<a href="https://github.com/scrollsyou/system-good/releases/tag/v0.1.0">v0.1.0 预览版说明</a>　·　<a href="https://github.com/scrollsyou/system-good/releases/download/v0.1.0/SHA256SUMS.txt">SHA-256 校验</a>　·　<a href="docs/guide.md">使用指南</a>
</p>

<p align="center">完整解压后双击 <code>system-good.exe</code>　·　免安装　·　无需另装 .NET　·　未签名</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/v0.1.0/overview-dark.png">
  <img src="docs/images/v0.1.0/overview.png" width="100%" alt="运行概览，按应用列出外部地址、局域网和本机回环的接收与发送量">
</picture>

<p align="center"><sub>v0.1.0 界面截图，使用虚构的应用与流量数据。查看 <a href="docs/images/v0.1.0/overview.png">浅色大图</a> 或 <a href="docs/images/v0.1.0/overview-dark.png">深色大图</a>。</sub></p>

## 从一笔上传查到启动入口

图中的 `CloudSync.exe` 在近 7 天发送了 **812.4 MiB**。要判断这是不是一次正常的文件同步，可以先核对两个线索。

| ① 上传集中在哪个时段？ | ② 它为什么会启动？ |
| --- | --- |
| [![深色界面中的应用路径和每小时流量](docs/images/v0.1.0/detail.png)](docs/images/v0.1.0/detail.png) | [![自启管理中的登记名称、来源和范围](docs/images/v0.1.0/startup.png)](docs/images/v0.1.0/startup.png) |
| 在「联网历史」点应用名，查看程序路径和分时明细。示例中有一个小时就发送了 **298.4 MiB**。对照自己的同步时间，注意表格使用 UTC。 | 在「自启管理」搜索 `CloudSync`。示例显示它登记在当前用户的 Run 项中。登记只是线索，不能证明它一定随登录运行。 |

## 让记录按你的方式工作

| 记录多久，由你决定 | 让 Agent 帮忙分析 |
| --- | --- |
| [![设置中心的后台记录、保留时间与写入间隔](docs/images/v0.1.0/settings.png)](docs/images/v0.1.0/settings.png) | [![Agent 接入页显示读取期限、撤权按钮和一项待审批提案](docs/images/v0.1.0/agent.png)](docs/images/v0.1.0/agent.png) |
| 保留期可设为 **1–730 天**，最近 7 天按小时查看，更早按天汇总。关窗默认停止记录，需要持续观察时可开启后台记录。 | 通过本机 MCP 授予只读权限，或允许 Agent 提交配置提案。你可以限制查询天数、逐项审批、随时撤权。默认关闭，无常驻 HTTP 端口。 |

还可以在「更新管理」核对 Windows 暂停日期，在「安全与推荐」按需检查 Defender、防火墙和广告偏好。

## 第一次运行

1. **[下载 Windows 绿色版](https://github.com/scrollsyou/system-good/releases/download/v0.1.0/SystemGood-v0.1.0-win-x64.zip)**，完整解压到自己可写的目录，例如 `D:\SystemGood`。保留两个 EXE 在一起。只用桌面界面时，无需配置 Agent。
2. **双击 `system-good.exe`**。先正常使用几个应用，约 30 秒后刷新「运行概览」。程序从启动后开始记录，无法补回安装前的历史。
3. **看左上方的采集方式**。显示「ETW 收发量」时，可查看 TCP 和 UDP 流量估计。显示「TCP 采样」时，只能看到已建立连接被观察到的次数，不能换算成字节数。

> [!NOTE]
> 预览版提供观察和诊断。自启、限网与推荐偏好需在 Windows 中手动调整。记录长期暂停意向不会自动续期或永久关闭 Windows 更新。

## 隐私与 Agent

历史库保存在程序旁的 `data` 目录，含程序路径和统计值，不记录数据包内容、远端 IP、域名或命令行。**请勿公开这个目录或配对密钥。** 如果连接云端 Agent，客户端可能将脱敏结果发送到外部模型。

**配对后的提问示例**

> 检查最近 7 天的记录是否完整。按外部发送量列出前三个应用编号，指出上传最集中的时段。如果只有 TCP 采样，请说明限制，不估算流量。

[安装与常见问题](docs/guide.md) · [MCP 配置及工具清单](docs/guide.md#mcp) · [下载源码](https://github.com/scrollsyou/system-good/releases/download/v0.1.0/SystemGood-v0.1.0-source.zip) · [从源码构建](docs/guide.md#从源码构建) · [MIT 许可证](LICENSE)
