# GDW-DPI v1.0.0 发布清单

SilverWolf 指定本清单所列的 GDW-DPI v1.0.0 原创材料适用 [Declaude Project License 1.2](LICENSE)（DPL 1.2）。接收人须符合第 1 节的资格条件，并按下文明确接受许可，方可依据第 2 节行使权利。

| 项目 | 内容 |
| --- | --- |
| 许可方及版权声明 | SilverWolf · Copyright (c) 2027 SilverWolf |
| 项目及版本 | GDW-DPI v1.0.0 |
| 固定源码提交 | [`bb4c5bf1d9028f87254daa9ffaf3819bffe97c35`](https://github.com/SilverWolfAcheron/GDW-DPI/tree/bb4c5bf1d9028f87254daa9ffaf3819bffe97c35) |
| 清单生效时间（UTC） | `2027-01-01T15:23:19Z` |
| 许可条款 | `LicenseRef-Declaude-1.2` · [随附全文](LICENSE) · [固定版本](https://github.com/SilverWolfAcheron/GDW-DPI/blob/bb4c5bf1d9028f87254daa9ffaf3819bffe97c35/LICENSE) |
| 接受与通知 | [私有仓库联系步骤](#联系方式) · [签署声明](#许可接受方式) · [事件通知](#事件通知) |

## 授权范围

以下路径以固定源码提交为准，仅涵盖 SilverWolf 有权许可的原创部分。

| 类别 | 包含的路径 |
| --- | --- |
| 主程序与流量分析 | `main.cpp`、`offline_reader.h`、`profile/*.cpp`、`profile/*.h` |
| 构建与项目配置 | `CMakeLists.txt`、`GDW-DPI.slnx`、`GDW-DPI.vcxproj`、`.gitignore` |
| 基准与验证工具 | `bench/` 直属的 `*.cpp`、`*.js` 和 `*.ps1` 文件 |

本次随附的 [README.md](README.md) 也在授权范围内，以 Git 文件对象 `5ed5b29a99f62aa59b74d37628b67b37b6c195f6` 为准。与固定源码提交相比，本次仅更新 README 并增加本清单，程序源码和 DPL 原文保持不变。后续分支变更不会自动纳入 v1.0.0。

**排除项**包括 `bench/ref/` 全部内容、其他第三方代码与数据、Npcap 及其 SDK、DPL 许可文本本身以及其他不属于许可方的权利。第三方材料保留各自的声明与许可，包括 [FoxIO 对 JA4、JA4S 和 JA4H 的许可说明](https://github.com/FoxIO-LLC/ja4#licensing)。本清单不改变既有授权或法定权利。

## 联系方式

许可方通过 GitHub 账号 [@SilverWolfAcheron](https://github.com/SilverWolfAcheron) 接收签署声明、私下咨询及事件通知。请使用**发送方控制的私有 GitHub 仓库**。

1. 选择启用了 Issues 的 **Private** 仓库，确认只有适当的人员能查看。建议[新建一个空的专用仓库](https://github.com/new)并选择 **Private**。协作者可以访问仓库内容，请勿邀请其访问包含无关代码或敏感资料的仓库。
2. 在该仓库的 **Issues → New issue** 中填写并提交下方的签署声明或事件通知。不要将签名、事件详情或私有 Issue 链接贴到公开仓库。
3. 在 **Settings → Collaborators → Add people** 中[邀请协作者](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/repository-access-and-collaboration/inviting-collaborators-to-a-personal-repository) `SilverWolfAcheron`。如果对方已有访问权限，直接在私有 Issue 中提及 `@SilverWolfAcheron`。请检查邀请状态，确保对方能查阅并在后续通知时仍有访问权限。

[GDW-DPI 公开 Issue](https://github.com/SilverWolfAcheron/GDW-DPI/issues) 仅用于一般许可咨询。公开承诺、浏览、加星、Fork 或单独发出协作邀请均不构成接受。

## 许可接受方式

先阅读并保存 [LICENSE](LICENSE) 和本清单，核对 DPL 第 1 节的资格条件，包括持股与控制关系。可在签署前询问或选择不接受。组织应由有权代表该组织的人签署。

请将以下声明复制到私有 Issue，填写接收人、签署人和 UTC 时间，主动署名并按[联系方式](#联系方式)提交给许可方。建议标题为 `GDW-DPI v1.0.0 — DPL 1.2 Acceptance`。

```text
接收人（个人或组织全称）：
签署人及身份（本人或组织授权代表）：
签署时间（UTC，YYYY-MM-DDThh:mm:ssZ）：

我已阅读并代表上述接收人明确接受 GDW-DPI v1.0.0 的发布清单和
Declaude Project License 1.2（LicenseRef-Declaude-1.2）。
固定源码提交为 bb4c5bf1d9028f87254daa9ffaf3819bffe97c35。
我确认有权签署，接收人符合第 1 节规定的资格条件，包括所有权排除条款。
我理解并同意遵守项目范围内的工具限制、发布审查、记录保存和事件通知义务，
并了解违反条款可能导致许可终止。

签名：
```

本人或授权代表提交已签署的声明，并按上述步骤邀请或通知 `@SilverWolfAcheron` 后，即完成接受步骤。无需等待许可方另行批准。请私下保存签署记录、时间及所接受的条款和清单版本。

## 事件通知

发现 DPL 第 7 节所述事件的可信证据后，立即停止受影响的工作和分发，隔离相关变更。在知悉后 **24 小时内**，通过上述私有仓库另开 Issue 并通知 `@SilverWolfAcheron`，必要时通知可识别的受影响下游运营方。若法律禁止通知，应在法律允许后尽快通知。

建议标题为 `GDW-DPI v1.0.0 — DPL Incident`。写明受影响的版本、首次知悉时间、涉及的时段和工具调用路径、可能波及的范围及已采取的措施。请勿附上源码、原始提示词、凭据或个人数据。于知悉后 **7 个自然日内** 补充整改进展，恢复前按第 7、8 节完成核查。

## 再分发与发布审查

按第 4 节随分发材料保留版权和许可声明、完整的 `LICENSE`、本版本的 `RELEASE-SCHEDULE.md`、接受步骤、可公开的来源与修改记录及第三方声明。每位接收人须自行接受条款，直接从许可方获得授权。

发布或部署前，按第 5 节核对来源、访问权限、工具及自动回退路径、适用的爬虫控制与平台限制。由负责人私下签署带日期的审查记录，列明版本、检查内容、允许的调用路径、回退状态和结论。按第 6 节将接受、审查及必要的佐证记录私下保存 24 个月，法律要求更短期限时从其规定。

以上步骤配合 [DPL 1.2 全文](LICENSE) 使用。具体权利、限制、例外和义务以该许可条款为准。
