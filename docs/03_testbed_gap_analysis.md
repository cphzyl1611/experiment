# 实验环境缺口分析

本文档基于 `data/reports/environment_requirements.csv` 和 `data/run_plans/run_plan_summary.md` 生成，用于说明当前三台 VM 能覆盖的 action 类型，以及后续扩展 AD/service lab 的优先级。

## 当前三台 VM

- APTLAB-KALI-ATTACKER01
- APTLAB-WIN10-VICTIM01
- APTLAB-UBU-MONITOR01

当前 BASE_3VM 主要覆盖良性发现、只读查询、受控 dummy file 操作、本地 PowerShell 查询、安全模拟和少量本地网络请求。当前生成结果中，`BASE_3VM` 环境相关 action 为 627 条，其中 run plan 中 Phase 1 可直接覆盖 468 条。

## 当前环境能覆盖的 action 类型

- 主机与用户发现：whoami、hostname、ipconfig、systeminfo、tasklist、wmic 查询。
- 本地组/用户只读查询：net user、net localgroup 等不触发域依赖的查询。
- 安全软件与系统状态发现：AV 列表、网络配置、进程列表、驱动器枚举。
- dummy file 操作：本地受控文件创建、复制、上传/下载语义模拟。
- 安全模拟：不修改真实持久化路径的 benign marker、不触发外联的本地 heartbeat。

## 当前环境不能覆盖的 action 类型

- AD 域枚举、域信任、域控发现、域用户/组查询。
- Kerberos、Kerberoasting、票据相关动作。
- SMB/RDP/WinRM/WMI 远程执行或横向移动语义。
- 需要本地 Web、DNS、FTP、邮件、文件服务器的服务型动作。
- 真实 CVE exploit、真实漏洞利用、真实恶意样本执行。
- LSASS dump、DCSync、Mimikatz、LaZagne、浏览器凭证导出等凭证窃取。
- 清除日志、删除卷影、加密文件、破坏系统等破坏性动作。
- macOS、云环境、特殊产品或设备相关动作。

## 是否需要新增环境

| 新增资源 | 是否需要 | 依据 |
| --- | --- | --- |
| APTLAB-DC01 | 需要 | `AD_LAB` 相关 action 为 208 条，Phase 2 候选 180 条。 |
| APTLAB-WIN10-VICTIM02 | 需要 | AD、横向移动和多主机访问语义需要第二台 Windows 主机。 |
| APTLAB-UBU-SERVICE01 | 需要 | `SERVICE_LAB` 相关 action 为 272 条，另有 `WEB_LAB` 80 条。 |

## 部署优先级

| required_environment | action_count | playbook_count | recommended_vm_or_service | priority |
| --- | ---: | ---: | --- | --- |
| BASE_3VM | 627 | 53 | Kali + Win10 + Ubuntu monitor | P0 |
| AD_LAB | 208 | 47 | APTLAB-DC01 + APTLAB-WIN10-VICTIM02 | P1 |
| SERVICE_LAB | 272 | 52 | APTLAB-UBU-SERVICE01 | P2 |
| WEB_LAB | 80 | 32 | local vulnerable web dummy service | P2 |
| CLOUD_ENV | 20 | 17 | unsupported cloud sandbox required | P3 |
| MACOS_TARGET | 6 | 6 | unsupported until macOS target exists | P3 |
| SPECIAL_PRODUCT | 5 | 4 | dedicated product lab required | P3 |
| UNKNOWN | 1157 | 53 | manual review required | REVIEW |

## 建议

1. 先复核 Phase 1 的 468 条 action，确认它们只包含 SAFE_BENIGN 或 SAFE_SIMULATION。
2. 第二优先级部署 AD_LAB：APTLAB-DC01 与 APTLAB-WIN10-VICTIM02，用于 AD discovery 和有限 dummy access。
3. 第三优先级部署 APTLAB-UBU-SERVICE01，并拆分 HTTP/DNS/FTP/Web dummy service。
4. 对 UNKNOWN、UNSAFE、UNSUPPORTED_OS 保持透明计数，不进入自动执行器。
