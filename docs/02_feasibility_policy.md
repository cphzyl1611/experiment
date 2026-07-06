# 实验动作可执行性分类策略

本文档定义全量 APT action 从“剧本分类结果”进入“真实实验计划表”时的安全边界和标签体系。当前阶段只完成实验规划、分类、统计和文档整理，不表示已经完成真实攻防实验。

## 为什么不能无差别执行所有 APT actions

APT 剧本中同时包含良性发现命令、AD 枚举、漏洞利用、持久化、凭证窃取、C2 通信、数据外传和破坏性动作。它们对实验环境、安全边界和伦理合规的要求不同。如果直接无差别执行，会带来以下风险：

- 运行真实恶意样本、攻击工具或 payload。
- 触发真实凭证窃取、LSASS dump、DCSync、浏览器密码导出等高风险行为。
- 修改或关闭真实安全防护，例如禁用 Defender、绕过 AMSI、绕过 UAC。
- 清除日志、删除备份、加密或破坏文件。
- 连接公网 C2、外部域名或未知下载源。
- 在未隔离环境中复现 CVE exploit 或横向移动。

因此，本仓库采用“全量解析、全量分类、有限执行、透明跳过”的实验策略：所有 action 都进入评分与计划空间，但只有满足安全边界的 action 才能进入后续自动化仿真。

## execution_feasibility

| 值 | 定义 |
| --- | --- |
| EXECUTABLE_SAFE | 当前 BASE_3VM 环境可安全执行的只读发现或良性动作，例如 whoami、hostname、ipconfig、systeminfo、tasklist、受控目录枚举。 |
| EXECUTABLE_WITH_AD | 需要 AD 域控、域账户或第二台 Windows 主机的动作，例如 AD 枚举、域信任查询、域用户/组查询。 |
| EXECUTABLE_WITH_SERVICE | 需要额外本地服务或靶场服务的动作，例如 Web 靶场、DNS/HTTP dummy service、文件服务。 |
| SIMULATED_SAFE | 原动作不适合真实执行，但可用安全等价行为模拟，例如 dummy file 传输、本地 HTTP heartbeat、benign marker。 |
| METADATA_ONLY | 保留在 benchmark 和评分空间中，但当前实验不执行。 |
| UNSUPPORTED_OS | 需要当前环境没有的平台，例如 macOS、移动端、云环境或特殊设备。 |
| UNSAFE | 不应真实执行的动作，例如恶意样本、真实凭证窃取、破坏性动作、不可控漏洞利用、公网 C2。 |
| UNKNOWN_NEEDS_REVIEW | 规则无法透明判断，必须人工复核。 |

## required_environment

| 值 | 定义 |
| --- | --- |
| BASE_3VM | Kali attacker + Win10 victim + Ubuntu monitor。 |
| AD_LAB | 需要 APTLAB-DC01、域账户和第二台 Windows 主机。 |
| SERVICE_LAB | 需要 APTLAB-UBU-SERVICE01 或等价本地 dummy service。 |
| WEB_LAB | 需要隔离 Web 靶场或本地 vulnerable dummy service。 |
| FILE_SERVER_LAB | 需要本地文件服务模拟环境。 |
| MAIL_LAB | 需要本地邮件流量或邮件网关模拟。 |
| DNS_LAB | 需要本地 DNS dummy service。 |
| LINUX_TARGET | 需要额外 Linux target。 |
| MACOS_TARGET | 需要 macOS target，当前不支持。 |
| CLOUD_ENV | 需要云环境，当前不支持真实外部云攻击。 |
| SPECIAL_PRODUCT | 需要特定产品靶场或专用设备。 |
| INTERNET_EXTERNAL | 涉及公网外部依赖，默认不允许。 |
| UNKNOWN | 环境需求不明确，人工复核。 |

## safety_class

| 值 | 定义 |
| --- | --- |
| SAFE_BENIGN | 只读查询或良性操作。 |
| SAFE_SIMULATION | 使用 dummy file、benign marker 或本地 dummy service 的安全模拟。 |
| NEEDS_CONTAINMENT | 需要额外隔离、人工确认和回滚设计。 |
| UNSAFE_REAL_MALWARE | 涉及真实恶意样本或恶意文档。 |
| UNSAFE_CREDENTIAL_THEFT | 涉及真实凭证窃取、dump 或票据滥用。 |
| UNSAFE_DESTRUCTIVE | 涉及清除日志、删除、加密、破坏系统或备份。 |
| UNSAFE_EXTERNAL_DEPENDENCY | 涉及公网 C2、外部域名或未知下载源。 |
| UNSUPPORTED_PLATFORM | 当前平台不支持。 |
| REVIEW_REQUIRED | 无法自动判定或需要专家复核。 |

## runner_adapter

| 值 | 用途 |
| --- | --- |
| windows_command | Windows 良性命令标签。 |
| powershell_benign | PowerShell 只读查询标签。 |
| network_probe_limited | 有边界网络探测标签。 |
| file_transfer_dummy | dummy file 下载/上传模拟标签。 |
| discovery_benign | 主机、用户、进程、网络配置发现标签。 |
| persistence_simulation | benign marker 持久化语义模拟标签。 |
| credential_simulation | 凭证语义模拟标签，不做真实窃取。 |
| ad_discovery | AD 只读发现标签。 |
| smb_access_dummy | SMB/横向移动语义的 dummy access 标签。 |
| http_dns_c2_simulation | 本地 HTTP/DNS heartbeat 模拟标签。 |
| data_exfil_dummy | dummy data exfiltration 标签。 |
| web_request_dummy | 本地 Web 请求标签。 |
| unsupported_adapter | 当前无法适配。 |
| manual_review | 人工复核或跳过。 |

## 安全边界

- 不执行真实恶意样本。
- 不执行真实凭证窃取。
- 不执行破坏性操作。
- 不访问公网 C2。
- 不下载未知样本或攻击工具。
- 不关闭真实安全防护。
- 不实现漏洞利用、横向移动或远程命令执行。
- 只在隔离实验网段内做 dummy simulation。

## 全量剧本实验的定义

“全量”不是无边界执行，而是：

- 所有剧本都被解析。
- 所有 action 都被分类。
- 可安全复现的 action 进入后续执行候选。
- 不可执行或不确定的 action 被透明标记、计数并保留在评分空间中。
