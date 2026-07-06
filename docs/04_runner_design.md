# Runner 接口设计

后续可以开发 emulation orchestrator，但它必须读取 `data/run_plans/run_plan.csv` 中明确允许执行的 action。runner 不是无边界攻击脚本，也不是一键攻击框架。

## 基本原则

- runner 只消费计划表，不直接解析原始 APT playbook。
- runner 只执行 `should_execute_in_phase1/2/3` 为 `yes` 且通过人工复核的 action。
- runner 必须拒绝 `UNSAFE`、`UNKNOWN_NEEDS_REVIEW`、`UNSUPPORTED_OS` 和 `manual_review_required=yes` 且未审批的 action。
- adapter 只是受控仿真接口，不实现真实攻击 payload。
- 所有执行都必须在隔离实验网段内完成。

## 最小接口

```python
class Adapter:
    name: str

    def dry_run(self, action: dict) -> dict:
        """Return the planned benign operation without touching the target."""

    def run(self, action: dict, timeout_seconds: int, evidence_dir: str) -> dict:
        """Run only approved benign or dummy simulation behavior."""

    def cleanup(self, action: dict, evidence_dir: str) -> dict:
        """Remove benign markers or dummy files created by this adapter."""
```

## 每个 adapter 必须支持

- dry-run：输出将要做什么，不改变环境。
- timeout：任何动作必须有硬超时。
- evidence output：记录命令元数据、stdout/stderr 摘要、文件 hash、时间戳。
- cleanup：清理 dummy files、benign markers、临时服务状态。
- allowlist：只允许明确列入的 benign operation。

## adapter 标签含义

| adapter | 后续接口边界 |
| --- | --- |
| discovery_benign | 只读发现命令，例如 whoami、hostname、systeminfo。 |
| powershell_benign | 只读 PowerShell 查询，不允许下载执行、绕过策略、混淆 payload。 |
| file_transfer_dummy | 只传输 dummy file，不下载样本或工具。 |
| http_dns_c2_simulation | 只连接本地 dummy HTTP/DNS service，不访问公网 C2。 |
| persistence_simulation | 只创建 benign marker，不写真实自启动或计划任务。 |
| credential_simulation | 只记录凭证语义，不读取、dump、导出真实凭证。 |
| ad_discovery | 只读 AD discovery，必须在 AD_LAB 和合成账户中运行。 |
| smb_access_dummy | 只做 dummy access 语义，不做远程命令执行。 |
| data_exfil_dummy | 只处理 dummy data，不接触真实敏感数据。 |
| manual_review | runner 必须拒绝自动执行。 |

## run_plan 消费流程

1. 读取 `data/run_plans/run_plan.csv`。
2. 过滤当前 phase 对应的 `should_execute_in_phase* = yes`。
3. 拒绝 `manual_review_required = yes` 且无审批记录的 action。
4. 根据 `runner_adapter` 选择 adapter。
5. 默认先 dry-run。
6. dry-run 通过后执行受控 benign/dummy 行为。
7. 写入 evidence 和 observation。
8. 执行 cleanup。

当前仓库暂不实现真实动作执行逻辑，只保留上述接口设计。
