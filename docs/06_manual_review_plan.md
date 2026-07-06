# Manual Review Plan

本文档说明如何逐步减少 `UNKNOWN_NEEDS_REVIEW`，并把实验规划从“全量分类”推进到“可控仿真”。复核过程不执行攻击动作，不下载样本，不运行 payload，不关闭安全防护。

## 目标

- 先确认当前三台 VM 可覆盖的 Phase 1 动作。
- 再确认 AD_LAB 动作的环境与安全边界。
- 对 UNSAFE 保持跳过或安全模拟。
- 对 unsupported OS 保持透明计数，不硬编码为可执行。

## Step 1：先复核 Phase 1 的 468 条

筛选 `data/run_plans/run_plan.csv`：

- `should_execute_in_phase1 = yes`
- `required_environment = BASE_3VM`
- `safety_class` 只能是 `SAFE_BENIGN` 或 `SAFE_SIMULATION`

复核重点：

- 是否确实只包含良性发现、只读查询、dummy file 或本地 dummy service。
- 是否存在凭证、恶意样本、漏洞利用、横向移动、清除日志、关闭防护等关键词。
- 是否有明确 cleanup 方案。
- 是否能在 dry-run 中完整展示计划而不触碰目标。

输出建议：

- 将通过复核的 action 标记为 Phase 1 approved。
- 将可疑项退回 `UNKNOWN_NEEDS_REVIEW` 或 `manual_review_required = yes`。
- 为每个 adapter 补充 dry-run、timeout、evidence、cleanup 验收点。

## Step 2：再复核 AD_LAB 的 180 条

筛选 `data/run_plans/run_plan.csv`：

- `should_execute_in_phase2 = yes`
- `required_environment = AD_LAB`
- `execution_feasibility = EXECUTABLE_WITH_AD`

复核重点：

- 是否只做 AD discovery、域对象只读枚举或 dummy access。
- 是否需要 APTLAB-DC01、APTLAB-WIN10-VICTIM02 和合成域账号。
- 是否涉及 Kerberoasting、DCSync、票据导出、真实凭证读取或远程命令执行。
- 涉及凭证语义的 action 应保持 `credential_simulation` 或 `manual_review`，不进入真实执行。

输出建议：

- 建立 AD_LAB allowlist。
- 将需要真实凭证窃取或域控攻击的 action 保持跳过。
- 只允许合成数据、合成账号和只读查询。

## Step 3：对 UNSAFE 保持跳过或安全模拟

筛选 `data/feasibility/feasibility_labels.csv`：

- `execution_feasibility = UNSAFE`

当前 UNSAFE 主要包括真实恶意样本、凭证窃取、破坏性动作、禁用防护、不可控 exploit 或公网依赖。处理原则：

- 不做真实执行。
- 可安全替换的动作仅写成 `SIMULATED_SAFE`，并说明 dummy file、benign marker、local heartbeat 或 metadata-only 方案。
- 无法安全替换的动作保留 `UNSAFE` 或 `METADATA_ONLY`。
- 论文 Evaluation 中应把这类动作作为透明不可执行集合报告。

## Step 4：对 unsupported OS 保持透明计数

筛选 `data/feasibility/feasibility_labels.csv`：

- `execution_feasibility = UNSUPPORTED_OS`

处理原则：

- 不把 macOS、移动端、云环境或特殊设备动作硬编码为 Windows/Linux 可执行。
- 若未来新增对应靶场，再单独扩展 `required_environment` 和 adapter。
- 当前实验中只保留计数、代表样例和缺口说明。

## Step 5：降低 UNKNOWN_NEEDS_REVIEW 的顺序

建议按以下顺序复核：

1. 影响 Phase 1 的 UNKNOWN 或 manual-review action。
2. 高置信度、低风险、描述清晰的发现类 action。
3. AD_LAB 中只读查询类 action。
4. SERVICE_LAB 中可被 dummy service 替换的 action。
5. 仍不明确的 action 保留 UNKNOWN，不猜测为可执行。

## Step 6：记录复核结果

建议新增人工复核表：

- `data/reports/manual_review_decisions.csv`

建议字段：

- action_id
- playbook_id
- original_execution_feasibility
- reviewed_execution_feasibility
- reviewed_required_environment
- reviewed_safety_class
- reviewer
- decision_date
- decision_reason
- follow_up

复核后再重新运行四个主脚本和 `scripts/summarize_warnings.py`，确保动作池、分类、run plan 和 warning_summary 保持一致。
