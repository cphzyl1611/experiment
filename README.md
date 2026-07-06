# APT 防御评分框架实验仓库

## Project Purpose

本仓库用于支撑论文《APT 防御评分框架》的真实实验设计。当前阶段的目标是把全量 APT playbook/action 从剧本分类结果整理为可复核的实验动作池、可执行性分类表、环境需求统计和 run plan。

当前仓库完成的是实验计划与可执行性分类，不是已经完成真实攻防实验，也不是一键攻击脚本。

## Dataset Processing Status

- 已识别 `APT数据集/playbooks/*.json`：53 个 playbooks。
- 已解析 `docs/交付物1_剧本分类表.md` 并优先保留人工 L1/L4 归因信息。
- 已将 Markdown 分类结果与 JSON playbook action 合并为动作池。
- 已生成 2,375 条 action 级实验规划记录。
- 未执行任何攻击动作、payload、样本下载、漏洞利用或系统安全配置修改。

## Generated Files

- `data/parsed/experiment_action_pool.csv`
- `data/feasibility/feasibility_labels.csv`
- `data/reports/feasibility_summary.md`
- `data/reports/feasibility_summary.csv`
- `data/reports/environment_requirements.csv`
- `data/run_plans/run_plan.csv`
- `data/run_plans/run_plan_summary.md`
- `data/errors/action_pool_warnings.csv`
- `data/errors/parse_errors.csv`
- `docs/02_feasibility_policy.md`
- `docs/03_testbed_gap_analysis.md`
- `docs/04_runner_design.md`
- `docs/05_next_steps.md`
- `docs/06_manual_review_plan.md`
- `data/reports/warning_summary.md`
- `data/reports/warning_summary.csv`

## Feasibility Summary

| execution_feasibility | action_count |
| --- | ---: |
| EXECUTABLE_SAFE | 275 |
| EXECUTABLE_WITH_AD | 180 |
| EXECUTABLE_WITH_SERVICE | 177 |
| SIMULATED_SAFE | 527 |
| UNKNOWN_NEEDS_REVIEW | 693 |
| UNSAFE | 492 |
| UNSUPPORTED_OS | 31 |

Run plan 当前统计：

- Phase 1 当前三台 VM 可覆盖：468 actions。
- Phase 2 增加 AD_LAB 后候选：180 actions。
- Phase 3 增加服务环境后候选：352 actions。
- 需要人工复核或跳过：1,675 actions。

## Warnings and Manual Review

`data/errors/action_pool_warnings.csv` 已汇总到 `data/reports/warning_summary.md` 和 `data/reports/warning_summary.csv`：

| warning_type | count | 说明 |
| --- | ---: | --- |
| markdown_json_name_mismatch | 579 | Markdown 人工归因动作与 JSON 原始动作名称不完全匹配，不是解析失败。 |
| missing_attribution_fields | 665 | 部分 JSON-only 或未匹配 action 缺少 L1/L4/ATT&CK/stage_logic 字段。 |

`data/errors/parse_errors.csv` 当前只有表头；未记录 fatal parse errors。

人工复核计划见 `docs/06_manual_review_plan.md`。复核顺序建议为：先看 Phase 1 的 468 条，再看 AD_LAB 的 180 条；UNSAFE 保持跳过或安全模拟，unsupported OS 保持透明计数。

## Current Testbed

当前基础环境：

- APTLAB-KALI-ATTACKER01
- APTLAB-WIN10-VICTIM01
- APTLAB-UBU-MONITOR01

建议新增：

- APTLAB-DC01
- APTLAB-WIN10-VICTIM02
- APTLAB-UBU-SERVICE01

## Next Steps

1. 人工复核 `UNKNOWN_NEEDS_REVIEW`、`UNSAFE` 和 `UNSUPPORTED_OS`。
2. 抽样核验 Phase 1 的 468 条 action，确认只包含良性或安全模拟。
3. 部署 AD_LAB 和 SERVICE_LAB 后重新运行分类与 run plan。
4. 设计 `observation.csv` 和 `score_input.csv`，把真实仿真观测接入论文 Evaluation。
