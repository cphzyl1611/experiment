# 下一步工作

当前仓库已经完成从全量剧本分类结果到实验计划表的工程化整理：动作池、可执行性标签、环境需求统计、run plan 和策略文档。下一阶段应先复核，再进入受控仿真。

## 人工复核 UNKNOWN_NEEDS_REVIEW

1. 打开 `data/feasibility/feasibility_labels.csv`，筛选 `execution_feasibility = UNKNOWN_NEEDS_REVIEW`。
2. 按 `action_name`、`action_description`、`attck_technique`、`action_type` 和 `source_file` 复核。
3. 判断是否能替换为 benign/dummy simulation。
4. 若能安全模拟，更新 `configs/feasibility_rules.yaml` 的关键词或补充人工 override 表。
5. 若不能安全模拟，保持 `METADATA_ONLY` 或 `UNSAFE`，并写明原因。

## 确认 Phase 1 可执行动作

1. 筛选 `data/run_plans/run_plan.csv` 中 `should_execute_in_phase1 = yes` 的 468 条 action。
2. 确认 `safety_class` 只包含 `SAFE_BENIGN` 或 `SAFE_SIMULATION`。
3. 确认每条 action 的 `runner_adapter` 不需要 AD、外部服务或真实 payload。
4. 为每类 adapter 设计 dry-run 样例和 cleanup 验收项。
5. 抽样人工复核后，再考虑开发最小 runner。

## 部署 AD_LAB

建议新增：

- APTLAB-DC01
- APTLAB-WIN10-VICTIM02

AD_LAB 只用于合成域、合成用户、只读 AD discovery 和 dummy access。不要在 AD_LAB 中执行真实凭证窃取、DCSync、Kerberoasting 攻击或横向移动命令执行。

## 部署 SERVICE_LAB

建议新增：

- APTLAB-UBU-SERVICE01

优先提供本地 HTTP/DNS/FTP/Web dummy service，用于替换 C2 heartbeat、文件传输和 Web 请求语义。所有服务必须绑定实验网段，不访问公网 C2 或外部下载源。

## 设计 observation.csv

建议字段：

- run_id
- phase
- playbook_id
- action_id
- runner_adapter
- dry_run
- started_at
- finished_at
- status
- evidence_path
- cleanup_status
- observation_note

`observation.csv` 记录实际仿真观测，不应包含真实凭证、恶意样本或敏感业务数据。

## 设计 score_input.csv

建议字段：

- playbook_id
- action_id
- l1_domain
- l4_code
- execution_feasibility
- required_environment
- safety_class
- observed
- detection_hit
- prevention_hit
- evidence_quality
- score_weight
- scoring_note

该表用于把 action 分类与真实实验观测连接到论文评分框架。

## 接入论文 Evaluation

1. 在 Evaluation 中区分“全量分类覆盖率”和“真实仿真覆盖率”。
2. 对不可执行 action 只计入透明标记和元数据空间，不夸大为真实执行。
3. 报告 Phase 1/2/3 的覆盖提升。
4. 报告 UNKNOWN、UNSAFE、UNSUPPORTED_OS 的残余比例。
5. 将 `feasibility_summary.md`、`run_plan_summary.md` 和后续 `score_input.csv` 作为实验可复现证据。
