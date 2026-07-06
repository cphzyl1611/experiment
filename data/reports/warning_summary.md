# Warning Summary

This report summarizes non-fatal warnings from `data/errors/action_pool_warnings.csv`.

## Summary Table
| warning_type | count | affected_playbook_count | representative_actions | likely_reason | suggested_fix |
| --- | --- | --- | --- | --- | --- |
| markdown_json_name_mismatch | 579 | 48 | 6000002:net localgroup - user discovery; 6000003:GRIFFON malicious document delivery; 6000003:SERVHELPER ISO/LNK delivery; 6000003:DarkGate RAT download; 6000003:PlugX RAT download | Markdown 人工归因动作与 JSON 原始动作名称不完全匹配; this is not a fatal parse failure. | Add a mapping override or improve fuzzy matching for renamed/abbreviated actions. |
| missing_attribution_fields | 665 | 49 | 6000004:X-Scan port scan; 6000004:MASSCAN port scan; 6000008:WAF scan (reconnaissance); 6000008:ESXi scan (reconnaissance); 6000008:X-Scan port scan | The source action lacks one or more L1/L4/ATT&CK/stage_logic fields after Markdown+JSON merge. | Review the action in 交付物1 and the source playbook; fill missing attribution manually where needed. |

## Interpretation Notes

- `markdown_json_name_mismatch`: Markdown 人工归因动作与 JSON 原始动作名称不完全匹配，不是解析失败；相关 action 仍保留人工归因字段，只是 action_type/os/description 可能为 UNKNOWN。
- `missing_attribution_fields`: 部分 JSON-only 或未匹配 action 缺少 L1/L4/ATT&CK/stage_logic 字段，需要人工补齐或接受 UNKNOWN。

## Parse Error Status

No fatal parse errors were recorded.
