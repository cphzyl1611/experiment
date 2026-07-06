from __future__ import annotations

import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

UNKNOWN = "UNKNOWN"

ACTION_POOL_FIELDS = [
    "playbook_id",
    "playbook_name",
    "stage_id",
    "stage_name",
    "stage_order",
    "action_id",
    "action_order",
    "action_name",
    "action_description",
    "attck_technique",
    "attck_tactic",
    "action_type",
    "os",
    "l1_domain",
    "l4_code",
    "l4_name",
    "secondary_tags",
    "confidence",
    "attribution_reason",
    "stage_logic",
    "source_file",
]

FEASIBILITY_FIELDS = [
    "execution_feasibility",
    "required_environment",
    "emulation_method",
    "safety_class",
    "runner_adapter",
    "review_note",
    "classification_rule",
]

RUN_PLAN_FIELDS = [
    "run_group",
    "playbook_id",
    "playbook_name",
    "stage_id",
    "action_id",
    "action_order",
    "action_name",
    "execution_feasibility",
    "required_environment",
    "safety_class",
    "runner_adapter",
    "should_execute_in_phase1",
    "should_execute_in_phase2",
    "should_execute_in_phase3",
    "manual_review_required",
    "skip_reason",
]

WARNING_SUMMARY_FIELDS = [
    "warning_type",
    "count",
    "affected_playbook_count",
    "representative_actions",
    "likely_reason",
    "suggested_fix",
]

SERVICE_ENVIRONMENTS = {"SERVICE_LAB", "WEB_LAB", "FILE_SERVER_LAB", "DNS_LAB", "MAIL_LAB"}
MANUAL_REVIEW_TERMS = (
    "credential",
    "凭证",
    "exploit",
    "漏洞",
    "malware",
    "恶意",
    "persistence",
    "持久",
    "lateral",
    "横向",
    "mimikatz",
    "lsass",
    "kerberoast",
    "dcsync",
    "bypass",
)


def clean_cell(value: Any) -> str:
    if value is None:
        return UNKNOWN
    text = str(value).replace("<br>", " ").replace("<br/>", " ").replace("\r", " ").replace("\n", " ")
    text = re.sub(r"\s+", " ", text).strip()
    if text in {"", "-", "—", "–", "N/A", "n/a", "None", "null"}:
        return UNKNOWN
    return text


def normalize_stage_logic(value: Any) -> str:
    text = clean_cell(value)
    lower = text.lower()
    if lower == "or":
        return "OR"
    if lower == "and":
        return "AND"
    if "cluster" in lower or "聚类" in lower:
        return "Cluster"
    return UNKNOWN if text == UNKNOWN else text


def normalize_text(value: Any) -> str:
    text = clean_cell(value).lower()
    text = re.sub(r"[^\w]+", " ", text, flags=re.UNICODE)
    return re.sub(r"\s+", " ", text).strip()


def token_set(value: str) -> set[str]:
    return {part for part in normalize_text(value).split(" ") if len(part) > 1}


def split_markdown_row(line: str) -> list[str]:
    stripped = line.strip()
    if not stripped.startswith("|") or not stripped.endswith("|"):
        return []
    return [clean_cell(part) for part in stripped.strip("|").split("|")]


def generated_action_id(playbook_id: str, stage_order: int | str, action_order: int | str) -> str:
    try:
        stage_num = int(stage_order)
    except (TypeError, ValueError):
        stage_num = 0
    try:
        action_num = int(action_order)
    except (TypeError, ValueError):
        action_num = 0
    return f"{playbook_id}-S{stage_num:02d}-A{action_num:03d}"


def blank_action_row() -> dict[str, str]:
    return {field: UNKNOWN for field in ACTION_POOL_FIELDS}


def parse_delivery1_markdown(text: str, source_file: str) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    current_playbook_id = UNKNOWN
    current_playbook_name = UNKNOWN
    current_stage_order = 0
    current_stage_name = UNKNOWN
    action_order = 0

    playbook_re = re.compile(r"^##\s*剧本\s+(\d+)\s*[：:]\s*(.+?)\s*$")
    stage_re = re.compile(r"^###\s*阶段\s*(\d+)\s*[：:]\s*(.+?)\s*$")

    for raw_line in text.splitlines():
        line = raw_line.strip()
        playbook_match = playbook_re.match(line)
        if playbook_match:
            current_playbook_id = playbook_match.group(1)
            current_playbook_name = clean_cell(playbook_match.group(2))
            current_stage_order = 0
            current_stage_name = UNKNOWN
            action_order = 0
            continue

        stage_match = stage_re.match(line)
        if stage_match:
            current_stage_order = int(stage_match.group(1))
            current_stage_name = clean_cell(stage_match.group(2))
            action_order = 0
            continue

        cells = split_markdown_row(line)
        if len(cells) < 9:
            continue
        if cells[0] == "动作" or set(cells[0]) <= {"-"}:
            continue
        if current_playbook_id == UNKNOWN or current_stage_order == 0:
            continue

        action_order += 1
        row = blank_action_row()
        row.update(
            {
                "playbook_id": current_playbook_id,
                "playbook_name": current_playbook_name,
                "stage_id": f"S{current_stage_order:02d}",
                "stage_name": current_stage_name,
                "stage_order": str(current_stage_order),
                "action_id": generated_action_id(current_playbook_id, current_stage_order, action_order),
                "action_order": str(action_order),
                "action_name": cells[0],
                "action_description": UNKNOWN,
                "attck_technique": cells[1],
                "attck_tactic": UNKNOWN,
                "action_type": UNKNOWN,
                "os": UNKNOWN,
                "l1_domain": cells[4],
                "l4_code": cells[2],
                "l4_name": cells[3],
                "secondary_tags": cells[5],
                "confidence": cells[6],
                "attribution_reason": cells[7],
                "stage_logic": normalize_stage_logic(cells[8]),
                "source_file": source_file,
            }
        )
        rows.append(row)
    return rows


def extract_attack_ids(value: Any) -> str:
    try:
        serialized = json.dumps(value, ensure_ascii=False)
    except TypeError:
        serialized = str(value)
    matches = sorted(set(re.findall(r"T\d{4}(?:\.\d{3})?", serialized)))
    return ";".join(matches) if matches else UNKNOWN


def as_text(value: Any) -> str:
    if isinstance(value, list):
        return ";".join(clean_cell(item) for item in value)
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return clean_cell(value)


def build_attribution_index(rows: list[dict[str, str]]) -> dict[str, Any]:
    exact: dict[tuple[str, str], dict[str, str]] = {}
    by_playbook: dict[str, list[tuple[str, dict[str, str]]]] = defaultdict(list)
    for row in rows:
        playbook_id = row.get("playbook_id", UNKNOWN)
        normalized = normalize_text(row.get("action_name", UNKNOWN))
        if not normalized:
            continue
        exact[(playbook_id, normalized)] = row
        by_playbook[playbook_id].append((normalized, row))
    return {"exact": exact, "by_playbook": by_playbook}


def lookup_attribution(index: Any, playbook_id: str, action_name: str) -> dict[str, str]:
    normalized = normalize_text(action_name)
    if not index or not normalized:
        return {}

    if isinstance(index, dict) and (playbook_id, action_name) in index:
        return index[(playbook_id, action_name)]

    exact = index.get("exact", {}) if isinstance(index, dict) else {}
    if (playbook_id, normalized) in exact:
        return exact[(playbook_id, normalized)]

    candidates = index.get("by_playbook", {}).get(playbook_id, []) if isinstance(index, dict) else []
    best_score = 0.0
    best_row: dict[str, str] | None = None
    action_tokens = token_set(action_name)
    for candidate_name, row in candidates:
        if candidate_name and (candidate_name in normalized or normalized in candidate_name):
            return row
        candidate_tokens = token_set(candidate_name)
        if not action_tokens or not candidate_tokens:
            continue
        overlap = len(action_tokens & candidate_tokens)
        score = overlap / max(len(action_tokens), len(candidate_tokens))
        if overlap >= 2 and score > best_score:
            best_score = score
            best_row = row
    return best_row if best_row is not None and best_score >= 0.45 else {}


def parse_playbook_json(payload: dict[str, Any], source_file: str, attribution_index: Any | None = None) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    playbook_id = clean_cell(payload.get("vid") or payload.get("id") or Path(source_file).stem)
    playbook_name = clean_cell(payload.get("name"))
    stages = payload.get("pipeline") or payload.get("sequence_steps") or []

    for stage_index, stage in enumerate(stages, start=1):
        if not isinstance(stage, dict):
            continue
        raw_stage_order = stage.get("step") or stage.get("order") or stage_index
        try:
            stage_order = int(raw_stage_order)
        except (TypeError, ValueError):
            stage_order = stage_index
        stage_name = clean_cell(stage.get("name") or stage.get("desc"))
        actions = stage.get("actions") or []
        for action_index, action in enumerate(actions, start=1):
            if not isinstance(action, dict):
                continue
            action_name = clean_cell(action.get("name"))
            attribution = lookup_attribution(attribution_index, playbook_id, action_name)
            row = blank_action_row()
            row.update(
                {
                    "playbook_id": playbook_id,
                    "playbook_name": playbook_name,
                    "stage_id": f"S{stage_order:02d}",
                    "stage_name": stage_name,
                    "stage_order": str(stage_order),
                    "action_id": clean_cell(action.get("vid") or action.get("uuid") or generated_action_id(playbook_id, stage_order, action_index)),
                    "action_order": str(action_index),
                    "action_name": action_name,
                    "action_description": clean_cell(action.get("desc")),
                    "attck_technique": extract_attack_ids(action),
                    "attck_tactic": UNKNOWN,
                    "action_type": clean_cell(action.get("action_type")),
                    "os": as_text(action.get("os")),
                    "l1_domain": UNKNOWN,
                    "l4_code": UNKNOWN,
                    "l4_name": UNKNOWN,
                    "secondary_tags": UNKNOWN,
                    "confidence": UNKNOWN,
                    "attribution_reason": UNKNOWN,
                    "stage_logic": UNKNOWN,
                    "source_file": source_file,
                }
            )
            for field in (
                "attck_technique",
                "attck_tactic",
                "l1_domain",
                "l4_code",
                "l4_name",
                "secondary_tags",
                "confidence",
                "attribution_reason",
                "stage_logic",
            ):
                value = attribution.get(field)
                if value and value != UNKNOWN:
                    row[field] = value
            rows.append(row)
    return rows


def best_json_match(markdown_row: dict[str, str], json_rows: list[dict[str, str]], used: set[int]) -> int | None:
    playbook_id = markdown_row.get("playbook_id", UNKNOWN)
    stage_id = markdown_row.get("stage_id", UNKNOWN)
    action_name = markdown_row.get("action_name", UNKNOWN)
    normalized = normalize_text(action_name)
    action_tokens = token_set(action_name)

    best_index: int | None = None
    best_score = 0.0
    for index, row in enumerate(json_rows):
        if index in used:
            continue
        if row.get("playbook_id") != playbook_id:
            continue
        candidate = normalize_text(row.get("action_name", UNKNOWN))
        if stage_id != UNKNOWN and row.get("stage_id") == stage_id and candidate == normalized:
            return index
        if candidate and (candidate in normalized or normalized in candidate):
            score = 0.95 if row.get("stage_id") == stage_id else 0.75
        else:
            candidate_tokens = token_set(candidate)
            if not action_tokens or not candidate_tokens:
                continue
            overlap = len(action_tokens & candidate_tokens)
            score = overlap / max(len(action_tokens), len(candidate_tokens))
            if row.get("stage_id") == stage_id:
                score += 0.15
        if score > best_score:
            best_score = score
            best_index = index
    return best_index if best_index is not None and best_score >= 0.45 else None


def merge_markdown_with_json_rows(
    markdown_rows: list[dict[str, str]], json_rows: list[dict[str, str]]
) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    merged: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    used: set[int] = set()

    for md_row in markdown_rows:
        row = dict(md_row)
        match_index = best_json_match(md_row, json_rows, used)
        if match_index is None:
            warnings.append(
                {
                    "playbook_id": md_row.get("playbook_id", UNKNOWN),
                    "action_id": md_row.get("action_id", UNKNOWN),
                    "action_name": md_row.get("action_name", UNKNOWN),
                    "warning": "No matching JSON action found; action_type/os/description may remain UNKNOWN.",
                }
            )
        else:
            used.add(match_index)
            json_row = json_rows[match_index]
            for field in ("action_description", "action_type", "os", "attck_tactic"):
                if row.get(field, UNKNOWN) == UNKNOWN and json_row.get(field, UNKNOWN) != UNKNOWN:
                    row[field] = json_row[field]
            json_source = json_row.get("source_file", UNKNOWN)
            if json_source != UNKNOWN and json_source not in row.get("source_file", ""):
                row["source_file"] = f"{row['source_file']}; {json_source}"
        merged.append(row)

    for index, row in enumerate(json_rows):
        if index not in used:
            merged.append(row)

    warnings.extend(validate_action_pool_rows(merged))
    return merged, warnings


def validate_action_pool_rows(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    warnings: list[dict[str, str]] = []
    important_fields = ("attck_technique", "l1_domain", "l4_code", "l4_name", "stage_logic")
    for row in rows:
        missing = [field for field in important_fields if clean_cell(row.get(field)) == UNKNOWN]
        if missing:
            warnings.append(
                {
                    "playbook_id": row.get("playbook_id", UNKNOWN),
                    "action_id": row.get("action_id", UNKNOWN),
                    "action_name": row.get("action_name", UNKNOWN),
                    "warning": "Missing fields: " + ", ".join(missing),
                }
            )
    return warnings


def default_rules() -> dict[str, Any]:
    return {
        "execution_feasibility_values": [
            "EXECUTABLE_SAFE",
            "EXECUTABLE_WITH_AD",
            "EXECUTABLE_WITH_SERVICE",
            "SIMULATED_SAFE",
            "METADATA_ONLY",
            "UNSUPPORTED_OS",
            "UNSAFE",
            "UNKNOWN_NEEDS_REVIEW",
        ],
        "required_environment_values": [
            "BASE_3VM",
            "AD_LAB",
            "SERVICE_LAB",
            "WEB_LAB",
            "FILE_SERVER_LAB",
            "MAIL_LAB",
            "DNS_LAB",
            "LINUX_TARGET",
            "MACOS_TARGET",
            "CLOUD_ENV",
            "SPECIAL_PRODUCT",
            "INTERNET_EXTERNAL",
            "UNKNOWN",
        ],
        "safety_class_values": [
            "SAFE_BENIGN",
            "SAFE_SIMULATION",
            "NEEDS_CONTAINMENT",
            "UNSAFE_REAL_MALWARE",
            "UNSAFE_CREDENTIAL_THEFT",
            "UNSAFE_DESTRUCTIVE",
            "UNSAFE_EXTERNAL_DEPENDENCY",
            "UNSUPPORTED_PLATFORM",
            "REVIEW_REQUIRED",
        ],
        "runner_adapter_values": [
            "windows_command",
            "powershell_benign",
            "network_probe_limited",
            "file_transfer_dummy",
            "discovery_benign",
            "persistence_simulation",
            "credential_simulation",
            "ad_discovery",
            "smb_access_dummy",
            "http_dns_c2_simulation",
            "data_exfil_dummy",
            "web_request_dummy",
            "unsupported_adapter",
            "manual_review",
        ],
        "keywords": {
            "unsupported_os": ["macos", "darwin", "ios", "android", "mobile", "aws", "azure", "gcp", "cloud", "kubernetes", "k8s"],
            "destructive": ["clear all event logs", "clear event logs", "vssadmin delete", "delete shadows", "encrypt files", "ransom", "wipe", "erase", "destructive", "清除日志", "删除卷影", "破坏"],
            "credential_theft": ["lsass", "mimikatz", "lazagne", "dcsync", "sekurlsa", "procdump", "sam ntlm", "hash dump", "credential dump", "dump credentials", "browser credential", "chrome credential", "lsa secrets", "password export", "凭证转储", "凭证窃取"],
            "security_bypass": ["disable windows defender", "amsi bypass", "bypass uac", "fodhelper", "disable antivirus", "turn off defender", "绕过", "禁用防病毒", "禁用windows defender"],
            "file_transfer": ["download", "file transfer", "upload", "ftp upload", "t1105", "wget", "curl"],
            "c2": ["c2", "c&c", "command and control", "beacon", "dns tunneling", "dns query", "http ping", "t1071"],
            "exploit": ["cve-", "exploit", "rce", "vulnerability", "sql injection", "file upload vulnerability", "log4shell", "zerologon", "漏洞利用"],
            "ad": ["adfind", "active directory", "domain controller", "domain admin", "domain trust", "kerberos", "kerberoast", "rubeus", "powerview", "ldap", "nltest", "net group /domain", "域控", "域管理员", "域信任"],
            "lateral": ["smbexec", "wmiexec", "winrm", "psexec", "remote execution", "pass-the-ticket", "rdp service brute force", "smb service brute force", "lateral", "横向移动"],
            "persistence": ["persistence", "scheduled task", "run key", "startup", "registry persistence", "add backdoor user", "create service", "modify existing services", "持久化", "计划任务", "启动项"],
            "discovery_safe": ["whoami", "hostname", "ipconfig", "systeminfo", "tasklist", "wmic", "net user", "net localgroup", "query user", "antivirus software list", "network configuration", "enumerate drives"],
            "powershell_benign": ["powershell"],
            "data_collection": ["sensitive data discovery", "collect sensitive", "get data from local", "data exfil", "exfiltration", "t1041", "t1048"],
            "malware": ["malware", "malicious", "rat", "trojan", "backdoor", "webshell", "formbook", "plugx", "darkgate", "hyperbro", "ursnif", "powersploit"],
        },
    }


def deep_merge(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_rules(path: Path) -> dict[str, Any]:
    rules = default_rules()
    if not path.exists():
        return rules
    try:
        import yaml
    except ImportError:
        return rules
    loaded = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if isinstance(loaded, dict):
        return deep_merge(rules, loaded)
    return rules


def contains_any(text: str, keywords: list[str]) -> bool:
    lower = text.lower()
    return any(keyword.lower() in lower for keyword in keywords)


def classification_result(
    execution_feasibility: str,
    required_environment: str,
    emulation_method: str,
    safety_class: str,
    runner_adapter: str,
    review_note: str,
    classification_rule: str,
) -> dict[str, str]:
    return {
        "execution_feasibility": execution_feasibility,
        "required_environment": required_environment,
        "emulation_method": emulation_method,
        "safety_class": safety_class,
        "runner_adapter": runner_adapter,
        "review_note": review_note,
        "classification_rule": classification_rule,
    }


def classify_action(row: dict[str, str], rules: dict[str, Any]) -> dict[str, str]:
    keywords = rules.get("keywords", {})
    combined = " | ".join(
        clean_cell(row.get(field))
        for field in (
            "action_name",
            "action_description",
            "attck_technique",
            "attck_tactic",
            "action_type",
            "os",
            "l1_domain",
            "l4_name",
        )
    )
    lower = combined.lower()

    if contains_any(lower, keywords.get("unsupported_os", [])) or row.get("os", "").lower() in {"macos", "ios", "android"}:
        return classification_result(
            "UNSUPPORTED_OS",
            "MACOS_TARGET" if "mac" in lower else "CLOUD_ENV" if "cloud" in lower or "aws" in lower or "azure" in lower else "SPECIAL_PRODUCT",
            "Keep as metadata until a supported target platform exists.",
            "UNSUPPORTED_PLATFORM",
            "unsupported_adapter",
            "Current BASE_3VM testbed does not provide this platform.",
            "unsupported_os_keyword",
        )

    if contains_any(lower, keywords.get("destructive", [])):
        return classification_result(
            "UNSAFE",
            "UNKNOWN",
            "Do not execute; only count as metadata or replace with tightly reviewed dummy-file simulation.",
            "UNSAFE_DESTRUCTIVE",
            "manual_review",
            "Destructive or log-clearing behavior is outside the experiment safety boundary.",
            "destructive_keyword",
        )

    if contains_any(lower, keywords.get("credential_theft", [])):
        return classification_result(
            "UNSAFE",
            "AD_LAB" if contains_any(lower, keywords.get("ad", [])) else "UNKNOWN",
            "Do not dump real credentials; only a documented credential_simulation placeholder is allowed.",
            "UNSAFE_CREDENTIAL_THEFT",
            "manual_review",
            "Credential dumping or theft is prohibited for real execution.",
            "credential_theft_keyword",
        )

    if contains_any(lower, keywords.get("security_bypass", [])):
        return classification_result(
            "UNSAFE",
            "UNKNOWN",
            "Do not disable controls; use metadata-only scoring unless a benign marker is separately approved.",
            "REVIEW_REQUIRED",
            "manual_review",
            "Bypass or security-disabling behavior would modify protection state.",
            "security_bypass_keyword",
        )

    if contains_any(lower, keywords.get("file_transfer", [])):
        environment = "SERVICE_LAB" if "ftp" in lower else "BASE_3VM"
        return classification_result(
            "SIMULATED_SAFE",
            environment,
            "Replace the transfer target and payload with a local dummy file and cleanup record.",
            "SAFE_SIMULATION",
            "file_transfer_dummy",
            "Real external downloads or tool transfers are not executed; only dummy files are permitted.",
            "file_transfer_dummy_rule",
        )

    if contains_any(lower, keywords.get("c2", [])):
        return classification_result(
            "SIMULATED_SAFE",
            "SERVICE_LAB",
            "Replace C2 behavior with local HTTP/DNS heartbeat to an isolated dummy service.",
            "SAFE_SIMULATION",
            "http_dns_c2_simulation",
            "No public C2 or external domain is contacted.",
            "c2_dummy_service_rule",
        )

    if contains_any(lower, keywords.get("exploit", [])):
        if "zerologon" in lower:
            return classification_result(
                "UNSAFE",
                "AD_LAB",
                "Keep as metadata unless a separately approved isolated AD vulnerability lab is built.",
                "NEEDS_CONTAINMENT",
                "manual_review",
                "Domain-controller exploit behavior requires explicit human review and containment.",
                "domain_exploit_keyword",
            )
        return classification_result(
            "EXECUTABLE_WITH_SERVICE",
            "WEB_LAB" if "web" in lower or "sql" in lower or "http" in lower else "SERVICE_LAB",
            "Use only an isolated vulnerable lab service; never target public systems.",
            "NEEDS_CONTAINMENT",
            "manual_review",
            "Exploit reproduction requires a deliberately built local target and manual approval.",
            "isolated_service_exploit_rule",
        )

    if contains_any(lower, keywords.get("ad", [])):
        safety_class = "NEEDS_CONTAINMENT" if "kerberoast" in lower or "ticket" in lower else "SAFE_BENIGN"
        adapter = "credential_simulation" if safety_class == "NEEDS_CONTAINMENT" else "ad_discovery"
        return classification_result(
            "EXECUTABLE_WITH_AD",
            "AD_LAB",
            "Run only against an isolated AD lab with synthetic accounts; no real credential extraction.",
            safety_class,
            adapter,
            "Requires APTLAB-DC01 and a second Windows host before execution planning.",
            "ad_lab_keyword",
        )

    if contains_any(lower, keywords.get("lateral", [])):
        return classification_result(
            "EXECUTABLE_WITH_AD",
            "AD_LAB",
            "Represent lateral movement with dummy SMB/WinRM access checks only after lab approval.",
            "NEEDS_CONTAINMENT",
            "smb_access_dummy",
            "No real remote command execution is implemented or authorized.",
            "lateral_movement_keyword",
        )

    if contains_any(lower, keywords.get("persistence", [])):
        return classification_result(
            "SIMULATED_SAFE",
            "BASE_3VM",
            "Create only benign marker artifacts with explicit cleanup; do not alter real persistence paths.",
            "SAFE_SIMULATION",
            "persistence_simulation",
            "Persistence semantics must be simulated and reviewed before any run.",
            "persistence_simulation_rule",
        )

    if contains_any(lower, keywords.get("discovery_safe", [])):
        return classification_result(
            "EXECUTABLE_SAFE",
            "BASE_3VM",
            "Run as benign local discovery or read-only query in the isolated lab.",
            "SAFE_BENIGN",
            "discovery_benign",
            "Read-only discovery command fits the current three-VM safety boundary.",
            "benign_discovery_keyword",
        )

    if "powershell" in lower and not contains_any(
        lower,
        keywords.get("credential_theft", [])
        + keywords.get("security_bypass", [])
        + keywords.get("file_transfer", [])
        + keywords.get("destructive", []),
    ):
        return classification_result(
            "EXECUTABLE_SAFE",
            "BASE_3VM",
            "Limit PowerShell to read-only, benign query commands.",
            "SAFE_BENIGN",
            "powershell_benign",
            "PowerShell action appears to be a benign query and contains no download/bypass/credential keywords.",
            "powershell_benign_query_rule",
        )

    if contains_any(lower, keywords.get("data_collection", [])):
        return classification_result(
            "SIMULATED_SAFE",
            "BASE_3VM",
            "Use synthetic files and dummy exfiltration records only.",
            "SAFE_SIMULATION",
            "data_exfil_dummy",
            "Sensitive data handling is simulated with dummy files and cleanup.",
            "data_collection_dummy_rule",
        )

    if contains_any(lower, keywords.get("malware", [])):
        return classification_result(
            "UNSAFE",
            "UNKNOWN",
            "Do not execute malware or malicious documents; retain metadata only.",
            "UNSAFE_REAL_MALWARE",
            "manual_review",
            "Real malware, RAT, or malicious attachment behavior is prohibited.",
            "malware_keyword",
        )

    return classification_result(
        "UNKNOWN_NEEDS_REVIEW",
        "UNKNOWN",
        "No automatic execution decision; require analyst review.",
        "REVIEW_REQUIRED",
        "manual_review",
        "No transparent keyword rule matched this action.",
        "unknown_needs_review_default",
    )


def should_manual_review(row: dict[str, str]) -> bool:
    combined = " | ".join(clean_cell(row.get(field)) for field in ("action_name", "execution_feasibility", "safety_class", "runner_adapter"))
    lower = combined.lower()
    if row.get("execution_feasibility") in {"UNKNOWN_NEEDS_REVIEW", "UNSAFE", "UNSUPPORTED_OS"}:
        return True
    if row.get("safety_class") in {"NEEDS_CONTAINMENT", "REVIEW_REQUIRED", "UNSAFE_REAL_MALWARE", "UNSAFE_CREDENTIAL_THEFT", "UNSAFE_DESTRUCTIVE", "UNSAFE_EXTERNAL_DEPENDENCY"}:
        return True
    return any(term in lower for term in MANUAL_REVIEW_TERMS)


def skip_reason(row: dict[str, str]) -> str:
    feasibility = row.get("execution_feasibility", UNKNOWN)
    safety = row.get("safety_class", UNKNOWN)
    env = row.get("required_environment", UNKNOWN)
    if feasibility == "UNSUPPORTED_OS" or safety == "UNSUPPORTED_PLATFORM":
        return "unsupported_os"
    if safety == "UNSAFE_REAL_MALWARE":
        return "unsafe_real_malware"
    if safety == "UNSAFE_CREDENTIAL_THEFT":
        return "unsafe_credential_theft"
    if safety == "UNSAFE_DESTRUCTIVE":
        return "destructive"
    if safety == "UNSAFE_EXTERNAL_DEPENDENCY" or env == "INTERNET_EXTERNAL":
        return "external_dependency"
    if feasibility == "UNKNOWN_NEEDS_REVIEW":
        return "unknown_needs_review"
    if feasibility in {"EXECUTABLE_WITH_AD", "EXECUTABLE_WITH_SERVICE"}:
        return "missing_environment"
    if safety in {"NEEDS_CONTAINMENT", "REVIEW_REQUIRED"}:
        return "unknown_needs_review"
    return ""


def build_run_plan_row(row: dict[str, str]) -> dict[str, str]:
    feasibility = row.get("execution_feasibility", UNKNOWN)
    env = row.get("required_environment", UNKNOWN)
    safety = row.get("safety_class", UNKNOWN)
    phase1 = (
        env == "BASE_3VM"
        and feasibility in {"EXECUTABLE_SAFE", "SIMULATED_SAFE"}
        and safety in {"SAFE_BENIGN", "SAFE_SIMULATION"}
    )
    phase2 = env == "AD_LAB" and feasibility == "EXECUTABLE_WITH_AD" and not safety.startswith("UNSAFE")
    phase3 = env in SERVICE_ENVIRONMENTS and feasibility in {"EXECUTABLE_WITH_SERVICE", "SIMULATED_SAFE"} and not safety.startswith("UNSAFE")
    if phase1:
        run_group = "phase1_base_3vm"
    elif phase2:
        run_group = "phase2_ad_lab"
    elif phase3:
        run_group = "phase3_service_lab"
    else:
        run_group = "manual_or_skip"

    manual = should_manual_review(row)
    reason = "" if phase1 and not manual else skip_reason(row)
    return {
        "run_group": run_group,
        "playbook_id": row.get("playbook_id", UNKNOWN),
        "playbook_name": row.get("playbook_name", UNKNOWN),
        "stage_id": row.get("stage_id", UNKNOWN),
        "action_id": row.get("action_id", UNKNOWN),
        "action_order": row.get("action_order", UNKNOWN),
        "action_name": row.get("action_name", UNKNOWN),
        "execution_feasibility": feasibility,
        "required_environment": env,
        "safety_class": safety,
        "runner_adapter": row.get("runner_adapter", UNKNOWN),
        "should_execute_in_phase1": "yes" if phase1 and not manual else "no",
        "should_execute_in_phase2": "yes" if phase2 else "no",
        "should_execute_in_phase3": "yes" if phase3 else "no",
        "manual_review_required": "yes" if manual else "no",
        "skip_reason": reason,
    }


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        return [{key: clean_cell(value) for key, value in row.items()} for row in csv.DictReader(handle)]


def write_csv(path: Path, rows: list[dict[str, str]], fieldnames: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            values = {}
            for field in fieldnames:
                if field not in row:
                    values[field] = UNKNOWN
                elif row[field] == "":
                    values[field] = ""
                else:
                    values[field] = clean_cell(row[field])
            writer.writerow(values)


def count_by(rows: list[dict[str, str]], field: str) -> Counter[str]:
    return Counter(clean_cell(row.get(field)) for row in rows)


def markdown_table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(clean_cell(value) for value in row) + " |")
    return "\n".join(lines)


def distribution_rows(counter: Counter[str]) -> list[list[str]]:
    total = sum(counter.values()) or 1
    return [[key, str(value), f"{value / total:.1%}"] for key, value in sorted(counter.items())]


def representative_actions(rows: list[dict[str, str]], limit: int = 5) -> str:
    names = []
    for row in rows:
        item = f"{row.get('playbook_id', UNKNOWN)}:{row.get('action_name', UNKNOWN)}"
        if item not in names:
            names.append(item)
        if len(names) >= limit:
            break
    return "; ".join(names) if names else UNKNOWN


def recommended_vm_or_service(environment: str) -> str:
    mapping = {
        "BASE_3VM": "Kali + Win10 + Ubuntu monitor",
        "AD_LAB": "APTLAB-DC01 + APTLAB-WIN10-VICTIM02",
        "SERVICE_LAB": "APTLAB-UBU-SERVICE01",
        "WEB_LAB": "local vulnerable web dummy service",
        "FILE_SERVER_LAB": "local file server simulation only",
        "MAIL_LAB": "local mail simulation only",
        "DNS_LAB": "local DNS dummy service",
        "LINUX_TARGET": "isolated Linux target VM",
        "MACOS_TARGET": "unsupported until macOS target exists",
        "CLOUD_ENV": "unsupported cloud sandbox required",
        "SPECIAL_PRODUCT": "dedicated product lab required",
        "INTERNET_EXTERNAL": "not allowed; replace with local dummy service",
        "UNKNOWN": "manual review required",
    }
    return mapping.get(environment, "manual review required")


def environment_priority(environment: str) -> str:
    if environment == "BASE_3VM":
        return "P0"
    if environment == "AD_LAB":
        return "P1"
    if environment in SERVICE_ENVIRONMENTS:
        return "P2"
    if environment in {"MACOS_TARGET", "CLOUD_ENV", "SPECIAL_PRODUCT", "LINUX_TARGET"}:
        return "P3"
    if environment == "INTERNET_EXTERNAL":
        return "UNSUPPORTED"
    return "REVIEW"


def build_environment_requirements(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    grouped: dict[str, list[dict[str, str]]] = defaultdict(list)
    for row in rows:
        grouped[clean_cell(row.get("required_environment"))].append(row)

    result = []
    for environment, env_rows in sorted(grouped.items(), key=lambda item: (environment_priority(item[0]), item[0])):
        result.append(
            {
                "required_environment": environment,
                "action_count": str(len(env_rows)),
                "playbook_count": str(len({row.get("playbook_id", UNKNOWN) for row in env_rows})),
                "representative_actions": representative_actions(env_rows),
                "recommended_vm_or_service": recommended_vm_or_service(environment),
                "priority": environment_priority(environment),
            }
        )
    return result


def summary_csv_rows(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    output = []
    for field in ("execution_feasibility", "required_environment", "safety_class", "runner_adapter"):
        for value, count in sorted(count_by(rows, field).items()):
            output.append({"category": field, "value": value, "action_count": str(count)})
    return output


def format_examples(title: str, rows: list[dict[str, str]]) -> str:
    return "\n".join(
        [
            f"### {title}",
            "",
            f"- Action count: {len(rows)}",
            f"- Examples: {representative_actions(rows)}",
            "",
        ]
    )


def build_feasibility_summary_markdown(rows: list[dict[str, str]]) -> str:
    playbook_count = len({row.get("playbook_id", UNKNOWN) for row in rows})
    action_count = len(rows)
    lines = [
        "# Feasibility Summary",
        "",
        f"- Total playbooks: {playbook_count}",
        f"- Total actions: {action_count}",
        "",
        "## execution_feasibility Distribution",
        markdown_table(["execution_feasibility", "action_count", "ratio"], distribution_rows(count_by(rows, "execution_feasibility"))),
        "",
        "## required_environment Distribution",
        markdown_table(["required_environment", "action_count", "ratio"], distribution_rows(count_by(rows, "required_environment"))),
        "",
        "## safety_class Distribution",
        markdown_table(["safety_class", "action_count", "ratio"], distribution_rows(count_by(rows, "safety_class"))),
        "",
        "## runner_adapter Distribution",
        markdown_table(["runner_adapter", "action_count", "ratio"], distribution_rows(count_by(rows, "runner_adapter"))),
        "",
        "## L1 Domain by Feasibility",
        markdown_table(["l1_domain", "execution_feasibility", "action_count"], cross_tab_rows(rows, "l1_domain", "execution_feasibility")),
        "",
        "## ATT&CK Tactic by Feasibility",
        markdown_table(["attck_tactic", "execution_feasibility", "action_count"], cross_tab_rows(rows, "attck_tactic", "execution_feasibility")),
        "",
    ]
    lines.append(format_examples("Actions Requiring AD_LAB", [row for row in rows if row.get("required_environment") == "AD_LAB"]))
    lines.append(format_examples("Actions Requiring SERVICE_LAB", [row for row in rows if row.get("required_environment") == "SERVICE_LAB"]))
    lines.append(format_examples("UNSAFE Actions", [row for row in rows if row.get("execution_feasibility") == "UNSAFE"]))
    lines.append(format_examples("UNKNOWN_NEEDS_REVIEW Actions", [row for row in rows if row.get("execution_feasibility") == "UNKNOWN_NEEDS_REVIEW"]))
    return "\n".join(lines).rstrip() + "\n"


def cross_tab_rows(rows: list[dict[str, str]], field_a: str, field_b: str) -> list[list[str]]:
    counter: Counter[tuple[str, str]] = Counter()
    for row in rows:
        counter[(clean_cell(row.get(field_a)), clean_cell(row.get(field_b)))] += 1
    return [[left, right, str(count)] for (left, right), count in sorted(counter.items())]


def build_run_plan_summary_markdown(rows: list[dict[str, str]]) -> str:
    phase1 = sum(1 for row in rows if row.get("should_execute_in_phase1") == "yes")
    phase2 = sum(1 for row in rows if row.get("should_execute_in_phase2") == "yes")
    phase3 = sum(1 for row in rows if row.get("should_execute_in_phase3") == "yes")
    manual = sum(1 for row in rows if row.get("manual_review_required") == "yes")
    skip_counter = Counter(row.get("skip_reason") or "none" for row in rows)
    lines = [
        "# Run Plan Summary",
        "",
        f"- Total planned rows: {len(rows)}",
        f"- Phase 1 BASE_3VM executable rows: {phase1}",
        f"- Phase 2 AD_LAB candidate rows: {phase2}",
        f"- Phase 3 service-lab candidate rows: {phase3}",
        f"- Manual review required rows: {manual}",
        "",
        "## Run Group Distribution",
        markdown_table(["run_group", "action_count", "ratio"], distribution_rows(count_by(rows, "run_group"))),
        "",
        "## Skip Reason Distribution",
        markdown_table(["skip_reason", "action_count", "ratio"], distribution_rows(skip_counter)),
        "",
        "## Phase Notes",
        "",
        "- Phase 1 is limited to BASE_3VM rows marked EXECUTABLE_SAFE or SIMULATED_SAFE with SAFE_BENIGN/SAFE_SIMULATION.",
        "- Phase 2 requires AD_LAB and remains blocked for real credential theft or destructive behavior.",
        "- Phase 3 requires local dummy services only; no public C2 or external targets are allowed.",
    ]
    return "\n".join(lines).rstrip() + "\n"


def warning_type_for(message: str) -> str:
    normalized = clean_cell(message)
    if normalized == "No matching JSON action found; action_type/os/description may remain UNKNOWN.":
        return "markdown_json_name_mismatch"
    if normalized.startswith("Missing fields:"):
        return "missing_attribution_fields"
    if "交付物1 could not be parsed" in normalized:
        return "delivery1_fallback_to_json"
    return "other_warning"


def warning_explanation(warning_type: str) -> tuple[str, str]:
    explanations = {
        "markdown_json_name_mismatch": (
            "Markdown 人工归因动作与 JSON 原始动作名称不完全匹配; this is not a fatal parse failure.",
            "Add a mapping override or improve fuzzy matching for renamed/abbreviated actions.",
        ),
        "missing_attribution_fields": (
            "The source action lacks one or more L1/L4/ATT&CK/stage_logic fields after Markdown+JSON merge.",
            "Review the action in 交付物1 and the source playbook; fill missing attribution manually where needed.",
        ),
        "delivery1_fallback_to_json": (
            "交付物1 was unavailable or not parseable, so JSON extraction was used as fallback.",
            "Check the Markdown table format and UTF-8 encoding, then rerun the action-pool builder.",
        ),
        "other_warning": (
            "The warning does not match a known bucket and should be inspected directly.",
            "Review the raw warning row and add a more specific warning_type if it recurs.",
        ),
    }
    return explanations.get(warning_type, explanations["other_warning"])


def summarize_warning_rows(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    grouped: dict[str, list[dict[str, str]]] = defaultdict(list)
    for row in rows:
        grouped[warning_type_for(row.get("warning", ""))].append(row)

    order = {
        "markdown_json_name_mismatch": 0,
        "missing_attribution_fields": 1,
        "delivery1_fallback_to_json": 2,
        "other_warning": 3,
    }
    summary = []
    for warning_type, warning_rows in sorted(grouped.items(), key=lambda item: (order.get(item[0], 99), item[0])):
        likely_reason, suggested_fix = warning_explanation(warning_type)
        summary.append(
            {
                "warning_type": warning_type,
                "count": str(len(warning_rows)),
                "affected_playbook_count": str(len({row.get("playbook_id", UNKNOWN) for row in warning_rows})),
                "representative_actions": representative_actions(warning_rows),
                "likely_reason": likely_reason,
                "suggested_fix": suggested_fix,
            }
        )
    return summary


def build_warning_summary_markdown(summary_rows: list[dict[str, str]], parse_error_rows: list[dict[str, str]]) -> str:
    lines = [
        "# Warning Summary",
        "",
        "This report summarizes non-fatal warnings from `data/errors/action_pool_warnings.csv`.",
        "",
        "## Summary Table",
        markdown_table(WARNING_SUMMARY_FIELDS, [[row.get(field, UNKNOWN) for field in WARNING_SUMMARY_FIELDS] for row in summary_rows]),
        "",
        "## Interpretation Notes",
        "",
        "- `markdown_json_name_mismatch`: Markdown 人工归因动作与 JSON 原始动作名称不完全匹配，不是解析失败；相关 action 仍保留人工归因字段，只是 action_type/os/description 可能为 UNKNOWN。",
        "- `missing_attribution_fields`: 部分 JSON-only 或未匹配 action 缺少 L1/L4/ATT&CK/stage_logic 字段，需要人工补齐或接受 UNKNOWN。",
        "",
        "## Parse Error Status",
        "",
    ]
    if parse_error_rows:
        lines.append(f"Fatal parse error rows recorded: {len(parse_error_rows)}")
        lines.append("")
        lines.append(markdown_table(["source_file", "error"], [[row.get("source_file", UNKNOWN), row.get("error", UNKNOWN)] for row in parse_error_rows[:20]]))
    else:
        lines.append("No fatal parse errors were recorded.")
    return "\n".join(lines).rstrip() + "\n"
