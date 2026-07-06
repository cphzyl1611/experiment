# Feasibility Summary

- Total playbooks: 53
- Total actions: 2375

## execution_feasibility Distribution
| execution_feasibility | action_count | ratio |
| --- | --- | --- |
| EXECUTABLE_SAFE | 275 | 11.6% |
| EXECUTABLE_WITH_AD | 180 | 7.6% |
| EXECUTABLE_WITH_SERVICE | 177 | 7.5% |
| SIMULATED_SAFE | 527 | 22.2% |
| UNKNOWN_NEEDS_REVIEW | 693 | 29.2% |
| UNSAFE | 492 | 20.7% |
| UNSUPPORTED_OS | 31 | 1.3% |

## required_environment Distribution
| required_environment | action_count | ratio |
| --- | --- | --- |
| AD_LAB | 208 | 8.8% |
| BASE_3VM | 627 | 26.4% |
| CLOUD_ENV | 20 | 0.8% |
| MACOS_TARGET | 6 | 0.3% |
| SERVICE_LAB | 272 | 11.5% |
| SPECIAL_PRODUCT | 5 | 0.2% |
| UNKNOWN | 1157 | 48.7% |
| WEB_LAB | 80 | 3.4% |

## safety_class Distribution
| safety_class | action_count | ratio |
| --- | --- | --- |
| NEEDS_CONTAINMENT | 294 | 12.4% |
| REVIEW_REQUIRED | 827 | 34.8% |
| SAFE_BENIGN | 345 | 14.5% |
| SAFE_SIMULATION | 527 | 22.2% |
| UNSAFE_CREDENTIAL_THEFT | 166 | 7.0% |
| UNSAFE_DESTRUCTIVE | 71 | 3.0% |
| UNSAFE_REAL_MALWARE | 114 | 4.8% |
| UNSUPPORTED_PLATFORM | 31 | 1.3% |

## runner_adapter Distribution
| runner_adapter | action_count | ratio |
| --- | --- | --- |
| ad_discovery | 70 | 2.9% |
| credential_simulation | 9 | 0.4% |
| data_exfil_dummy | 36 | 1.5% |
| discovery_benign | 102 | 4.3% |
| file_transfer_dummy | 210 | 8.8% |
| http_dns_c2_simulation | 148 | 6.2% |
| manual_review | 1362 | 57.3% |
| persistence_simulation | 133 | 5.6% |
| powershell_benign | 173 | 7.3% |
| smb_access_dummy | 101 | 4.3% |
| unsupported_adapter | 31 | 1.3% |

## L1 Domain by Feasibility
| l1_domain | execution_feasibility | action_count |
| --- | --- | --- |
| D1 | EXECUTABLE_SAFE | 5 |
| D1 | EXECUTABLE_WITH_AD | 25 |
| D1 | EXECUTABLE_WITH_SERVICE | 39 |
| D1 | UNKNOWN_NEEDS_REVIEW | 71 |
| D1 | UNSAFE | 116 |
| D2 | EXECUTABLE_SAFE | 74 |
| D2 | EXECUTABLE_WITH_AD | 87 |
| D2 | EXECUTABLE_WITH_SERVICE | 8 |
| D2 | SIMULATED_SAFE | 192 |
| D2 | UNKNOWN_NEEDS_REVIEW | 143 |
| D2 | UNSAFE | 77 |
| D2 | UNSUPPORTED_OS | 11 |
| D3 | EXECUTABLE_SAFE | 9 |
| D3 | EXECUTABLE_WITH_AD | 8 |
| D3 | EXECUTABLE_WITH_SERVICE | 24 |
| D3 | SIMULATED_SAFE | 121 |
| D3 | UNKNOWN_NEEDS_REVIEW | 62 |
| D3 | UNSAFE | 29 |
| D4 | EXECUTABLE_WITH_AD | 1 |
| D4 | EXECUTABLE_WITH_SERVICE | 54 |
| D4 | SIMULATED_SAFE | 24 |
| D4 | UNKNOWN_NEEDS_REVIEW | 14 |
| D4 | UNSAFE | 19 |
| D4 | UNSUPPORTED_OS | 7 |
| D5 | SIMULATED_SAFE | 1 |
| D5 | UNKNOWN_NEEDS_REVIEW | 2 |
| D6 | EXECUTABLE_SAFE | 25 |
| D6 | EXECUTABLE_WITH_AD | 10 |
| D6 | SIMULATED_SAFE | 64 |
| D6 | UNKNOWN_NEEDS_REVIEW | 88 |
| D6 | UNSAFE | 20 |
| D7 | EXECUTABLE_SAFE | 11 |
| D7 | EXECUTABLE_WITH_AD | 1 |
| D7 | SIMULATED_SAFE | 23 |
| D7 | UNKNOWN_NEEDS_REVIEW | 42 |
| D7 | UNSAFE | 69 |
| D8 | EXECUTABLE_SAFE | 6 |
| D8 | EXECUTABLE_WITH_SERVICE | 16 |
| D8 | SIMULATED_SAFE | 16 |
| D8 | UNKNOWN_NEEDS_REVIEW | 51 |
| D8 | UNSAFE | 31 |
| D8 | UNSUPPORTED_OS | 5 |
| D9 | UNKNOWN_NEEDS_REVIEW | 5 |
| D9 | UNSAFE | 4 |
| UNKNOWN | EXECUTABLE_SAFE | 145 |
| UNKNOWN | EXECUTABLE_WITH_AD | 48 |
| UNKNOWN | EXECUTABLE_WITH_SERVICE | 36 |
| UNKNOWN | SIMULATED_SAFE | 86 |
| UNKNOWN | UNKNOWN_NEEDS_REVIEW | 215 |
| UNKNOWN | UNSAFE | 127 |
| UNKNOWN | UNSUPPORTED_OS | 8 |

## ATT&CK Tactic by Feasibility
| attck_tactic | execution_feasibility | action_count |
| --- | --- | --- |
| UNKNOWN | EXECUTABLE_SAFE | 275 |
| UNKNOWN | EXECUTABLE_WITH_AD | 180 |
| UNKNOWN | EXECUTABLE_WITH_SERVICE | 177 |
| UNKNOWN | SIMULATED_SAFE | 527 |
| UNKNOWN | UNKNOWN_NEEDS_REVIEW | 693 |
| UNKNOWN | UNSAFE | 492 |
| UNKNOWN | UNSUPPORTED_OS | 31 |

### Actions Requiring AD_LAB

- Action count: 208
- Examples: 6000002:nltest /domain_trusts - domain trust query; 6000002:MIMIKATZ SAM NTLM Hash Dump; 6000002:Adfind - gather domain and OS information; 6000002:List Domain Controllers Using nltest; 6000002:List Domain Administrators Using Net Utility

### Actions Requiring SERVICE_LAB

- Action count: 272
- Examples: 6000002:Brute Force - HYDRA, RDP; 6000002:Create connection with C2 servers and get encode file; 6000002:URSNIF using iexplore.exe to transfer collected data; 6000002:Check FTP Connections via PowerShell; 6000002:PowerShell FTP Upload

### UNSAFE Actions

- Action count: 492
- Examples: 6000002:Phishing Email - FORMBOOK malicious .pps; 6000002:Bypass UAC (registry modification); 6000002:Bypass UAC using Fodhelper, CMD; 6000002:PowerShell modify group policy to disable Windows Defender; 6000002:AMSI Bypass - AmsiScanBufferBypass

### UNKNOWN_NEEDS_REVIEW Actions

- Action count: 693
- Examples: 6000002:Credential Phishing with Nishang; 6000002:Collecting Domain Information Using Netview; 6000002:Copy system and SAM volume shadow files; 6000003:SERVHELPER ISO/LNK delivery; 6000003:Host command line - Gathering Information Using the Nishang Framework
