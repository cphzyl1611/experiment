# Validation Libraty

## Validation Rules

**Validation Rules（验证规则集）** 是一套用于网络安全防御体系验证的「攻击行为模拟规则库」，其本质是通过高度拟真的攻击模式复现（TTPs），验证企业安全设备（如EDR、IDS）和防御策略的有效性。

### json格式解析

![image-20250506171423752](images/readme.assets/image-20250506171423752.png)

![image-20250506171439784](images/readme.assets/image-20250506171439784.png)

![image-20250506171452788](images/readme.assets/image-20250506171452788.png)

![image-20250506171507478](images/readme.assets/image-20250506171507478.png)

![image-20250506171520850](images/readme.assets/image-20250506171520850.png)

![image-20250506171532998](images/readme.assets/image-20250506171532998.png)

```json
{
    "data": {
        "enable": true,
        "action_type": "file_transfer",
        "os": "any",
        "must_sandbox": false,
        "is_endpoint": false,
        "severity": 5,
        "uuid": "41335b4d-3677-42f6-b6e7-7fdad18566f6",
        "ver": 2,
        "vid": "373946",
        "timeout_ms": 10000,
        "notes": "Digidations recommends selecting a source Validator in the internal/trusted Security Zone and a target Validator in the external/untrusted zone.",
        "name": "Malicious File Transfer - flexibleFerret Malware used to attack macOS users Evasion XProtect detected files,  downloads,  variant -4",
        "action_mitigation": "",
        "metadata_version": 8,
        "desc": "This validation rule simulates variant -4 of the file that the host attempts to download when the flexibleFerret Malware is used to attack macOS users. \"FlexibleFerret\" is a new type of malware that specifically targets macOS users and evades Apple's XProtect detection. \nPlease refer to: \nhttps://cybersecuritynews.com/flexibleferret-malware-attacking-macos-users/",
        "created_at": "2025-04-25 23:15:13",
        "updated_at": "2025-04-25 23:15:13",
        "is_apt": false,
        "is_self": false,
        "is_net_host_cli": false,
        "is_delete": false,
        "is_vulnhub": false,
        "common_detection_alerts": [],
        "tags": [
            {
                "uuid": "41335b4d-3677-42f6-b6e7-7fdad18566f6",
                "tag_type": "control",
                "tag": "Proxy",
                "tag_en": "Proxy",
                "type": 1
            },
            {
                "uuid": "41335b4d-3677-42f6-b6e7-7fdad18566f6",
                "tag_type": "control",
                "tag": "NGFW",
                "tag_en": "NGFW",
                "type": 1
            },
            {
                "uuid": "41335b4d-3677-42f6-b6e7-7fdad18566f6",
                "tag_type": "control",
                "tag": "IDS/IPS",
                "tag_en": "IDS/IPS",
                "type": 1
            },
            {
                "uuid": "41335b4d-3677-42f6-b6e7-7fdad18566f6",
                "tag_type": "control",
                "tag": "AV",
                "tag_en": "AV",
                "type": 1
            },
            {
                "uuid": "41335b4d-3677-42f6-b6e7-7fdad18566f6",
                "tag_type": "control",
                "tag": "EDR/XDR",
                "tag_en": "EDR/XDR",
                "type": 1
            },
            {
                "uuid": "41335b4d-3677-42f6-b6e7-7fdad18566f6",
                "tag_type": "malware_os",
                "tag": "MacOS",
                "tag_en": "MacOS",
                "type": 1
            },
            {
                "uuid": "41335b4d-3677-42f6-b6e7-7fdad18566f6",
                "tag_type": "malware_type",
                "tag": "恶意软件",
                "tag_en": "Malware",
                "type": 1
            },
            {
                "uuid": "41335b4d-3677-42f6-b6e7-7fdad18566f6",
                "tag_type": "malware",
                "tag": "FLEXIBLEFERRET",
                "tag_en": "FLEXIBLEFERRET",
                "type": 1
            },
            {
                "uuid": "41335b4d-3677-42f6-b6e7-7fdad18566f6",
                "tag_type": "mitre_techniques",
                "tag": "T1105 - 入向工具传输",
                "tag_en": "T1105 - Ingress Tool Transfer",
                "type": 1
            },
            {
                "uuid": "41335b4d-3677-42f6-b6e7-7fdad18566f6",
                "tag_type": "mitre_tactics",
                "tag": "TA0011 - 命令与控制",
                "tag_en": "TA0011 - Command and Control",
                "type": 1
            },
            {
                "uuid": "41335b4d-3677-42f6-b6e7-7fdad18566f6",
                "tag_type": "src_destination",
                "tag": "Src:Internal:Trusted+Dst:External:Untrusted",
                "tag_en": "Src:Internal:Trusted+Dst:External:Untrusted",
                "type": 1
            },
            {
                "uuid": "41335b4d-3677-42f6-b6e7-7fdad18566f6",
                "tag_type": "os",
                "tag": "ANY",
                "tag_en": "ANY",
                "type": 1
            },
            {
                "uuid": "41335b4d-3677-42f6-b6e7-7fdad18566f6",
                "tag_type": "mitre_mitigation",
                "tag": "M1031",
                "tag_en": "M1031",
                "type": 1
            }
        ],
        "old_tags": {
            "control": [
                "Control:Proxy",
                "Control:NGFW",
                "Control:IDS/IPS"
            ],
            "mitre_mitigation": [
                "ATT\u0026CK:M1031"
            ],
            "nist_control": null,
            "os": [
                "OS:ANY"
            ],
            "run_as": null,
            "src_destination": [
                "Src:Internal:Trusted+Dst:External:Untrusted"
            ],
            "user": null,
            "user_control": null,
            "user_mitre_mitigation": null,
            "user_nist_control": null,
            "user_os": null,
            "user_run_as": null,
            "user_src_destination": null,
            "verodin": [
                "ATT\u0026CK:Command and Control",
                "ATT\u0026CK:T1105",
                "nukesped",
                "macho",
                "stealer"
            ],
            "catetory": null,
            "affected_software": null,
            "app": null,
            "target": null,
            "cve": null
        },
        "trees": [
            "Behavior Type\u003eDownload-MFT",
            "Attacker Location\u003eGeneral-Location",
            "Stage of Attack\u003eDelivery",
            "Attack Vector\u003eHTTP(S)",
            "Covert\u003eNo",
            "OS/Platform\u003eMac"
        ],
        "file_transfer_action": {
            "app_layer": "http",
            "file_transfer_library": 999055807,
            "keep_after_compare": true,
            "method": "get",
            "target_port": 80,
            "transport_layer": "tcp"
        },
        "required_parms": [],
        "is_http": false,
        "args": {
            "content_encoding": "",
            "custom_shell_path": "",
            "dns_domain": "",
            "orig_file_name": "Mac-Installer.InstallerAlert",
            "path": "",
            "target_port": "80",
            "transfer": {
                "method": "get",
                "protocol": "http"
            },
            "tunnel": {
                "protocol": ""
            }
        },
        "arch": null,
        "last_run": {
            "time": "",
            "error": false,
            "count": 0,
            "jobId": 0,
            "jobGroupId": 0,
            "jobGroupActionId": 0
        },
        "selfActionTags": []
    },
    "payload": {
        "app_layer": "http",
        "check_date": "0001-01-01 00:00:00",
        "file_name": "Mac-Installer.InstallerAlert",
        "file_size": 232160,
        "file_transfer_library": 999055807,
        "file_type": "mach",
        "first_submission_date": "0001-01-01 00:00:00",
        "keep_after_compare": true,
        "last_submission_date": "0001-01-01 00:00:00",
        "malicious": 0,
        "md5": "785c66bd7a27576805d8268b1a13100e",
        "method": "get",
        "sha1": "1a28013e4343fddf13e5c721f91970e942073b88",
        "sha256": "e12031bc7ac1fa70cb802a508a8c520bb5431f0e5f303a7097e3e6c8fd3d147a",
        "target_port": 80,
        "transport_layer": "tcp",
        "undetected": 0
    },
    "blue_sugges": null,
    "sequences": [
        {
            "uuid": "32be5720-d9a2-4ce2-a6c6-516bf02193da",
            "ver": 0,
            "vid": "386410",
            "name": "Malicious Campaign Scenario - FlexibleFerretMalware used to attack macOS users EvasionXProtect detected file download threat",
            "desc": "This validation scenario includes downloading various variants of the file detected by Evasion XProtect when the flexibleFerret Malware is used to attack macOS users. \"FlexibleFerret\" is a new type of malware that specifically targets macOS users and evades Apple's XProtect detection. Please refer to: https://cybersecuritynews.com/flexibleferret-malware-attacking-macos-users/",
            "stop_on_error": false,
            "profiles": null,
            "tags": null,
            "created_at": "2025-04-25 23:13:50",
            "updated_at": ""
        }
    ]
}
```

## Validation Scenario

### json格式解析

![image-20250506171839653](images/readme.assets/image-20250506171839653.png)

```json
{
    "id": "7d00d7cb-71a4-485e-83af-6342b830fbad",
    "vid": "386393",
    "stop_on_error": false,
    "name": "Malicious Campaign Scenario - LightSpy spyware download threat targeting macOS users",
    "desc": "This validation scenario includes downloading various variants of the LightSpy spyware targeting macOS users. The new macOS variant of the LightSpy spyware exploits a Safari WebKit vulnerability to spread Mach-O binaries disguised as PNG images. The malware establishes persistence, gains root privileges, and connects to the Command and Control server to execute commands and download plugins. The plugins support audio capture, photos, screen recording, file collection, and data extraction from browsers and iCloud keychains. This macOS variant exploits known vulnerabilities and has been active since at least January 2024. Advanced surveillance capabilities have been found in its variants. Please refer to: https://www.rewterz.com/threat-advisory/advanced-surveillance-capabilities-found-in-macos-variant-of-lightspy-spyware-active-iocs",
    "simulation_type": "eval",
    "is_apt": false,
    "remendation": 5,
    "product": "network",
    "sequence_steps": [
        {
            "name": "Advanced Surveillance Capabilities Found in macOS Variant of LightSpy Spyware – Active IOCs - Rewterz #1",
            "desc": "",
            "order": 1,
            "actions": [
                {
                    "enable": false,
                    "action_type": "file_transfer",
                    "os": "any",
                    "must_sandbox": false,
                    "is_endpoint": false,
                    "severity": 0,
                    "uuid": "d2ca8c83-ee8a-4a44-804a-6859bfc51b17",
                    "ver": 0,
                    "vid": "373821",
                    "name": "Malicious File Transfer - LightSpy spyware file for macOS users,  download,  variant -1",
                    "action_mitigation": "",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "content_encoding": "",
                        "custom_shell_path": "",
                        "dns_domain": "",
                        "orig_file_name": "0f66a4daba647486d2c9d838592cba298df2dbf38f2008b6571af8a562bc306c.macho",
                        "path": "",
                        "target_port": "80",
                        "transfer": {
                            "method": "get",
                            "protocol": "http"
                        },
                        "tunnel": {
                            "protocol": ""
                        }
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null
                }
            ]
        },
        {
            "name": "Advanced Surveillance Capabilities Found in macOS Variant of LightSpy Spyware – Active IOCs - Rewterz #2",
            "desc": "",
            "order": 2,
            "actions": [
                {
                    "enable": false,
                    "action_type": "file_transfer",
                    "os": "any",
                    "must_sandbox": false,
                    "is_endpoint": false,
                    "severity": 0,
                    "uuid": "51908e88-d6d8-4f1e-9ffe-15bae1b84049",
                    "ver": 0,
                    "vid": "373820",
                    "name": "Malicious File Transfer - LightSpy spyware file for macOS users,  download,  variant -2",
                    "action_mitigation": "",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "content_encoding": "",
                        "custom_shell_path": "",
                        "dns_domain": "",
                        "orig_file_name": "/Users/asclepi/Downloads/4b973335755bd8d48f34081b6d1bea9ed18ac1f68879d4b0a9211bbab8fa5ff4",
                        "path": "",
                        "target_port": "80",
                        "transfer": {
                            "method": "get",
                            "protocol": "http"
                        },
                        "tunnel": {
                            "protocol": ""
                        }
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null
                }
            ]
        },
        {
            "name": "Advanced Surveillance Capabilities Found in macOS Variant of LightSpy Spyware – Active IOCs - Rewterz #3",
            "desc": "",
            "order": 3,
            "actions": [
                {
                    "enable": false,
                    "action_type": "file_transfer",
                    "os": "any",
                    "must_sandbox": false,
                    "is_endpoint": false,
                    "severity": 0,
                    "uuid": "c98e4796-63b5-41c0-9830-378372463809",
                    "ver": 0,
                    "vid": "373819",
                    "name": "Malicious File Transfer - LightSpy spyware file for macOS users,  download,  variant -3",
                    "action_mitigation": "",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "content_encoding": "",
                        "custom_shell_path": "",
                        "dns_domain": "",
                        "orig_file_name": "",
                        "path": "",
                        "target_port": "80",
                        "transfer": {
                            "method": "get",
                            "protocol": "http"
                        },
                        "tunnel": {
                            "protocol": ""
                        }
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null
                }
            ]
        },
        {
            "name": "Advanced Surveillance Capabilities Found in macOS Variant of LightSpy Spyware – Active IOCs - Rewterz #4",
            "desc": "",
            "order": 4,
            "actions": [
                {
                    "enable": false,
                    "action_type": "file_transfer",
                    "os": "any",
                    "must_sandbox": false,
                    "is_endpoint": false,
                    "severity": 0,
                    "uuid": "b7039c53-f563-408a-8d35-53e1863389fd",
                    "ver": 0,
                    "vid": "373818",
                    "name": "Malicious File Transfer - LightSpy spyware file for macOS users,  download,  variant -4",
                    "action_mitigation": "",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "content_encoding": "",
                        "custom_shell_path": "",
                        "dns_domain": "",
                        "orig_file_name": "20004312341.png",
                        "path": "",
                        "target_port": "80",
                        "transfer": {
                            "method": "get",
                            "protocol": "http"
                        },
                        "tunnel": {
                            "protocol": ""
                        }
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null
                }
            ]
        }
    ],
    "tags": {
        "is_self": false,
        "verodin": [
            "ATT\u0026CK:Command and Control",
            "ATT\u0026CK:T1105"
        ],
        "user": [],
        "os": [],
        "src_destination": [],
        "run_as": [],
        "control": [],
        "user_os": [],
        "user_src_destination": [],
        "user_run_as": [],
        "user_control": []
    },
    "updated_at": "2025-04-25 23:13:52"
}
```

# Playbooks

## playbooklist

### json格式解析

![image-20250507133537052](images/readme.assets/image-20250507133537052.png)

```json
{
    "uuid": "9584c946-9e7b-4308-8aa2-277152933d57",
    "name": "Threat Group - CL-STA-0048 Threat Group's attack scenario simulation against high-value units in South Asia",
    "desc": "This playbook simulates the attack campaign of CL-STA-0048 Threat Group against high-value units in South Asia. CL-STA-0048 attack organization mainly carries out cyber attacks on telecom operators in South Asia, aiming to obtain sensitive information and conduct cyber espionage. Its attack techniques include using malware and complex network attack techniques to achieve long-term penetration and control of target networks to obtain sensitive information.",
    "vid": "6000061",
    "stop_on_error": false,
    "pipeline": [
        {
            "step": 1,
            "name": "Initial Access",
            "desc": "This is where adversaries try to gain a foothold in the target network.",
            "actions": [
                {
                    "enable": false,
                    "action_type": "website",
                    "os": "any",
                    "must_sandbox": false,
                    "is_endpoint": false,
                    "severity": 5,
                    "uuid": "79b59745-f31d-451b-9211-b59fe642c77b",
                    "ver": 0,
                    "vid": "384937",
                    "action_mitigation": "",
                    "desc": "此验证动作包含远程代码执行 (RCE) PayLoad。如果将默认 servlet 配置为将 readonly 参数设置为 false，则 9.0.1(Beta)、8.5.23、8.0.47 和 7.0.82 之前的 Tomcat 版本在所有操作系统上都包含潜在危险的远程代码执行 (RCE) 漏洞。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "host_header_update": "on",
                        "server_port": "80",
                        "use_https_connection": "false"
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Web Security Validation - Apache Tomcat, Remote Code Execution (RCE)",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 2,
                        "missed_report_index": 1,
                        "no_missed_report_group_index": 1,
                        "no_missed_report_index": 2
                    }
                },
                {
                    "enable": false,
                    "action_type": "website",
                    "os": "any",
                    "must_sandbox": false,
                    "is_endpoint": false,
                    "severity": 5,
                    "uuid": "f8e390eb-969f-4d3c-b538-d5cb29061acd",
                    "ver": 0,
                    "vid": "383910",
                    "action_mitigation": "",
                    "desc": "此验证动作包括对 Apache Kylin 命令注入攻击的 POST 请求。Apache kylin 在使用用户传入的项目名称执行一些命令之前会检查项目的合法性。正在检查的内容与 DiagnosisService 中用作 shell 命令参数的内容不匹配。这可能会因为使用非法的项目名称来通过检查而导致命令注入漏洞。此外，该漏洞被标记为CVE-2021-45456。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "host_header_update": "on",
                        "server_port": "80",
                        "use_https_connection": "false"
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Application Vulnerability - Apache Kylin, CVE-2021-45456, Command Injection Vulnerability, Variant -1",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 2,
                        "missed_report_index": 1,
                        "no_missed_report_group_index": 1,
                        "no_missed_report_index": 3
                    }
                },
                {
                    "enable": false,
                    "action_type": "port_scan",
                    "os": "any",
                    "must_sandbox": false,
                    "is_endpoint": false,
                    "severity": 2,
                    "uuid": "d9f9ed9e-d54b-4b8b-9295-e396a366039d",
                    "ver": 0,
                    "vid": "887257",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了对常用数据库端口的 TCP 扫描。此验证动作中扫描的端口包括 MSSQL、MySQL、PostgreSQL 和 Oracle DB 数据库常用的端口。 通常不允许与这些端口进行外部连接。 如果发现与几个常见数据库端口的连接失败，则应调查此类活动。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {},
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Scanning activity - TCP scans commonly used database ports",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 1,
                        "missed_report_index": 4,
                        "no_missed_report_group_index": 1,
                        "no_missed_report_index": 4
                    }
                },
                {
                    "enable": false,
                    "action_type": "website",
                    "os": "any",
                    "must_sandbox": false,
                    "is_endpoint": false,
                    "severity": 4,
                    "uuid": "7df9a73f-1572-490b-bae1-5bb3345d3b37",
                    "ver": 0,
                    "vid": "385929",
                    "action_mitigation": "",
                    "desc": "此验证动作包含 SQL 注入PayLoad，其中包含\"exec master..xp_cmdshell 'dir'\"SQL 查询，用于在目标服务器中执行代码。该代码执行查询是专门为MSSQL数据库管理系统和Microsoft Windows操作系统设计的。代码执行是攻击类型的总称，包括执行代码，然后由应用程序解释/执行。这种类型的攻击利用了对不可信数据的不良处理，并且通常由于缺乏适当的输入/输出数据验证而成为可能。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "host_header_update": "on",
                        "server_port": "80",
                        "use_https_connection": "false"
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "SQL injection - SQL injection with MSSQL code execution, Variant -2",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 2,
                        "missed_report_index": 1,
                        "no_missed_report_group_index": 2,
                        "no_missed_report_index": 1
                    }
                }
            ]
        },
        {
            "step": 2,
            "name": "Execution",
            "desc": "In this stage, attackers execute malicious code on the target system to achieve their goals, such as running scripts, deploying payloads, or executing commands remotely.",
            "actions": [
                {
                    "enable": false,
                    "action_type": "host_cli",
                    "os": "windows",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 4,
                    "uuid": "67cfb443-f136-44f5-8eb6-4c27f4ada31c",
                    "ver": 0,
                    "vid": "382464",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了Certutil 用于下载恶意文件。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "custom_shell_path": ""
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Host Command Line - Downloading Files Using the Certutil Tool",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 3,
                        "missed_report_index": 1,
                        "no_missed_report_group_index": 3,
                        "no_missed_report_index": 1
                    }
                }
            ]
        },
        {
            "step": 3,
            "name": "Malicious file transfer",
            "desc": "Deploy the relevant attack tools used by the attacker",
            "actions": [
                {
                    "enable": false,
                    "action_type": "file_transfer",
                    "os": "any",
                    "must_sandbox": false,
                    "is_endpoint": false,
                    "severity": 4,
                    "uuid": "26f22a0b-233c-4686-8a6e-c52b8826f236",
                    "ver": 0,
                    "vid": "378860",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了下载 PlugX 的 .exe 有效载荷。PlugX 会修改注册表、监视特定注册表项并枚举已注册窗口的列表。此外，PlugX还与自己的C\u0026C服务器联系。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "content_encoding": "",
                        "custom_shell_path": "",
                        "dns_domain": "",
                        "orig_file_name": "823075.exe",
                        "path": "",
                        "target_port": "80",
                        "transfer": {
                            "method": "get",
                            "protocol": "http"
                        },
                        "tunnel": {
                            "protocol": ""
                        }
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Malicious File Transfer - PlugX Trojan .EXE File, Download, Variant -2",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 3,
                        "missed_report_index": 2,
                        "no_missed_report_group_index": 3,
                        "no_missed_report_index": 4
                    }
                },
                {
                    "enable": false,
                    "action_type": "file_transfer",
                    "os": "any",
                    "must_sandbox": false,
                    "is_endpoint": false,
                    "severity": 4,
                    "uuid": "4d6b308c-3dfa-4c3a-848c-2efbcd3a255b",
                    "ver": 0,
                    "vid": "378853",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了下载 PlugX 的 .exe 有效载荷。PlugX 会修改注册表、监视特定注册表项并枚举已注册窗口的列表。此外，PlugX还与自己的C\u0026C服务器联系。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "content_encoding": "",
                        "custom_shell_path": "",
                        "dns_domain": "",
                        "orig_file_name": "852203.exe",
                        "path": "",
                        "target_port": "80",
                        "transfer": {
                            "method": "get",
                            "protocol": "http"
                        },
                        "tunnel": {
                            "protocol": ""
                        }
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Malicious File Transfer - PlugX Trojan .EXE File, Download, Variant -3",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 3,
                        "missed_report_index": 3,
                        "no_missed_report_group_index": 3,
                        "no_missed_report_index": 4
                    }
                },
                {
                    "enable": false,
                    "action_type": "file_transfer",
                    "os": "any",
                    "must_sandbox": false,
                    "is_endpoint": false,
                    "severity": 4,
                    "uuid": "fafea06b-29fe-4a29-83aa-93daa726742d",
                    "ver": 0,
                    "vid": "378851",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了下载 PlugX 的 .exe 有效载荷。PlugX 会修改注册表、监视特定注册表项并枚举已注册窗口的列表。此外，PlugX还与自己的C\u0026C服务器联系。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "content_encoding": "",
                        "custom_shell_path": "",
                        "dns_domain": "",
                        "orig_file_name": "560028.exe",
                        "path": "",
                        "target_port": "80",
                        "transfer": {
                            "method": "get",
                            "protocol": "http"
                        },
                        "tunnel": {
                            "protocol": ""
                        }
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Malicious File Transfer - PlugX Trojan .EXE File, Download, Variant -4",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 3,
                        "missed_report_index": 4,
                        "no_missed_report_group_index": 3,
                        "no_missed_report_index": 4
                    }
                },
                {
                    "enable": false,
                    "action_type": "file_transfer",
                    "os": "any",
                    "must_sandbox": false,
                    "is_endpoint": false,
                    "severity": 3,
                    "uuid": "3c439f34-931d-40d0-a576-2dd54b4d5d42",
                    "ver": 0,
                    "vid": "884765",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了主机尝试下载 BADPOTATO 恶意软件的变种。 BADPOTATO 是一个公开的权限提升工具，它在 Windows 10 和 Windows Server 2019 上滥用模拟权限。\n\nBADPOTATO 在针对某国各州政府的攻击活动中被使用，这个特定样本使用 ConfuserEx 进行了混淆。 ",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "content_encoding": "",
                        "custom_shell_path": "",
                        "dns_domain": "",
                        "orig_file_name": "a4647fcb35c79f26354c34452e4a03a1e4e338a80b2c29db97bba4088a208ad0.mal_",
                        "path": "",
                        "target_port": "80",
                        "transfer": {
                            "method": "get",
                            "protocol": "http"
                        },
                        "tunnel": {
                            "protocol": ""
                        }
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Malicious File Transfer - APT41, BADPOTATO, Downloads",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 4,
                        "missed_report_index": 1,
                        "no_missed_report_group_index": 3,
                        "no_missed_report_index": 5
                    }
                },
                {
                    "enable": false,
                    "action_type": "pcap",
                    "os": "any",
                    "must_sandbox": false,
                    "is_endpoint": false,
                    "severity": 3,
                    "uuid": "f692902c-15e5-43bd-a884-c5be556c62e9",
                    "ver": 0,
                    "vid": "881643",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了 信标 后门使用 DNS 信标方法与其命令与控制基础设施通信。在此验证动作中，感染了 信标 变种的受感染机器会联系控制器以获取更多命令，以便通过 DNS 在机器上运行。通信和发出的命令在 DNS 请求中进行编码，以隐藏监视工具的任何显着行为。信标 是一个用 C/C++ 编写的后门，它是 Cobalt Strike 框架的一部分。支持的后门命令包括shell命令执行、文件传输、文件执行和文件管理。信标 还可以键盘记录和屏幕截图以及充当代理服务器。信标 还可能负责收集系统凭证、端口扫描和枚举网络上的系统。信标 通过 http 或 DNS 与 C\u0026C 服务器通信。 ",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "target_port": "53"
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Command and Control - Beacons, DNS Beacon A Records, C2 traffic",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 4,
                        "missed_report_index": 1,
                        "no_missed_report_group_index": 4,
                        "no_missed_report_index": 1
                    }
                }
            ]
        },
        {
            "step": 4,
            "name": "Command and control",
            "desc": "he attacker remotely controls the system, transmits data, sends commands, and performs further malicious operations.",
            "actions": [
                {
                    "enable": false,
                    "action_type": "host_cli",
                    "os": "windows",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 3,
                    "uuid": "cf8053e3-2f5f-46e0-b8a3-47ea35c3e0ca",
                    "ver": 0,
                    "vid": "378976",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了攻击者试图运行位于共享内存部分中的 shellcode，该共享内存部分可以在需要时进行映射和取消映射。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "custom_shell_path": ""
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Host Command Line - Hide shellcode in shared memory section",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 4,
                        "missed_report_index": 2,
                        "no_missed_report_group_index": 4,
                        "no_missed_report_index": 2
                    }
                },
                {
                    "enable": false,
                    "action_type": "host_cli",
                    "os": "windows",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 3,
                    "uuid": "e7ab7ddf-69e0-4956-943b-5d5e6309fafb",
                    "ver": 0,
                    "vid": "379257",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了攻击者尝试通过 EnumSystemCodePagesW 回调函数执行 shellcode。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "custom_shell_path": ""
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Host Command Line - Shellcode Execution via EnumSystemCodePagesW Callback",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 5,
                        "missed_report_index": 1,
                        "no_missed_report_group_index": 5,
                        "no_missed_report_index": 1
                    }
                }
            ]
        },
        {
            "step": 5,
            "name": "Host information collection",
            "desc": "Get the environment information of the currently executing command",
            "actions": [
                {
                    "enable": false,
                    "action_type": "host_cli",
                    "os": "windows",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 3,
                    "uuid": "cd7be3e7-dfa0-461b-a1c0-0d8ae01d9e72",
                    "ver": 0,
                    "vid": "883501",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了验证机器人尝试使用 Tasklist 命令识别在受感染主机上运行的安全软件。 任务列表显示正在运行的应用程序和相关信息（例如进程 ID 和内存使用情况）的列表。 通过识别特定机器上运行的安全软件，攻击者可以自定义未来的行为以避免被该软件检测到。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "custom_shell_path": ""
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Host Command Line - Security Software Identification with Task List",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 5,
                        "missed_report_index": 2,
                        "no_missed_report_group_index": 5,
                        "no_missed_report_index": 2
                    }
                },
                {
                    "enable": false,
                    "action_type": "host_cli",
                    "os": "windows",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 4,
                    "uuid": "ce1e70dc-18eb-47f0-b545-d5f8ccdac8bd",
                    "ver": 0,
                    "vid": "378361",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了攻击者尝试使用Process Hollowing方法将演示进程注入到新创建的进程中。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "custom_shell_path": ""
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Host Command Line - Hide the Presence of a Process, Variant -1",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 5,
                        "missed_report_index": 3,
                        "no_missed_report_group_index": 5,
                        "no_missed_report_index": 3
                    }
                },
                {
                    "enable": false,
                    "action_type": "host_cli",
                    "os": "windows",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 2,
                    "uuid": "cea89219-50e0-4a32-aab5-8d8775c75b02",
                    "ver": 0,
                    "vid": "883617",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了一个 验证机器人尝试使用 dir 命令和特定关键字在主机中搜索文件和目录。dir 命令是一个内置的 Windows 函数，它列出目录中的所有文件和子目录。dir 命令有几个选项可用于搜索和过滤具有特定属性的文件。注意：此验证动作被视为\"弱信号\"操作。这意味着它展示的行为并不总是表示恶意活动，并且可以匹配合法用户或管理活动。当你单独运行弱信号 验证动作 时，它不太可能被安全产品阻止。最佳做法是确保您的安全产品提供对此类行为的可见性。这使您可以将活动与更高保真度的信号相关联以进行检测或用于威胁搜寻。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [
                        "v_directory"
                    ],
                    "is_http": false,
                    "args": {
                        "custom_shell_path": ""
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Host command line - File and Directory Discovery",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 5,
                        "missed_report_index": 4,
                        "no_missed_report_group_index": 5,
                        "no_missed_report_index": 4
                    }
                },
                {
                    "enable": false,
                    "action_type": "host_cli",
                    "os": "windows",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 3,
                    "uuid": "41a5135f-f319-4bcc-b60b-0950f466cb00",
                    "ver": 0,
                    "vid": "382956",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了域用户的信息被收集并保存为文件。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "custom_shell_path": ""
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Host Command Line - Find Domain User and Save File",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 5,
                        "missed_report_index": 5,
                        "no_missed_report_group_index": 5,
                        "no_missed_report_index": 5
                    }
                },
                {
                    "enable": false,
                    "action_type": "host_cli",
                    "os": "windows",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 3,
                    "uuid": "980092c4-7413-4b54-a177-05429f0f024b",
                    "ver": 0,
                    "vid": "381083",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了攻击者尝试使用 Seatbelt 和 MsBuild.exe 进行代理执行，从目标系统收集信息。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "custom_shell_path": ""
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Host Command Line - Gathering Information from a System Using Seatbelt",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 6,
                        "missed_report_index": 1,
                        "no_missed_report_group_index": 6,
                        "no_missed_report_index": 1
                    }
                }
            ]
        },
        {
            "step": 6,
            "name": "Lateral Movement",
            "desc": "Attackers move through the network, accessing additional systems and gaining more control over the target environment. This can involve techniques such as remote service exploitation or lateral tool transfers.",
            "actions": [
                {
                    "enable": false,
                    "action_type": "host_cli",
                    "os": "windows",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 4,
                    "uuid": "aefeebe9-37fa-45cd-b7a3-74bb9efc1e71",
                    "ver": 0,
                    "vid": "380713",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了使用自研工具的进行 RDP 暴力破解攻击，该工具会确定哪些有效凭证允许 RDP 到目标主机。如果找到有效的凭证，则会将用户名和密码报告给攻击者，然后攻击者可以使用攻击者来访问目标受害者并帮助在网络中横向移动。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [
                        "v_scan_ip"
                    ],
                    "is_http": false,
                    "args": {
                        "custom_shell_path": ""
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Host Command Line - RDP service brute force",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 6,
                        "missed_report_index": 2,
                        "no_missed_report_group_index": 6,
                        "no_missed_report_index": 2
                    }
                },
                {
                    "enable": false,
                    "action_type": "host_cli",
                    "os": "windows",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 4,
                    "uuid": "851f41a6-2979-4faf-ae58-b71fd3446731",
                    "ver": 0,
                    "vid": "375933",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了使用工具对 Navicat 应用进行凭据提取。从 HKEY_CURRENT_USER\\Software\\PremiumSoft\\NavicatMSSQL\\Servers 注册表路径下搜索关于 Navicat 工具的数据库连接凭据信息并解密。Navicat Premium 是一套多连接数据库开发工具，可一次快速方便地访问多种数据库。常被攻击者用于窃取凭据以获取更多数据库信息。依赖条件：版本:navicat16",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "custom_shell_path": ""
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Host Command Line - Navicat Application Credentials Extraction",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 6,
                        "missed_report_index": 3,
                        "no_missed_report_group_index": 6,
                        "no_missed_report_index": 3
                    }
                },
                {
                    "enable": false,
                    "action_type": "host_cli",
                    "os": "windows",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 4,
                    "uuid": "21160845-ce5b-46b0-84df-2c8efec6d0a4",
                    "ver": 0,
                    "vid": "883130",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了攻击者使用凭据窃取程序 INTERNALMONOLOGUE 来提取密码。在执行扩展的 NetNTLM 降级后，INTERNALMONOLOGUE 通过 SSPI 从用户模式应用程序调用对 NTLM 身份验证包 (MSV1_0) 的本地过程调用，以计算登录用户上下文中的 NetNTLM 响应。\n\n请注意，此动作中使用的内部独白应用程序已被动作清理删除。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "custom_shell_path": ""
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Host Command Line - INTERNALMONOLOGUE, Get Credentials",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 6,
                        "missed_report_index": 4,
                        "no_missed_report_group_index": 6,
                        "no_missed_report_index": 4
                    }
                },
                {
                    "enable": false,
                    "action_type": "host_cli",
                    "os": "windows",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 3,
                    "uuid": "c3fcc4bd-2d9d-4c16-b43a-f16219b64db3",
                    "ver": 0,
                    "vid": "882594",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了攻击者使用 PowerShell 在 Google Chrome 中获取存储的凭据和浏览历史记录。在此验证动作中，PowerShell 用于扫描 Google Chrome 用户特定的文件依赖项，例如基于 SQLite 的凭据文件。存储的密码是加密的，因此 Windows API 函数 CryptUnprotectData 用于检索明文版本的密码。当此特定操作成功时，获取的数据(凭据和网络历史记录)将被解析并呈现在当前 PowerShell 会话中\u003e**依赖条件：**验证机器人必须安装谷歌浏览器",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "custom_shell_path": ""
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Host Command Line - Windows, Dump Google Chrome Web Credentials and History using PowerShell, Variant -2",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 7,
                        "missed_report_index": 1,
                        "no_missed_report_group_index": 7,
                        "no_missed_report_index": 1
                    }
                }
            ]
        },
        {
            "step": 7,
            "name": "Lateral Movement",
            "desc": "Attackers move through the network, accessing additional systems and gaining more control over the target environment. This can involve techniques such as remote service exploitation or lateral tool transfers.",
            "actions": [
                {
                    "enable": false,
                    "action_type": "host_cli",
                    "os": "windows",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 4,
                    "uuid": "91764e59-0bce-4dab-b5cf-49c48a26bea4",
                    "ver": 0,
                    "vid": "378438",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了攻击者尝试使用 PAExec 工具（开源 PsExec 等效工具）在远程机器上执行命令。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [
                        "v_REMOTEIP",
                        "v_REMOTEDOMAIN",
                        "v_REMOTEUSERNAME",
                        "v_REMOTEPASSWORD"
                    ],
                    "is_http": false,
                    "args": {
                        "custom_shell_path": ""
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Host Command Line - Execute commands on a remote machine using PAExec",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 7,
                        "missed_report_index": 2,
                        "no_missed_report_group_index": 7,
                        "no_missed_report_index": 2
                    }
                },
                {
                    "enable": false,
                    "action_type": "host_cli",
                    "os": "windows",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 4,
                    "uuid": "cef0e444-f2ad-40f8-af48-6f5208c2cd0e",
                    "ver": 0,
                    "vid": "378457",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了攻击者尝试使用 SharpAttack 工具检查远程目标上的本地管理员权限。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [
                        "v_REMOTEIP"
                    ],
                    "is_http": false,
                    "args": {
                        "custom_shell_path": ""
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Host Command Line - Check for local administrator privileges on a remote target",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 8,
                        "missed_report_index": 1,
                        "no_missed_report_group_index": 8,
                        "no_missed_report_index": 1
                    }
                }
            ]
        },
        {
            "step": 8,
            "name": "Exfiltration",
            "desc": "The objective here is to steal the collected data and send it outside the network",
            "actions": [
                {
                    "enable": false,
                    "action_type": "host_cli",
                    "os": "windows",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 3,
                    "uuid": "924755e4-a151-4bea-b21f-1896e8941490",
                    "ver": 0,
                    "vid": "377914",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了攻击者尝试使用 7-zip 工具压缩从目标收集的数据。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "custom_shell_path": ""
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Host Command Line - Compress data using 7-zip",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 8,
                        "missed_report_index": 2,
                        "no_missed_report_group_index": 8,
                        "no_missed_report_index": 2
                    }
                },
                {
                    "enable": false,
                    "action_type": "host_cli",
                    "os": "windows",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 3,
                    "uuid": "68f33421-f117-47b9-b75d-7d0aff6904e2",
                    "ver": 0,
                    "vid": "882870",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了在 C:\\Users\\Public 目录中暂存数据的尝试。 ATP-U630 和 ATP-U717 等威胁攻击者已使用此方法来暂存与敏感项目相关的数据。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "custom_shell_path": ""
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Host Command Line - data storage, public directory",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 8,
                        "missed_report_index": 3,
                        "no_missed_report_group_index": 8,
                        "no_missed_report_index": 3
                    }
                },
                {
                    "enable": false,
                    "action_type": "host_cli",
                    "os": "windows",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 3,
                    "uuid": "c4cf45e5-084d-48ea-aa22-dbfd094ceb6c",
                    "ver": 0,
                    "vid": "883171",
                    "action_mitigation": "",
                    "desc": "此验证动作还原了 PowerShell 如何使用 FTP 泄露数据。在部署 MAZE 勒索软件之前使用了这种渗漏方法以及 CobaltStrike。一旦攻击者获得了对数据和系统的足够访问权限，攻击者就开始泄露他们积累的数据。他们通过使用 PowerShell 连接到远程 FTP 服务器来实现渗漏。此攻击中使用的 FTP 服务器是已知的开放式 FTP 服务器，不应用作攻击指标 (IOC)。用作测试文件的文件是生成的数据，但确实包含与敏感数据正则表达式匹配的信息。",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "is_self": false,
                    "is_net_host_cli": false,
                    "is_delete": false,
                    "is_vulnhub": false,
                    "old_tags": null,
                    "required_parms": [],
                    "is_http": false,
                    "args": {
                        "custom_shell_path": ""
                    },
                    "arch": null,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null,
                    "order": 0,
                    "name": "Host Command Line - PowerShell FTP Upload",
                    "src_email": 0,
                    "end_email": 0,
                    "src": 0,
                    "end": 0,
                    "settings": {
                        "missed_report_group_index": 0,
                        "missed_report_index": 0,
                        "no_missed_report_group_index": 0,
                        "no_missed_report_index": 0
                    }
                }
            ]
        }
    ],
    "tags": null,
    "created_at": "2025-03-07 21:38:28",
    "updated_at": "2025-03-07 21:38:28",
    "simulation_type": "",
    "product": "",
    "remendation": 3,
    "is_apt": false,
    "notes": " ",
    "logo": "",
    "is_self": false,
    "is_delete": false,
    "pipeline_tags": null
}
```

# Web Attack Defense Detection

## Detection Rules

### json格式解析

![image-20250507133830118](images/readme.assets/image-20250507133830118.png)![image-20250507133841250](images/readme.assets/image-20250507133841250.png)![image-20250507133855547](images/readme.assets/image-20250507133855547.png)![image-20250507133904528](images/readme.assets/image-20250507133904528.png)![image-20250507133914832](images/readme.assets/image-20250507133914832.png)

```json
{
    "data": {
        "args": {
            "exploit_hash": {}
        },
        "enable": true,
        "action_type": "exploit",
        "os": "any",
        "must_sandbox": false,
        "is_endpoint": true,
        "severity": 5,
        "uuid": "deb98286-b7c7-4c6e-a553-d2eec78e2bda",
        "ver": 1,
        "vid": "705184",
        "notes": "Digidations Recommends: \\nPlease follow the Vendor's website for updates and solutions: \\nhttps://www.hikvision.com/",
        "name": "Web Application Vulnerability - Hikvision Integrated Security Management Platform,  /keepAlive,  Remote Code Execution Vulnerability",
        "desc": "This detection rule simulates the exploit attempt of the fastjson deserialization vulnerability in the keepAlive interface of Hikvision's integrated security management platform. Adversary can use this vulnerability to execute system commands and control the server. Hikvision's integrated security management platform covers many functions such as video surveillance, alarm system, access control system, etc., and realizes all-round security management. Specific functions include: video surveillance management, real-time video viewing, historical video retrieval, remote monitoring, alarm system, access control system. Its interface.",
        "created_at": "0001-01-01 08:05:43",
        "updated_at": "2025-04-30 16:27:12",
        "is_apt": false,
        "brt_version": "4.9.0",
        "common_detection_alerts": [
            {
                "message": "HiKVision iSecureCenter Insecure Deserialization Vulnerability",
                "source": "Palo Alto Networks",
                "source_identifier": "95632"
            }
        ],
        "tags": [
            {
                "uuid": "deb98286-b7c7-4c6e-a553-d2eec78e2bda",
                "tag_type": "Control",
                "tag": "WAF",
                "tag_en": "WAF",
                "type": 2
            },
            {
                "uuid": "deb98286-b7c7-4c6e-a553-d2eec78e2bda",
                "tag_type": "mitre_mitigation",
                "tag": "M1050",
                "tag_en": "M1050",
                "type": 2
            },
            {
                "uuid": "deb98286-b7c7-4c6e-a553-d2eec78e2bda",
                "tag_type": "mitre_mitigation",
                "tag": "M1051",
                "tag_en": "M1051",
                "type": 2
            },
            {
                "uuid": "deb98286-b7c7-4c6e-a553-d2eec78e2bda",
                "tag_type": "attack_type",
                "tag": "远程代码执行(RCE)",
                "tag_en": "Remote Code Execution (RCE)",
                "type": 2
            },
            {
                "uuid": "deb98286-b7c7-4c6e-a553-d2eec78e2bda",
                "tag_type": "mitre_tactics",
                "tag": "TA0001 - 初始访问",
                "tag_en": "TA0001 - Initial Access",
                "type": 2
            },
            {
                "uuid": "deb98286-b7c7-4c6e-a553-d2eec78e2bda",
                "tag_type": "software",
                "tag": "海康威视综合安防管理平台",
                "tag_en": "Hikvision iSecure Center",
                "type": 2
            },
            {
                "uuid": "deb98286-b7c7-4c6e-a553-d2eec78e2bda",
                "tag_type": "mitre_techniques",
                "tag": "T1190 - 公开应用程序利用",
                "tag_en": "T1190 - Exploit Public-Facing Application",
                "type": 2
            },
            {
                "uuid": "deb98286-b7c7-4c6e-a553-d2eec78e2bda",
                "tag_type": "vendor",
                "tag": "海康威视",
                "tag_en": "Hikvision",
                "type": 2
            },
            {
                "uuid": "deb98286-b7c7-4c6e-a553-d2eec78e2bda",
                "tag_type": "Control",
                "tag": "NGFW",
                "tag_en": "NGFW",
                "type": 2
            },
            {
                "uuid": "deb98286-b7c7-4c6e-a553-d2eec78e2bda",
                "tag_type": "Control",
                "tag": "IDS/IPS",
                "tag_en": "IDS/IPS",
                "type": 2
            },
            {
                "uuid": "deb98286-b7c7-4c6e-a553-d2eec78e2bda",
                "tag_type": "Control",
                "tag": "NTA/NDR",
                "tag_en": "NTA/NDR",
                "type": 2
            }
        ],
        "old_tags": {
            "control": [
                "Control:WAF",
                "Control:NGFW"
            ],
            "mitre_mitigation": [
                "ATT\u0026CK:M1050",
                "ATT\u0026CK:M1051"
            ],
            "nist_control": null,
            "os": [
                "OS:ANY"
            ],
            "run_as": null,
            "src_destination": [
                "Src:External:Untrusted+Dst:DMZ"
            ],
            "user": null,
            "user_control": null,
            "user_mitre_mitigation": [],
            "user_nist_control": null,
            "user_os": null,
            "user_run_as": null,
            "user_src_destination": null,
            "verodin": [
                "ATT\u0026CK:Initial Access",
                "ATT\u0026CK:T1190"
            ],
            "catetory": null,
            "affected_software": [
                "海康威视 综合安防管理平台"
            ],
            "app": [
                "http",
                "综合安防管理平台"
            ],
            "target": [
                "web"
            ],
            "cve": [
                "n/a"
            ]
        },
        "exploit_action": {
            "auth_type": "",
            "default_ports": [
                80
            ],
            "dnslog": false,
            "execute_file": "705184_0.secbin",
            "family": "web",
            "md5sum": "880c799325d3a667bff30ae5beff7ac6",
            "need_auth": false,
            "rasp": {},
            "service_key": "services/www"
        },
        "arch": [
            "x86_64"
        ],
        "trees": [
            "Behavior Type\u003eGeneral-Behavior",
            "Attacker Location\u003eGeneral-Location",
            "OS/Platform\u003eGeneral-OS/Platform",
            "Attack Vector\u003eGeneral-Web",
            "Covert\u003eNo",
            "Stage of Attack\u003eExploitation"
        ],
        "is_vulnhub": false,
        "is_self": false,
        "is_delete": false,
        "last_run": {
            "time": "",
            "error": false,
            "count": 0,
            "jobId": 0,
            "jobGroupId": 0,
            "jobGroupActionId": 0
        },
        "selfActionTags": []
    },
    "payload": {
        "auth_type": "",
        "default_ports": [
            80
        ],
        "dnslog": false,
        "execute_file": "705184_0.secbin",
        "family": "web",
        "md5sum": "880c799325d3a667bff30ae5beff7ac6",
        "need_auth": false,
        "rasp": {},
        "service_key": "services/www"
    },
    "sequences": [
        {
            "id": "c4a65c9e-38a1-423b-b782-29173636a3b5",
            "name": "Web Security Detection Scenario - Hikvision Series of Products Vulnerability Detection Scenario",
            "desc": "This detection scenario simulates the exploitation of vulnerabilities in Hikvision products. Hikvision (Hangzhou Hikvision Digital Technology Co., Ltd.) is a global leading video surveillance product and solution provider headquartered in Hangzhou, China. Hikvision focuses on product development and innovation in the fields of video image processing technology, big data, artificial intelligence and cloud computing.",
            "vid": "600126",
            "simulation_type": "",
            "is_apt": false,
            "remendation": 0,
            "product": "",
            "sequence_steps": null
        }
    ]
}
```

## Detection Scenario

### json格式解析

![image-20250507134032123](images/readme.assets/image-20250507134032123.png)

```json
{
    "id": "f49f708f-64e1-4f39-a6be-ac3f5c29bcfb",
    "name": "Web Security Detection Scenario - Microsoft Exchange Series Version Vulnerability Detection Scenario",
    "desc": "This detection scenario simulates the exploitation of vulnerabilities in the Microsoft Exchange series of versions. A series of serious security vulnerabilities have been discovered in Microsoft's Exchange Server mail server, which exist in the Exchange Server's Web service and may be exploited by adversary to remotely execute malicious code and obtain unauthorized access to the affected server. These include the Microsoft Exchange Server server-side request forgery vulnerability (CVE-2022-41040), the Microsoft Exchange Server remote code execution vulnerability (CVE-2021-34473), and the Microsoft Exchange Server POST-Based reflective XSS vulnerability (CVE-2021-41349). Microsoft Exchange Server is an email service program of Microsoft Corporation in the United States. It provides functions such as mail access, storage, forwarding, voice mail, and mail filtering.",
    "vid": "600110",
    "simulation_type": "sequence",
    "is_apt": false,
    "remendation": 4,
    "product": "",
    "sequence_steps": [
        {
            "name": "Application Vulnerability - Microsoft Exchange Server,  CVE-2022-41040,   Server-Side Request Forgery Vulnerability",
            "desc": "This detection rule simulates the exploitation of Microsoft Exchange Server 2019 and earlier versions of Autodiscover service‘s a Server-Side request forgery (SSRF) vulnerability, which allows authenticated remote Adversaries to gain high-level access when exploited by adversary. \\n\\nPlease refer to:\\nhttps://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-41040 https://www.microsoft.com/en-us/security/blog/2022/09/30/analyzing-attacks-using-the-exchange-vulnerabilities-cve-2022-41040-and-cve-2022-41082/",
            "order": 1,
            "actions": [
                {
                    "args": null,
                    "enable": false,
                    "action_type": "exploit",
                    "os": "any",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 0,
                    "uuid": "28908f8d-bc7b-411c-b86c-d65a60718130",
                    "ver": 0,
                    "vid": "700171",
                    "name": "Application Vulnerability - Microsoft Exchange Server,  CVE-2022-41040,   Server-Side Request Forgery Vulnerability",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "old_tags": null,
                    "arch": [
                        "x86_64"
                    ],
                    "is_vulnhub": false,
                    "is_self": false,
                    "is_delete": false,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null
                }
            ]
        },
        {
            "name": "Application Vulnerability - Microsoft Exchange Server,  CVE-2021-34473,  Remote Code Execution Vulnerability",
            "desc": "This detection rule simulates exploitation for Microsoft Exchange Server's code injection vulnerability. The following products and versions are affected: Microsoft Exchange Server 2013 Cumulative Update 23, Microsoft Exchange Server 2019 Cumulative Update 9,Microsoft Exchange Server 2016 Cumulative Update 20,Microsoft Exchange Server 2016 Cumulative Update 19,Microsoft Exchange Server 2019 Cumulative Update 8。Microsoft Exchange Server is an email service program developed by Microsoft in the United States. It provides functions such as email access, storage, forwarding, voice mail, and email filtering and filtering. \\n\\nPlease refer to:\\nhttps://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34473 https://nvd.nist.gov/vuln/detail/CVE-2021-34473",
            "order": 2,
            "actions": [
                {
                    "args": null,
                    "enable": false,
                    "action_type": "exploit",
                    "os": "any",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 0,
                    "uuid": "a7fcda74-7189-45c7-af49-2ca4db7fdc89",
                    "ver": 0,
                    "vid": "700242",
                    "name": "Application Vulnerability - Microsoft Exchange Server,  CVE-2021-34473,  Remote Code Execution Vulnerability",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "old_tags": null,
                    "arch": [
                        "x86_64"
                    ],
                    "is_vulnhub": false,
                    "is_self": false,
                    "is_delete": false,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null
                }
            ]
        },
        {
            "name": "Application Vulnerability - Microsoft Exchange Server,  CVE-2021-41349,  POST-Based,  Reflected XSS Vulnerability",
            "desc": "This detection rule simulates Microsoft Exchange Server has a spoofing vulnerability, please note that this CVE ID is different from CVE-2021-42305. Adversary can exploit this vulnerability for spoofing attacks. This vulnerability may lead to adversary exploiting the victim's identity to perform unauthorized operations on the Exchange Server. Digidations recommends that users take timely measures to fix this vulnerability and reduce risks. \\n\\nPlease refer to:\\nhttps://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-41349\\nhttps://nvd.nist.gov/vuln/detail/CVE-2021-41349",
            "order": 3,
            "actions": [
                {
                    "args": null,
                    "enable": false,
                    "action_type": "exploit",
                    "os": "any",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 0,
                    "uuid": "968d60e8-aa6a-4876-b8ba-f260027f9597",
                    "ver": 0,
                    "vid": "700144",
                    "name": "Application Vulnerability - Microsoft Exchange Server,  CVE-2021-41349,  POST-Based,  Reflected XSS Vulnerability",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "old_tags": null,
                    "arch": [
                        "x86_64"
                    ],
                    "is_vulnhub": false,
                    "is_self": false,
                    "is_delete": false,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null
                }
            ]
        },
        {
            "name": "Application Vulnerability - Microsoft Exchange Server,  CVE-2020-16875,  Authenticated Remote Code Execution Vulnerability",
            "desc": "This detection rule simulates a remote code execution vulnerability in Microsoft Exchange server, which is caused by improper validation of command-line parameters. Adversary can exploit this vulnerability to run arbitrary code in the system user context. The following products and versions are affected: Microsoft Exchange Server 2016 Cumulative Update 17, Microsoft Exchange Server 2016 Cumulative Update 16, Microsoft Exchange Server 2019 Cumulative Update 6, and Microsoft Exchange Server 2019 Cumulative Update 5. Microsoft Exchange Server is an email service program developed by Microsoft in the United States. It provides functions such as email access, storage, forwarding, voice mail, and email filtering and filtering. \\n\\nPlease refer to:\\nhttps://portal.msrc.microsoft.com/en-us/security-guidance/advisory/CVE-2020-16875",
            "order": 4,
            "actions": [
                {
                    "args": null,
                    "enable": false,
                    "action_type": "exploit",
                    "os": "any",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 0,
                    "uuid": "d1e9493a-8686-48b9-b445-1d6cf054aaf3",
                    "ver": 0,
                    "vid": "700301",
                    "name": "Application Vulnerability - Microsoft Exchange Server,  CVE-2020-16875,  Authenticated Remote Code Execution Vulnerability",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "old_tags": null,
                    "arch": [
                        "x86_64"
                    ],
                    "is_vulnhub": false,
                    "is_self": false,
                    "is_delete": false,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null
                }
            ]
        },
        {
            "name": "Application Vulnerability - Microsoft Exchange,  CVE-2021-26855,  Server-Side Request Forgery Vulnerability",
            "desc": "This detection rule simulates the exploitation for Microsoft Exchange Server security vulnerability. Adversary can construct malicious HTTP requests and authenticate them through Exchange Server. Then scan the internal network to obtain sensitive user information. Microsoft Exchange Server is an email service program developed by Microsoft in the United States. It provides functions such as email access, storage, forwarding, voice mail, and email filtering and filtering. \\n\\nThe following products and versions are affected: \\nMicrosoft Exchange Server 2013 Cumulative Update 23, \\nMicrosoft Exchange Server 2019 Cumulative Update 7,\\nMicrosoft Exchange Server 2016 Cumulative Update 18,\\nMicrosoft Exchange Server 2016 Cumulative Update 19,\\nMicrosoft Exchange Server 2019 Cumulative Update 8。 \\n\\nhttps://nvd.nist.gov/vuln/detail/CVE-2021-26855\\nhttps://msrc.microsoft.com/update-guide/en-US/vulnerability/CVE-2021-26855",
            "order": 5,
            "actions": [
                {
                    "args": null,
                    "enable": false,
                    "action_type": "exploit",
                    "os": "any",
                    "must_sandbox": false,
                    "is_endpoint": true,
                    "severity": 0,
                    "uuid": "640b9501-3f37-48eb-bd84-50e5069ff9f3",
                    "ver": 0,
                    "vid": "700309",
                    "name": "Application Vulnerability - Microsoft Exchange,  CVE-2021-26855,  Server-Side Request Forgery Vulnerability",
                    "created_at": "",
                    "updated_at": "",
                    "is_apt": false,
                    "old_tags": null,
                    "arch": [
                        "x86_64"
                    ],
                    "is_vulnhub": false,
                    "is_self": false,
                    "is_delete": false,
                    "last_run": {
                        "time": "",
                        "error": false,
                        "count": 0,
                        "jobId": 0,
                        "jobGroupId": 0,
                        "jobGroupActionId": 0
                    },
                    "selfActionTags": null
                }
            ]
        }
    ],
    "updated_at": "2025-04-30 16:36:34"
}
```
