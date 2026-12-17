"""Fixed, reviewed predicates. The rule editor only changes bounded settings, never code."""

from dataclasses import asdict, dataclass
from math import log2
from pathlib import PureWindowsPath


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    technique: str
    description: str
    threshold: int | None = None
    window_seconds: int = 300


RULES = [
    Rule(
        "auth_failures",
        "Repeated authentication failures",
        "medium",
        "T1110",
        "At least 6 failures from one source in 5 minutes.",
        6,
    ),
    Rule(
        "password_spray",
        "Password spraying across accounts",
        "high",
        "T1110.003",
        "Failures against at least 5 distinct accounts from one source in 5 minutes.",
        5,
    ),
    Rule(
        "success_after_failures",
        "Successful login after repeated failures",
        "high",
        "T1078",
        "Success for an account after at least 3 failures from the same source.",
        3,
    ),
    Rule(
        "privilege_change",
        "Administrative privilege changed",
        "high",
        "T1098",
        "An ingested privilege change needs authorization review.",
    ),
    Rule(
        "suspicious_process",
        "Suspicious process ancestry or arguments",
        "high",
        "T1059.001",
        "Office spawning a shell, encoded PowerShell, or a known credential utility.",
    ),
    Rule(
        "credential_access",
        "Credential access indicator",
        "critical",
        "T1003",
        "Explicit credential access event or process touching an LSASS dump.",
    ),
    Rule(
        "service_persistence",
        "Service or scheduled task created",
        "medium",
        "T1543.003",
        "New service or scheduled task; validate deployment/change ticket.",
    ),
    Rule("remote_execution", "Remote execution observed", "high", "T1021", "Normalized remote execution telemetry."),
    Rule(
        "admin_connection",
        "Administrative service connection",
        "medium",
        "T1021",
        "Connection to SSH, SMB, RDP or WinRM; check approved automation.",
    ),
    Rule(
        "network_ioc_match",
        "Network traffic matched a threat indicator",
        "high",
        "T1071",
        "Observed IP or domain exactly matched an active, non-allowlisted indicator; independently validate the feed and context.",
    ),
    Rule(
        "arp_mapping_changed",
        "ARP address mapping changed quickly",
        "medium",
        "T1557.002",
        "An IP address was observed with a different MAC address within ten minutes; device changes can be benign.",
    ),
    Rule(
        "recon_burst",
        "Rapid port or host discovery",
        "high",
        "T1046",
        "At least 12 unique unicast destination/protocol/port probes from one source in 60 seconds (TCP SYN, UDP, or ICMP echo).",
        12,
        60,
    ),
    Rule(
        "inbound_blocked_probe",
        "Blocked inbound service probing",
        "medium",
        "T1046",
        "At least 8 distinct destination ports were blocked on one authorized host from one source in 60 seconds. Requires existing Windows Firewall receive/drop logging; blocked attempts do not prove compromise.",
        8,
        60,
    ),
    Rule(
        "abnormal_dns", "Unusual DNS label", "medium", "T1071.004", "Long high-entropy label or unusually long domain."
    ),
    Rule(
        "cloud_control",
        "Sensitive cloud control-plane operation",
        "high",
        "T1562.008",
        "Audit logging disabled, new access key, or privileged policy attachment.",
    ),
    Rule(
        "persistence", "Persistence mechanism reported", "high", "T1547", "Normalized persistence signal from a sensor."
    ),
    Rule(
        "lateral_movement",
        "Rapid access across multiple hosts",
        "high",
        "T1021",
        "Authentication successes or remote execution on 3 hosts from one source in 5 minutes.",
        3,
    ),
    Rule(
        "account_lateral_movement",
        "One account accessed several hosts",
        "medium",
        "T1078/T1021",
        "The same account successfully authenticated or used remote execution on at least three hosts in five minutes, even when source IPs differ. Shared administrator and service accounts can make this benign; confirm the account owner and change window.",
        3,
    ),
    Rule(
        "coordinated_host_chain",
        "Coordinated cross-host intrusion sequence",
        "high",
        "T1190/T1110/T1078/T1021",
        "Reconnaissance, exploitation or failed authentication was followed by successful authentication, remote execution, privilege change or credential access on at least 3 distinct hosts within 120 seconds of the earliest start from one source. Scanners and deployment systems can produce similar activity; verify ownership and the approved change window.",
        3,
        120,
    ),
    Rule(
        "multi_stage_behavior",
        "Correlated multi-stage behavior",
        "medium",
        "T1110/T1078",
        "Automation suspicion score at least 70 from three independent features, including credential testing or rapid privilege escalation. This is an investigation lead, not proof of AI tooling or malicious intent.",
        70,
    ),
    Rule(
        "large_transfer",
        "Unusual outbound transfer volume",
        "high",
        "T1041",
        "Single outbound transfer at least 100 MB; content and destination need review.",
        100000000,
    ),
    Rule(
        "transfer_anomaly",
        "Transfer exceeds host baseline",
        "medium",
        "T1041",
        "At least 10 historical samples; volume above mean + 3 standard deviations and 10 MB.",
    ),
    Rule(
        "exploit_burst",
        "Repeated exploitation indicators",
        "high",
        "T1190",
        "5 reported exploitation attempts from one source in 5 minutes.",
        5,
    ),
    Rule(
        "edr_alert",
        "Microsoft Defender security event",
        "high",
        "T1204/T1562.001",
        "Microsoft Defender reported a detection, prevention, remediation or protection-state event.",
    ),
    Rule(
        "network_sensor_alert",
        "Network sensor alert",
        "medium",
        "Unmapped",
        "A passive network sensor reported a signature. Review the signature and corroborate it with other evidence.",
    ),
    Rule(
        "network_sensor_high_alert",
        "High-priority network sensor alert",
        "high",
        "Unmapped",
        "A passive network sensor reported a high-priority signature. Validate the signature and investigate the affected traffic.",
    ),
    Rule(
        "edr_remediation_failed",
        "Defender could not remediate a detection",
        "critical",
        "T1562.001",
        "Microsoft Defender reported a failed or critical remediation action; verify the threat and endpoint state.",
    ),
    Rule(
        "edr_protection_disabled",
        "Defender real-time protection disabled",
        "critical",
        "T1562.001",
        "Microsoft Defender reported that real-time protection was disabled; verify Windows Security and device policy.",
    ),
    Rule(
        "edr_engine_error",
        "Defender engine reported an error",
        "high",
        "T1562.001",
        "Microsoft Defender reported an engine or critical error that may reduce endpoint protection.",
    ),
    Rule(
        "edr_policy_audit",
        "Defender policy audit event",
        "medium",
        "T1562.001",
        "Microsoft Defender recorded an audit-mode policy event; no block is implied.",
    ),
]
BY_ID = {r.id: r for r in RULES}


def rule_dict(rule, config=None):
    return {
        **asdict(rule),
        "enabled": config.enabled if config else True,
        "threshold": config.threshold if config and config.threshold is not None else rule.threshold,
        "version": config.version if config else 1,
    }


def entropy(text):
    return -sum((text.count(c) / len(text)) * log2(text.count(c) / len(text)) for c in set(text)) if text else 0


def direct_matches(event):
    p, kind = event.payload, event.event_type
    matches = []
    for event_type, rule in [
        ("privilege_change", "privilege_change"),
        ("credential_access", "credential_access"),
        ("service_create", "service_persistence"),
        ("scheduled_task", "service_persistence"),
        ("remote_exec", "remote_execution"),
        ("persistence", "persistence"),
        ("edr_alert", "edr_alert"),
    ]:
        if kind == event_type:
            matches.append(rule)
    if kind == "network_alert":
        matches.append(
            "network_sensor_high_alert" if p.get("network_severity") in {1, 2} else "network_sensor_alert"
        )
    if kind == "edr_alert" and p.get("source") == "edr":
        outcome_rule = {
            "remediation_failed": "edr_remediation_failed",
            "protection_disabled": "edr_protection_disabled",
            "engine_error": "edr_engine_error",
            "critical_error": "edr_engine_error",
            "audit": "edr_policy_audit",
        }.get(p.get("outcome"))
        if outcome_rule:
            matches.append(outcome_rule)
    if kind == "process_start":
        process = PureWindowsPath(p.get("process") or "").name.lower()
        parent = PureWindowsPath(p.get("parent_process") or "").name.lower()
        command = (p.get("command_line") or "").lower()
        if (
            (
                parent in {"winword.exe", "excel.exe", "outlook.exe"}
                and process in {"cmd.exe", "powershell.exe", "pwsh.exe"}
            )
            or " -enc" in command
            or process in {"mimikatz.exe", "psexec.exe"}
        ):
            matches.append("suspicious_process")
        if "lsass" in command and any(x in command for x in ("dump", "minidump", "comsvcs")):
            matches.append("credential_access")
    if kind == "network_connection" and p.get("dst_port") in {22, 445, 3389, 5985, 5986}:
        matches.append("admin_connection")
    if kind == "dns_query":
        domain = p.get("domain") or ""
        if len(domain) > 100 or any(len(label) >= 40 and entropy(label) > 3.5 for label in domain.split(".")):
            matches.append("abnormal_dns")
    if kind == "cloud_api" and p.get("operation") in {
        "StopLogging",
        "DeleteTrail",
        "CreateAccessKey",
        "AttachUserPolicy",
        "DisableKey",
        "Add service principal credentials",
    }:
        matches.append("cloud_control")
    return matches
