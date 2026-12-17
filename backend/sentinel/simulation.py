"""Telemetry generation only. This module never opens sockets or executes processes."""

from datetime import timedelta
from uuid import uuid4

from .models import now
from .schemas import Batch

SCENARIOS = {
    "password_spray": {
        "name": "Password spray",
        "description": "Credential testing followed by a successful sign-in",
        "expected": ["auth_failures", "password_spray", "success_after_failures"],
    },
    "recon": {
        "name": "Port discovery",
        "description": "Rapid connections to 18 service ports",
        "expected": ["recon_burst"],
    },
    "udp_discovery": {
        "name": "UDP service discovery",
        "description": "Twelve distinct UDP ports on one authorized lab destination",
        "expected": ["recon_burst"],
    },
    "icmp_sweep": {
        "name": "ICMP host sweep",
        "description": "ICMP echo probes to twelve unicast lab destinations",
        "expected": ["recon_burst"],
    },
    "blocked_inbound_probe": {
        "name": "Blocked inbound port probing",
        "description": "Eight distinct inbound service ports blocked in the synthetic Windows Firewall log",
        "expected": ["inbound_blocked_probe"],
    },
    "inbound_noise_control": {
        "name": "Below-threshold inbound noise",
        "description": "Seven inbound drops plus outbound drops and allowed inbound flows; should not alert",
        "expected": [],
    },
    "privilege": {
        "name": "Privilege escalation",
        "description": "Privilege change, suspicious parent process and persistence",
        "expected": ["privilege_change", "suspicious_process", "persistence"],
    },
    "lateral": {
        "name": "Lateral movement",
        "description": "Remote execution across three lab hosts",
        "expected": ["remote_execution", "lateral_movement", "account_lateral_movement"],
    },
    "account_hop": {
        "name": "Account hop across changing networks",
        "description": "One account accesses three authorized lab hosts from different source IPs",
        "expected": ["account_lateral_movement"],
    },
    "cross_host_chain": {
        "name": "Coordinated cross-host intrusion sequence",
        "description": "An exploitation indicator is followed by successful activity across three lab hosts",
        "expected": [
            "account_lateral_movement",
            "coordinated_host_chain",
            "lateral_movement",
            "remote_execution",
        ],
    },
    "credential": {
        "name": "Credential access",
        "description": "Endpoint reports credential access",
        "expected": ["credential_access"],
    },
    "defender_remediation_failure": {
        "name": "Defender remediation failure",
        "description": "Synthetic Microsoft Defender alert reports that remediation failed",
        "expected": ["edr_alert", "edr_remediation_failed"],
    },
    "exfiltration": {
        "name": "Outbound transfer",
        "description": "Large egress following a stable small-transfer baseline",
        "expected": ["large_transfer", "transfer_anomaly"],
    },
    "automated_intrusion": {
        "name": "Multi-stage intrusion",
        "description": "Machine-speed discovery, credential testing, privilege change and lateral movement",
        "expected": [
            "auth_failures",
            "recon_burst",
            "password_spray",
            "success_after_failures",
            "privilege_change",
            "suspicious_process",
            "persistence",
            "lateral_movement",
            "account_lateral_movement",
            "remote_execution",
            "credential_access",
            "coordinated_host_chain",
            "large_transfer",
            "transfer_anomaly",
            "multi_stage_behavior",
        ],
    },
    "benign": {
        "name": "Routine workday",
        "description": "Successful sign-ins, ordinary DNS and small web transfers",
        "expected": [],
    },
}
LAB_HOSTS = ["lab-workstation-01", "lab-server-02", "lab-server-03"]


def generate(name, run_id=None):
    if name not in SCENARIOS:
        raise ValueError("Unknown scenario")
    run_id = run_id or uuid4()
    # Separate each run's source IP in TEST-NET space, never external traffic.
    number = int(str(run_id).replace("-", "")[-4:], 16)
    source = f"198.18.{number // 256}.{number % 256}"
    base = now() - timedelta(minutes=3)
    events = []

    def add(kind, **kwargs):
        events.append(
            {
                "id": str(uuid4()),
                "timestamp": (base + timedelta(milliseconds=500 * len(events))).isoformat(),
                "source": "simulation",
                "event_type": kind,
                "host": LAB_HOSTS[0],
                "src_ip": source,
                "user": "lab-analyst",
                **kwargs,
            }
        )

    if name == "cross_host_chain":
        add("exploitation_attempt", host=LAB_HOSTS[0], service="synthetic-service", operation="simulated_attempt")
        add("auth_success", host=LAB_HOSTS[0], outcome="success")
        add("remote_exec", host=LAB_HOSTS[1], service="winrm")
        add("remote_exec", host=LAB_HOSTS[2], service="winrm")

    if name in {"recon", "automated_intrusion"}:
        for port in range(8000, 8018):
            add("network_connection", dst_ip="192.0.2.20", dst_port=port, operation="tcp_syn", service="tcp")
    if name == "udp_discovery":
        for port in range(32000, 32012):
            add("network_connection", dst_ip="192.0.2.30", dst_port=port, operation="udp_datagram", service="udp")
    if name == "icmp_sweep":
        for host in range(100, 112):
            add("network_connection", dst_ip=f"192.0.2.{host}", operation="icmp_echo", service="icmp")
    if name in {"blocked_inbound_probe", "inbound_noise_control"}:
        count = 8 if name == "blocked_inbound_probe" else 7
        for port in range(3000, 3000 + count):
            add(
                "network_connection",
                dst_ip="192.0.2.20",
                dst_port=port,
                operation="windows_firewall:drop:receive",
                outcome="blocked",
                service="tcp",
            )
        if name == "inbound_noise_control":
            for port in range(4000, 4008):
                add(
                    "network_connection",
                    dst_ip="192.0.2.20",
                    dst_port=port,
                    operation="windows_firewall:drop:send",
                    outcome="blocked",
                    service="tcp",
                )
            for port in range(5000, 5008):
                add(
                    "network_connection",
                    dst_ip="192.0.2.20",
                    dst_port=port,
                    operation="windows_firewall:allow:receive",
                    outcome="allowed",
                    service="tcp",
                )
    if name in {"password_spray", "automated_intrusion"}:
        for user in range(6):
            add("auth_failure", user=f"lab-user-{user}", outcome="denied")
        for _ in range(3):
            add("auth_failure", user="lab-user-0", outcome="denied")
        add("auth_success", user="lab-user-0", outcome="success")
    if name in {"privilege", "automated_intrusion"}:
        add("privilege_change", user="lab-user-0", operation="add_admin_role")
        add(
            "process_start",
            process="powershell.exe",
            parent_process="winword.exe",
            command_line="powershell.exe -EncodedCommand SYNTHETIC",
        )
        add("persistence", operation="autorun_registry_entry")
    if name in {"lateral", "automated_intrusion"}:
        for host in LAB_HOSTS:
            add("remote_exec", host=host, user="lab-user-0", service="winrm")
    if name == "account_hop":
        for index, host in enumerate(LAB_HOSTS):
            add(
                "auth_success",
                host=host,
                user="lab-admin",
                src_ip=f"198.18.1.{index + 1}",
                outcome="success",
            )
    if name in {"credential", "automated_intrusion"}:
        add("credential_access", process="synthetic-sensor", operation="credential_store_read")
    if name in {"exfiltration", "automated_intrusion"}:
        for _ in range(12):
            add("data_transfer", bytes_sent=500000, dst_ip="192.0.2.80")
        add("data_transfer", bytes_sent=250000000, dst_ip="203.0.113.50")
    if name == "benign":
        for i in range(8):
            add("auth_success", user=f"lab-user-{i}")
            add("dns_query", domain="updates.example.org")
            add("data_transfer", bytes_sent=2000, dst_ip="192.0.2.80")
        for port in range(2):
            add(
                "network_connection",
                dst_ip="192.0.2.30",
                dst_port=53000 + port,
                operation="udp_datagram",
                service="udp",
            )
            add("network_connection", dst_ip=f"192.0.2.{120 + port}", operation="icmp_echo", service="icmp")
    if name == "defender_remediation_failure":
        add(
            "edr_alert",
            source="edr",
            operation="windows_defender_event_id:1118",
            outcome="remediation_failed",
            host=LAB_HOSTS[0],
            user=None,
        )
    return Batch.model_validate({"events": events})
