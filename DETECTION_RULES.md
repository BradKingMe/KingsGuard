# Detection rules

Rules execute on ordered durable events and bounded five-minute correlations. Most sequence rules group by source IP and fall back to host when it is absent; account lateral movement also checks one exact account across hosts when its source IP changes. Reconnaissance uses a 60-second window. Each alert records a versioned rule identity, ATT&CK technique, confidence, explanation and database evidence IDs. Direct telemetry is not proof of hostile intent.

| Rule | Trigger | ATT&CK |
|---|---|---|
| Repeated authentication failures | Six failures from one source in five minutes | T1110 |
| Password spray | Five distinct accounts with failures from one source in five minutes | T1110.003 |
| Successful login after failures | Same account and source have success after three earlier failures | T1078 |
| Administrative privilege change | Normalized privilege change event | T1098 |
| Suspicious process / ancestry | Office parent starts shell, encoded PowerShell flag, known credential/psexec name | T1059.001 |
| Credential access | Explicit credential access, or command refers to LSASS plus dump/minidump/comsvcs | T1003 |
| Service or task persistence | Normalized new service or scheduled-task event | T1543.003 |
| Remote execution | Normalized remote-execution event | T1021 |
| Administrative connection | Connection to SSH/SMB/RDP/WinRM TCP ports | T1021 |
| Port/host reconnaissance burst | Twelve unique unicast destination/protocol/port probe keys from one source within 60 seconds: TCP SYNs, UDP datagrams, or ICMP echo requests. DNS queries, TLS handshakes, multicast and limited-broadcast traffic do not count. Repeated observations to one key do not inflate the unique-key threshold. | T1046 |
| Blocked inbound service probing | Eight distinct destination ports are recorded as explicitly blocked inbound (`windows_firewall:drop:receive`) from one source to one authorized host within 60 seconds. Requires the existing Windows Firewall text log to be enabled and selected on the sensor. A blocked probe can be background noise and does not establish that access succeeded. | T1046 |
| Correlated multi-stage behavior | Automation suspicion score of at least 70 from three or more independent features, including credential testing across accounts or successful access followed by rapid privilege change. Approved automation discounts the score and alert confidence; the signal remains reviewable. It does not identify AI tooling or establish malicious intent. | T1110 / T1078 |
| Unusual DNS label | Over-100-character domain or a 40+-character, entropy >3.5 label | T1071.004 |
| Active network indicator match | Network source/destination IP or domain exactly matches a non-allowlisted, unexpired local indicator | Context enrichment; verify source and indicator provenance before action |
| ARP IP-to-MAC mapping changed | Same observed IP is advertised from a different MAC on the same monitored host within ten minutes | T1557.002 |
| Cloud control-plane change | Selected CloudTrail-like events alter trail/logging/access policies | T1562.008 |
| Persistence mechanism | Explicit normalized persistence telemetry | T1547 |
| Rapid lateral movement | Remote execution/login successes on three unique hosts from a source | T1021 |
| Account movement across changing networks | Same exact account successfully logs in or uses remote execution on three hosts in five minutes, even when source IPs differ; shared administrator/service accounts may be benign | T1078 / T1021 |
| Coordinated cross-host intrusion sequence | Reconnaissance (TCP SYN, UDP datagram or ICMP echo), exploitation attempt or failed authentication is followed by successful authentication, remote execution, privilege change or credential access on at least three distinct progress hosts within 120 seconds of the earliest qualifying start. Events must share a source IP. Approved scanners, deployments and maintenance activity can resemble this pattern; validate ownership and change windows. This is a behavior correlation, not AI attribution. | T1190 / T1110 / T1078 / T1021 |
| High-volume egress | One event reports at least 100 MB outbound | T1041 |
| Baseline transfer anomaly | Ten prior seven-day samples and transfer >10 MB and three standard deviations above mean | T1041 |
| Exploitation burst | Five explicit exploitation-attempt events in five minutes | T1190 |
| EDR finding | Explicit normalized endpoint detection alert, including Defender detection/remediation records | T1204 / T1562.001 |
| Passive network sensor signature | Suricata EVE alert event. Sensor priority 1 or 2 produces a high signal, and other or missing priorities produce a medium signal. The signature remains unmapped evidence and does not establish compromise. | Unmapped |
| Defender remediation failure | Defender Operational event 1118 or critical remediation event 1119 | T1562.001 |
| Defender real-time protection disabled | Defender Operational event 5001 | T1562.001 |
| Defender engine error | Defender Operational event 5008 or critical event 1119 | T1562.001 |
| Defender policy audit | Selected audit-mode events 1122, 1124, 1125 or 1128; an audit event does not imply a block | T1562.001 |

## Microsoft Defender event scope

The opt-in Windows Defender Operational channel maps a reviewed set of event IDs to fixed outcomes. KingsGuard records the ID, timestamp, and authorized asset only; event message text, threat labels, file paths, and command lines are discarded. Defender remediation failures, real-time protection disabled, engine errors, and audit-mode policy events receive distinct rule identities. The **Defender remediation failure** Simulation Lab scenario sends synthetic EDR event 1118 through ingestion and verifies that `edr_remediation_failed` cites that exact stored event ID. It does not invoke Defender or create a threat. Audit events do not mean an action was blocked. All sensor events are untrusted evidence and require analyst review.

## Suricata EVE input

The adapter accepts only EVE alert records, DNS queries and TLS server-name metadata. It omits packet payloads, HTTP paths, file records and other arbitrary nested fields. Alert priority controls only the KingsGuard rule severity; the Suricata signature is not assigned an ATT&CK technique or treated as proof of compromise. The one-shot importer remains useful for fixture testing. The Linux service continuously follows complete EVE lines, drains available renamed files, queues encrypted bounded batches before checkpointing, and signs event delivery and health reports. Flow-volume analysis and source-log loss prevention beyond the configured retention remain future work.

## Context and limits

MITRE ATT&CK is an interpretation aid. The event enum and rule predicates are curated code. Administrators can version and modify only fixed rule enablement or a declared numeric threshold; arbitrary user-supplied code cannot be executed. Low-quality source mappings can make a correctly computed rule irrelevant. Review and test the **source adapter's event semantics** before trusting an ATT&CK label.

Automation suspicion adds up to 100 explainable points from high event rate, technique changes, multiple hosts, many account-testing failures and privilege escalation soon after success. An expiring, scoped administrator approval applies a documented −50-point adjustment. This is a prioritization score, not a maliciousness probability, AI identification or detector verdict. Approved work remains alerted. The interface advises human review.

Every synthetic scenario in [the lab generator](backend/sentinel/simulation.py) declares an expected rule contract, including an account-hop control that varies the source IP between hosts, a cross-host intrusion chain with three progress hosts, and a blocked inbound probe paired with a negative control containing outbound drops and allowed inbound flows. Correlation tests also verify that a missing attack-start signal, only two progress hosts, progress before the start, or a 121-second chain does not alert. `test_platform.py` asserts those contracts, a benign zero-alert control, offline citation validity, duplicate/replay resistance and response-denial policies. Approved automation remains visible to deterministic rules; its exception only lowers the composite automation score and confidence. Measured laboratory precision/recall are per synthetic scenario and **do not claim real-world precision, recall, latency SLA or ATT&CK coverage quality**. Each lab run reports scenario-labelled measurements, queue completion and first alert delay; benchmark larger representative organizational telemetry before use.

## Future rules and adapters

The opt-in Windows Event Log sensor supports selected native Event Log/Sysmon channels and, when already enabled, the local Windows Firewall log. The blocked inbound probe rule uses only explicit firewall RECEIVE/DROP records; KingsGuard does not enable logging or infer direction for ordinary flows. The built-in Windows Packet Monitor sensor emits selected local-host metadata such as TCP SYN attempts, UDP flows, DNS query names, TLS server names, ARP replies and ICMP echo. It parses at most a 512-byte prefix in memory and does not retain payloads or PCAP files; it is not a broad protocol IDS. Linux audit/auth, Entra, CloudTrail, EDR/SIEM collectors, sustained event-rate windows, source clock skew, user/IP reputation, baselines from representative trained historical days, broader host-behavior graphs, high-cardinality queues and adversarial sensor QA are not yet implemented. New rules require version control, benign paired controls, evidence reference tests, late-arrival and duplicate tests and documented ATT&CK mappings before enabling in an operating environment.
