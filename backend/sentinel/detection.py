from collections import Counter, deque
from datetime import datetime, timedelta
from ipaddress import IPv4Address, ip_address
from statistics import mean, pstdev

from sqlalchemy import select

from .models import Alert, Event, Exemption, Incident, Indicator, RuleConfig, now
from .rules import BY_ID, direct_matches
from .security import audit, aware

SEVERITY = {"low": 0, "medium": 1, "high": 2, "critical": 3}
CORRELATION_END_TYPES = {
    "auth_failure",
    "auth_success",
    "remote_exec",
    "network_connection",
    "exploitation_attempt",
    "privilege_change",
    "credential_access",
}
CROSS_HOST_CHAIN_START_TYPES = {"auth_failure", "exploitation_attempt"}
CROSS_HOST_CHAIN_PROGRESS_TYPES = {"auth_success", "remote_exec", "privilege_change", "credential_access"}


def _is_unicast_destination(value):
    try:
        address = ip_address(value)
    except (TypeError, ValueError):
        return False
    return not address.is_multicast and not address.is_unspecified and address != IPv4Address("255.255.255.255")


def _recon_probe(event):
    if event.event_type != "network_connection" or not _is_unicast_destination(event.dst_ip):
        return False
    operation = event.payload.get("operation")
    if operation in {"tcp_syn", "udp_datagram"}:
        return event.payload.get("dst_port") is not None
    return operation == "icmp_echo"


def _recon_key(event):
    return (event.dst_ip, event.payload.get("dst_port"), event.payload.get("operation"))


def _blocked_inbound_probe(event):
    """Accept only explicit receive/drop records from the Windows Firewall adapter."""
    operation = event.payload.get("operation")
    return (
        event.event_type == "network_connection"
        and event.source in {"firewall", "simulation"}
        and operation == "windows_firewall:drop:receive"
        and event.src_ip is not None
        and event.dst_ip is not None
        and event.payload.get("dst_port") is not None
    )


def _cross_host_chain_start(event):
    return event.event_type in CROSS_HOST_CHAIN_START_TYPES or _recon_probe(event)


def _cross_host_chain_evidence(events, timestamps, current_event_id, minimum_hosts, window_seconds):
    """Find a fast, ordered attack-start-to-access chain reaching distinct hosts."""
    window = deque()
    starts = deque()
    progress_by_host = {}
    current_is_in_window = False
    allowed_types = CROSS_HOST_CHAIN_START_TYPES | CROSS_HOST_CHAIN_PROGRESS_TYPES | {"network_connection"}
    window_duration = timedelta(seconds=window_seconds)

    for item, timestamp in zip(events, timestamps, strict=True):
        if item.event_type not in allowed_types or (item.event_type == "network_connection" and not _recon_probe(item)):
            continue
        cutoff = timestamp - window_duration
        while window and window[0][1] < cutoff:
            expired, _ = window.popleft()
            if _cross_host_chain_start(expired):
                starts.popleft()
            if expired.event_type in CROSS_HOST_CHAIN_PROGRESS_TYPES:
                host_progress = progress_by_host[expired.host]
                host_progress.popleft()
                if not host_progress:
                    del progress_by_host[expired.host]
            if expired.id == current_event_id:
                current_is_in_window = False

        window.append((item, timestamp))
        if _cross_host_chain_start(item):
            starts.append((item, timestamp))
        if item.event_type in CROSS_HOST_CHAIN_PROGRESS_TYPES:
            progress_by_host.setdefault(item.host, deque()).append(timestamp)
        if item.id == current_event_id:
            current_is_in_window = True

        progress_host_count = sum(times[-1] > starts[0][1] for times in progress_by_host.values()) if starts else 0
        if current_is_in_window and progress_host_count >= minimum_hosts and starts:
            return [entry for entry, _entry_time in window]
    return []


def _merge_ranges(ranges):
    """Merge timestamp-ordered, fixed-width correlation windows in one pass."""
    merged = []
    for start, end in ranges:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _events_in_ranges(events, timestamps, ranges, predicate, *, include_end=True):
    """Select evidence in ordered windows without rebuilding a window per endpoint."""
    merged = _merge_ranges(ranges)
    if not merged:
        return []
    selected = []
    range_index = 0
    for item, timestamp in zip(events, timestamps, strict=True):
        while range_index < len(merged) and timestamp > merged[range_index][1]:
            range_index += 1
        if range_index >= len(merged):
            break
        start, end = merged[range_index]
        in_window = start <= timestamp <= end if include_end else start <= timestamp < end
        if in_window and predicate(item):
            selected.append(item)
    return selected


def exemptions_for(db, event):
    return [
        e
        for e in db.scalars(
            select(Exemption).where(Exemption.starts_at <= event.timestamp, Exemption.expires_at >= event.timestamp)
        )
        if getattr(event, e.field, None) == e.value
    ]


def automation_score(events, approved=False):
    if not events:
        return 0, []
    events = sorted(events, key=lambda e: aware(e.timestamp))
    first_time = aware(events[0].timestamp)
    latest_time = first_time
    observation_count = 0
    for item in events:
        payload = getattr(item, "payload", {})
        if not isinstance(payload, dict):
            payload = {}
        count = payload.get("observed_packets", 1)
        if not isinstance(count, int) or isinstance(count, bool) or count < 1:
            count = 1
        observation_count += count
        last_seen = payload.get("last_seen")
        if isinstance(last_seen, str):
            try:
                latest_time = max(latest_time, aware(datetime.fromisoformat(last_seen.replace("Z", "+00:00"))))
            except ValueError:
                latest_time = max(latest_time, aware(item.timestamp))
        else:
            latest_time = max(latest_time, aware(item.timestamp))
    duration = max((latest_time - first_time).total_seconds(), 1)
    features = []
    if observation_count >= 10 and observation_count / duration >= 1:
        features.append(
            {
                "feature": "Machine-speed event burst",
                "points": 25,
                "detail": f"{observation_count} observations in {duration:.1f}s",
            }
        )
    if len({e.host for e in events}) >= 3:
        features.append(
            {
                "feature": "Coordinated activity across hosts",
                "points": 20,
                "detail": f"{len({e.host for e in events})} hosts",
            }
        )
    if len({e.event_type for e in events}) >= 4:
        features.append(
            {
                "feature": "Rapid technique changes",
                "points": 20,
                "detail": f"{len({e.event_type for e in events})} event categories",
            }
        )
    if len({e.user for e in events if e.event_type == "auth_failure" and e.user}) >= 5:
        features.append(
            {"feature": "Credential testing across accounts", "points": 20, "detail": "At least 5 distinct accounts"}
        )
    access_times = [aware(e.timestamp).timestamp() for e in events if e.event_type == "auth_success"]
    privilege_times = [aware(e.timestamp).timestamp() for e in events if e.event_type == "privilege_change"]
    access_index = 0
    quickly_escalated = False
    for privilege_time in privilege_times:
        while access_index < len(access_times) and access_times[access_index] < privilege_time - 60:
            access_index += 1
        if access_index < len(access_times) and access_times[access_index] <= privilege_time:
            quickly_escalated = True
            break
    if quickly_escalated:
        features.append(
            {"feature": "Access followed quickly by privilege change", "points": 15, "detail": "Within 60 seconds"}
        )
    if approved:
        features.append(
            {
                "feature": "Approved automation window",
                "points": -50,
                "detail": "Analyst-maintained exception; detections remain visible",
            }
        )
    return max(0, min(100, sum(f["points"] for f in features))), features


def process_event(db, event):
    configs = {c.id: c for c in db.scalars(select(RuleConfig))}
    start = aware(event.timestamp) - timedelta(minutes=5)
    # Include already ingested later timestamps in the same bounded window. Re-evaluation makes late arrival work.
    scope = Event.src_ip == event.src_ip if event.src_ip else Event.host == event.host
    related = list(
        db.scalars(
            select(Event)
            .where(
                scope,
                Event.simulation == event.simulation,
                Event.timestamp >= start,
                Event.timestamp <= aware(event.timestamp) + timedelta(minutes=5),
            )
            .order_by(Event.timestamp)
            .limit(2000)
        )
    )
    matches = [(rule, [event]) for rule in direct_matches(event)]
    related_timestamps = (
        [aware(item.timestamp) for item in related] if event.event_type in CORRELATION_END_TYPES else []
    )
    if event.source == "network":
        observed = {value.lower() for value in (event.src_ip, event.dst_ip, event.payload.get("domain")) if value}
        if observed and db.scalar(
            select(Indicator.id)
            .where(
                Indicator.value.in_(observed),
                Indicator.expires_at > now(),
                Indicator.allowlisted.is_(False),
            )
            .limit(1)
        ):
            matches.append(("network_ioc_match", [event]))
        if event.payload.get("operation") == "arp_reply" and event.src_ip and event.payload.get("mac_address"):
            earlier = list(
                db.scalars(
                    select(Event)
                    .where(
                        Event.host == event.host,
                        Event.src_ip == event.src_ip,
                        Event.source == "network",
                        Event.event_type == "network_connection",
                        Event.timestamp >= aware(event.timestamp) - timedelta(minutes=10),
                        Event.timestamp < aware(event.timestamp),
                    )
                    .order_by(Event.timestamp.desc())
                    .limit(50)
                )
            )
            if any(
                item.payload.get("operation") == "arp_reply"
                and item.payload.get("mac_address")
                and item.payload.get("mac_address") != event.payload.get("mac_address")
                for item in earlier
            ):
                matches.append(("arp_mapping_changed", [event]))

    def threshold(rule):
        config = configs.get(rule)
        return config.threshold if config and config.threshold is not None else BY_ID[rule].threshold

    if event.event_type in CORRELATION_END_TYPES:
        chain_evidence = _cross_host_chain_evidence(
            related,
            related_timestamps,
            event.id,
            threshold("coordinated_host_chain"),
            BY_ID["coordinated_host_chain"].window_seconds,
        )
        if chain_evidence:
            matches.append(("coordinated_host_chain", chain_evidence))

    # A host's Windows Firewall log can show an inbound probe before it reaches
    # the application. Require an explicit RECEIVE/DROP record and distinct
    # destination ports to avoid inferring direction from ordinary flows.
    if _blocked_inbound_probe(event):
        window_start = aware(event.timestamp) - timedelta(seconds=BY_ID["inbound_blocked_probe"].window_seconds)
        inbound_evidence = [
            item
            for item in related
            if item.host == event.host
            and _blocked_inbound_probe(item)
            and window_start <= aware(item.timestamp) <= aware(event.timestamp)
        ]
        probed_ports = {item.payload.get("dst_port") for item in inbound_evidence}
        if len(probed_ports) >= threshold("inbound_blocked_probe"):
            matches.append(("inbound_blocked_probe", inbound_evidence))

    # Source-IP correlation can split a compromised account's activity when it
    # changes networks or a source address is absent. Keep this query narrow to
    # one exact account, successful access events and a bounded time window.
    if event.event_type in {"auth_success", "remote_exec"} and event.user:
        account_events = list(
            db.scalars(
                select(Event)
                .where(
                    Event.user == event.user,
                    Event.event_type.in_({"auth_success", "remote_exec"}),
                    Event.simulation == event.simulation,
                    Event.timestamp >= start,
                    Event.timestamp <= aware(event.timestamp) + timedelta(minutes=5),
                )
                .order_by(Event.timestamp)
                .limit(2000)
            )
        )
        if len({item.host for item in account_events}) >= threshold("account_lateral_movement"):
            matches.append(("account_lateral_movement", account_events))

    raw_automation_score, raw_automation_features = 0, []
    failed_accounts = {
        item.user for item in related if item.event_type == "auth_failure" and item.user not in {None, ""}
    }
    has_access_and_privilege_events = any(item.event_type == "auth_success" for item in related) and any(
        item.event_type == "privilege_change" for item in related
    )
    if len(failed_accounts) >= 5 or has_access_and_privilege_events:
        raw_automation_score, raw_automation_features = automation_score(related)
    positive_features = [feature for feature in raw_automation_features if feature["points"] > 0]
    attack_stage_features = {
        "Credential testing across accounts",
        "Access followed quickly by privilege change",
    }
    if (
        raw_automation_score >= threshold("multi_stage_behavior")
        and len(positive_features) >= 3
        and any(feature["feature"] in attack_stage_features for feature in positive_features)
    ):
        behavior_evidence = related[-100:]
        if event.id not in {item.id for item in behavior_evidence}:
            behavior_evidence = behavior_evidence[-99:] + [event]
        matches.append(("multi_stage_behavior", behavior_evidence))

    # Sweep each timestamp group once. Equal-time events enter the window together,
    # matching the inclusive SQL window while keeping success-after-failure strict.
    if event.event_type in CORRELATION_END_TYPES:
        failure_events = deque()
        failure_users = Counter()
        lateral_events = deque()
        lateral_hosts = Counter()
        exploit_events = deque()
        probe_events = deque()
        probe_keys = Counter()
        ranges = {
            rule: [] for rule in ("auth_failures", "password_spray", "recon_burst", "lateral_movement", "exploit_burst")
        }
        success_failure_ranges = {}
        success_endpoints = []
        current_time = aware(event.timestamp)
        current_probe = _recon_probe(event)
        index = 0

        def remove_expired(queue, cutoff, counter=None, key=None, *, ignore_none=True):
            while queue and queue[0][0] < cutoff:
                _, expired = queue.popleft()
                if counter is not None:
                    value = key(expired)
                    if value is None and ignore_none:
                        continue
                    counter[value] -= 1
                    if counter[value] == 0:
                        del counter[value]

        while index < len(related):
            end = index + 1
            timestamp = related_timestamps[index]
            while end < len(related) and related_timestamps[end] == timestamp:
                end += 1

            five_minute_start = timestamp - timedelta(minutes=5)
            remove_expired(
                failure_events,
                five_minute_start,
                failure_users,
                lambda item: item.user,
                ignore_none=False,
            )
            remove_expired(
                lateral_events,
                five_minute_start,
                lateral_hosts,
                lambda item: item.host,
                ignore_none=False,
            )
            remove_expired(exploit_events, five_minute_start)
            one_minute_start = timestamp - timedelta(seconds=60)
            remove_expired(probe_events, one_minute_start, probe_keys, _recon_key)

            # Failure evidence must strictly precede a success, including when
            # multiple events share an identical timestamp.
            if event.event_type in {"auth_failure", "auth_success"}:
                for end_event in related[index:end]:
                    if end_event.event_type != "auth_success":
                        continue
                    if event.event_type == "auth_success" and end_event.id != event.id:
                        continue
                    if event.event_type == "auth_failure" and (
                        end_event.user != event.user or not (five_minute_start <= current_time < timestamp)
                    ):
                        continue
                    if event.event_type == "auth_success" and not (five_minute_start <= current_time == timestamp):
                        continue
                    if failure_users[end_event.user] >= threshold("success_after_failures"):
                        success_failure_ranges.setdefault(end_event.user, []).append((five_minute_start, timestamp))
                        success_endpoints.append(end_event)

            for item in related[index:end]:
                if item.event_type == "auth_failure":
                    failure_events.append((timestamp, item))
                    failure_users[item.user] += 1
                if item.event_type in {"auth_success", "remote_exec"}:
                    lateral_events.append((timestamp, item))
                    lateral_hosts[item.host] += 1
                if item.event_type == "exploitation_attempt":
                    exploit_events.append((timestamp, item))
                if _recon_probe(item):
                    probe_events.append((timestamp, item))
                    probe_keys[_recon_key(item)] += 1

            if timestamp >= current_time:
                contains_current = current_time >= five_minute_start
                contains_current_minute = current_time >= one_minute_start
                for end_event in related[index:end]:
                    if end_event.event_type not in CORRELATION_END_TYPES:
                        continue
                    if event.event_type == "auth_failure" and contains_current:
                        if len(failure_events) >= threshold("auth_failures"):
                            ranges["auth_failures"].append((five_minute_start, timestamp))
                        distinct_users = len(failure_users) - (None in failure_users) - ("" in failure_users)
                        if distinct_users >= threshold("password_spray"):
                            ranges["password_spray"].append((five_minute_start, timestamp))
                    if event.event_type == "network_connection" and current_probe and contains_current_minute:
                        if len(probe_keys) >= threshold("recon_burst"):
                            ranges["recon_burst"].append((one_minute_start, timestamp))
                    if event.event_type in {"auth_success", "remote_exec"} and contains_current:
                        if len(lateral_hosts) >= threshold("lateral_movement"):
                            ranges["lateral_movement"].append((five_minute_start, timestamp))
                    if event.event_type == "exploitation_attempt" and contains_current:
                        if len(exploit_events) >= threshold("exploit_burst"):
                            ranges["exploit_burst"].append((five_minute_start, timestamp))

            index = end

        if event.event_type == "auth_failure":
            for rule_id in ("auth_failures", "password_spray"):
                evidence = _events_in_ranges(
                    related,
                    related_timestamps,
                    ranges[rule_id],
                    lambda item: item.event_type == "auth_failure",
                )
                if evidence:
                    matches.append((rule_id, evidence))
        if event.event_type == "network_connection":
            evidence = _events_in_ranges(related, related_timestamps, ranges["recon_burst"], _recon_probe)
            if evidence:
                matches.append(("recon_burst", evidence))
        if event.event_type in {"auth_success", "remote_exec"}:
            evidence = _events_in_ranges(
                related,
                related_timestamps,
                ranges["lateral_movement"],
                lambda item: item.event_type in {"auth_success", "remote_exec"},
            )
            if evidence:
                matches.append(("lateral_movement", evidence))
        if event.event_type == "exploitation_attempt":
            evidence = _events_in_ranges(
                related,
                related_timestamps,
                ranges["exploit_burst"],
                lambda item: item.event_type == "exploitation_attempt",
            )
            if evidence:
                matches.append(("exploit_burst", evidence))
        if success_failure_ranges:
            success_evidence = {item.id for item in success_endpoints}
            for user, user_ranges in success_failure_ranges.items():
                success_evidence.update(
                    item.id
                    for item in _events_in_ranges(
                        related,
                        related_timestamps,
                        user_ranges,
                        lambda item, user=user: item.event_type == "auth_failure" and item.user == user,
                        include_end=False,
                    )
                )
            evidence = [item for item in related if item.id in success_evidence]
            if evidence:
                matches.append(("success_after_failures", evidence))
    if event.event_type == "data_transfer":
        volume = event.payload.get("bytes_sent") or 0
        if volume >= threshold("large_transfer"):
            matches.append(("large_transfer", [event]))
        prior = list(
            db.scalars(
                select(Event)
                .where(
                    Event.host == event.host,
                    Event.event_type == "data_transfer",
                    Event.simulation == event.simulation,
                    Event.timestamp < event.timestamp,
                    Event.timestamp >= aware(event.timestamp) - timedelta(days=7),
                )
                .order_by(Event.timestamp.desc())
                .limit(100)
            )
        )
        volumes = [e.payload.get("bytes_sent") or 0 for e in prior]
        if len(volumes) >= 10 and volume > max(10000000, mean(volumes) + 3 * pstdev(volumes)):
            matches.append(("transfer_anomaly", prior[:10] + [event]))

    unique = {}
    for rule_id, evidence in matches:
        if rule_id in configs and not configs[rule_id].enabled:
            continue
        # Do not let unrelated signals inside the window get attached to this event.
        if event.id not in {e.id for e in evidence}:
            continue
        unique.setdefault(rule_id, {})
        unique[rule_id].update({e.id: e for e in evidence})
    if unique:
        key_prefix = "lab:" if event.simulation else "live:"
        if "account_lateral_movement" in unique and event.user:
            key = key_prefix + f"user:{event.user}"
        else:
            key = key_prefix + (f"ip:{event.src_ip}" if event.src_ip else f"host:{event.host}")
        incident = db.scalar(
            select(Incident)
            .where(
                Incident.correlation_key == key,
                Incident.status != "resolved",
                Incident.updated_at >= now() - timedelta(minutes=15),
            )
            .order_by(Incident.updated_at.desc())
        )
        if not incident:
            first = BY_ID[next(iter(unique))]
            incident = Incident(
                correlation_key=key, title=first.title, severity=first.severity, simulation=event.simulation
            )
            db.add(incident)
            db.flush()
        approved = bool(exemptions_for(db, event))
        incident.automation_score, incident.automation_features = automation_score(related, approved)
        feature_details = "; ".join(feature["feature"] for feature in raw_automation_features)
        for rule_id, by_id in unique.items():
            rule = BY_ID[rule_id]
            alert = db.scalar(select(Alert).where(Alert.incident_id == incident.id, Alert.rule_id == rule_id))
            ids = list(by_id)[:100]
            explanation = rule.description
            if rule_id == "multi_stage_behavior":
                explanation += f" Correlated features: {feature_details}."
                if approved:
                    explanation += " Matches an approved automation window; validate benign intent."
                else:
                    explanation += " This pattern does not establish AI use or malicious intent."
            else:
                explanation += (
                    " Matches an approved automation window; validate benign intent."
                    if approved
                    else " Behavior signal; attribution and malicious intent are unconfirmed."
                )
            if rule_id == "multi_stage_behavior":
                confidence = 0.45 if approved else 0.70
            else:
                confidence = 0.65 if approved else 0.85
            if alert:
                alert.evidence_ids = list(dict.fromkeys(alert.evidence_ids + ids))[-100:]
                alert.explanation = explanation
                alert.confidence = confidence
            else:
                db.add(
                    Alert(
                        incident_id=incident.id,
                        rule_id=rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        confidence=confidence,
                        technique=rule.technique,
                        evidence_ids=ids,
                        explanation=explanation,
                    )
                )
                audit(
                    db,
                    "worker",
                    "detection.created",
                    {"incident_id": incident.id, "rule_id": rule_id, "evidence_ids": ids},
                )
            if SEVERITY[rule.severity] > SEVERITY[incident.severity]:
                incident.severity = rule.severity
            incident.updated_at = now()
        db.flush()
    event.processed = True
