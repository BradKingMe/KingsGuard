"""Small, bounded parser for Windows Packet Monitor frames.

The parser accepts at most the configured packet prefix and returns normalized
metadata only. Callers must discard the input bytes after this function returns.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address, IPv6Address
from uuid import NAMESPACE_URL, uuid4, uuid5

MAX_PACKET_BYTES = 512
MAX_IPV6_EXTENSIONS = 8
MAX_DOMAIN_LENGTH = 253


@dataclass
class DecodedPacket:
    timestamp: datetime
    packet_length: int
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    transport: str | None = None
    events: list[dict] = field(default_factory=list)


def _domain(value):
    value = value.strip().rstrip(".").lower()
    if not 1 <= len(value) <= MAX_DOMAIN_LENGTH:
        return None
    labels = value.split(".")
    if any(
        not label
        or len(label) > 63
        or label.startswith("-")
        or label.endswith("-")
        or not all(char.isascii() and (char.isalnum() or char == "-") for char in label)
        for label in labels
    ):
        return None
    return value


def _dns_name(data, offset, end):
    if offset >= end or end > len(data):
        return None
    labels = []
    total = 0
    while offset < end:
        length = data[offset]
        offset += 1
        if length == 0:
            return _domain(".".join(labels)) if labels else None
        if length & 0xC0 or length > 63 or offset + length > end:
            return None
        label = data[offset : offset + length]
        if any(byte < 0x21 or byte > 0x7E for byte in label):
            return None
        labels.append(label.decode("ascii", errors="strict"))
        total += length + (1 if len(labels) > 1 else 0)
        if total > MAX_DOMAIN_LENGTH:
            return None
        offset += length
    return None


def _dns_query_name(data, start, end):
    if start + 12 > end:
        return None
    flags = int.from_bytes(data[start + 2 : start + 4], "big")
    questions = int.from_bytes(data[start + 4 : start + 6], "big")
    if flags & 0x8000 or not 1 <= questions <= 8:
        return None
    return _dns_name(data, start + 12, end)


def _tls_sni(data, start, end):
    # Parse only a complete, bounded TLS ClientHello extension list.
    if start + 9 > end or data[start] != 22:
        return None
    record_length = int.from_bytes(data[start + 3 : start + 5], "big")
    record_end = min(end, start + 5 + record_length)
    hello = start + 5
    if hello + 4 > record_end or data[hello] != 1:
        return None
    hello_length = int.from_bytes(data[hello + 1 : hello + 4], "big")
    cursor = hello + 4
    hello_end = min(record_end, cursor + hello_length)
    # Version + random + session id.
    if cursor + 34 > hello_end:
        return None
    cursor += 34
    if cursor >= hello_end:
        return None
    session_length = data[cursor]
    cursor += 1 + session_length
    if cursor + 2 > hello_end:
        return None
    cipher_length = int.from_bytes(data[cursor : cursor + 2], "big")
    cursor += 2 + cipher_length
    if cursor >= hello_end:
        return None
    compression_length = data[cursor]
    cursor += 1 + compression_length
    if cursor + 2 > hello_end:
        return None
    extensions_length = int.from_bytes(data[cursor : cursor + 2], "big")
    cursor += 2
    extensions_end = min(hello_end, cursor + extensions_length)
    while cursor + 4 <= extensions_end:
        extension_type = int.from_bytes(data[cursor : cursor + 2], "big")
        extension_length = int.from_bytes(data[cursor + 2 : cursor + 4], "big")
        extension_start = cursor + 4
        extension_end = extension_start + extension_length
        if extension_end > extensions_end:
            return None
        if extension_type == 0:
            if extension_start + 5 > extension_end:
                return None
            names_length = int.from_bytes(data[extension_start : extension_start + 2], "big")
            name_type = data[extension_start + 2]
            name_length = int.from_bytes(data[extension_start + 3 : extension_start + 5], "big")
            name_start = extension_start + 5
            if names_length < 3 + name_length or name_start + name_length > extension_end or name_type != 0:
                return None
            try:
                return _domain(data[name_start : name_start + name_length].decode("ascii", errors="strict"))
            except UnicodeDecodeError:
                return None
        cursor = extension_end
    return None


def _timestamp(value):
    try:
        result = datetime.fromtimestamp(float(value), timezone.utc)
    except (OverflowError, OSError, TypeError, ValueError):
        return None
    now = datetime.now(timezone.utc)
    if result > now + timedelta(minutes=5) or result < now - timedelta(days=30):
        return None
    return result


def _event(frame, asset_id, packet, event_type, operation, service, *, domain=None, mac=None):
    material = ":".join(
        str(value)
        for value in (
            asset_id,
            frame.packet_group_id,
            event_type,
            operation,
            packet.src_ip,
            packet.src_port,
            packet.dst_ip,
            packet.dst_port,
            domain,
        )
    )
    event_id = uuid5(NAMESPACE_URL, f"kingsguard-pktmon:{material}") if frame.packet_group_id else uuid4()
    event = {
        "id": str(event_id),
        "timestamp": packet.timestamp.isoformat(),
        "source": "network",
        "event_type": event_type,
        "host": asset_id,
        "operation": operation,
        "service": service,
        "bytes_observed": min(65535, max(0, int(packet.packet_length))),
    }
    for name, value in (
        ("src_ip", packet.src_ip),
        ("src_port", packet.src_port),
        ("dst_ip", packet.dst_ip),
        ("dst_port", packet.dst_port),
        ("domain", domain),
        ("mac_address", mac),
    ):
        if value is not None:
            event[name] = value
    return event


def _ip_packet(data, offset, end, timestamp, packet_length):
    if offset >= end:
        return None
    version = data[offset] >> 4
    if version == 4:
        if offset + 20 > end:
            return None
        header_length = (data[offset] & 0x0F) * 4
        if header_length < 20 or offset + header_length > end:
            return None
        total_length = int.from_bytes(data[offset + 2 : offset + 4], "big")
        if total_length < header_length:
            return None
        fragment = int.from_bytes(data[offset + 6 : offset + 8], "big") & 0x1FFF
        protocol = data[offset + 9]
        source = str(IPv4Address(data[offset + 12 : offset + 16]))
        destination = str(IPv4Address(data[offset + 16 : offset + 20]))
        transport_start = offset + header_length
        packet_end = min(end, offset + total_length)
        if fragment:
            return DecodedPacket(timestamp, packet_length, source, destination)
    elif version == 6:
        if offset + 40 > end:
            return None
        payload_length = int.from_bytes(data[offset + 4 : offset + 6], "big")
        protocol = data[offset + 6]
        source = str(IPv6Address(data[offset + 8 : offset + 24]))
        destination = str(IPv6Address(data[offset + 24 : offset + 40]))
        transport_start = offset + 40
        packet_end = min(end, transport_start + payload_length)
        extensions = 0
        while protocol in {0, 43, 44, 51, 60, 135}:
            extensions += 1
            if extensions > MAX_IPV6_EXTENSIONS or transport_start + 2 > packet_end:
                return DecodedPacket(timestamp, packet_length, source, destination)
            next_protocol = data[transport_start]
            if protocol == 44:
                if transport_start + 8 > packet_end:
                    return None
                fragment_offset = int.from_bytes(data[transport_start + 2 : transport_start + 4], "big") >> 3
                if fragment_offset:
                    return DecodedPacket(timestamp, packet_length, source, destination)
                extension_length = 8
            elif protocol == 51:
                extension_length = (data[transport_start + 1] + 2) * 4
            else:
                extension_length = (data[transport_start + 1] + 1) * 8
            if extension_length < 8 or transport_start + extension_length > packet_end:
                return None
            transport_start += extension_length
            protocol = next_protocol
    else:
        return None

    packet = DecodedPacket(timestamp, packet_length, source, destination)
    if protocol == 6:
        packet.transport = "tcp"
        if transport_start + 20 > packet_end:
            return packet
        source_port = int.from_bytes(data[transport_start : transport_start + 2], "big")
        destination_port = int.from_bytes(data[transport_start + 2 : transport_start + 4], "big")
        header_length = (data[transport_start + 12] >> 4) * 4
        if header_length < 20 or transport_start + header_length > packet_end:
            return None
        packet.src_port, packet.dst_port = source_port, destination_port
        flags = data[transport_start + 13]
        payload_start = transport_start + header_length
        if flags & 0x02 and not flags & 0x10:
            packet.events.append(_event_placeholder("network_connection", "tcp_syn", "tcp"))
        sni = _tls_sni(data, payload_start, packet_end)
        if sni:
            packet.events.append(_event_placeholder("network_connection", "tls_client_hello", "tls", sni))
    elif protocol == 17:
        packet.transport = "udp"
        if transport_start + 8 > packet_end:
            return packet
        source_port = int.from_bytes(data[transport_start : transport_start + 2], "big")
        destination_port = int.from_bytes(data[transport_start + 2 : transport_start + 4], "big")
        udp_length = int.from_bytes(data[transport_start + 4 : transport_start + 6], "big")
        if udp_length < 8:
            return None
        packet.src_port, packet.dst_port = source_port, destination_port
        udp_end = min(packet_end, transport_start + udp_length)
        dns_start = transport_start + 8
        if source_port == 53 or destination_port == 53:
            domain = _dns_query_name(data, dns_start, udp_end)
            if domain:
                packet.events.append(_event_placeholder("dns_query", "dns_query", "dns", domain))
        else:
            packet.events.append(_event_placeholder("network_connection", "udp_datagram", "udp"))
    elif protocol in {1, 58}:
        packet.transport = "icmp"
        if transport_start < packet_end:
            echo_request = (protocol == 1 and data[transport_start] == 8) or (
                protocol == 58 and data[transport_start] == 128
            )
            if echo_request:
                packet.events.append(_event_placeholder("network_connection", "icmp_echo", "icmp"))
    return packet


def _event_placeholder(event_type, operation, service, domain=None):
    return {"event_type": event_type, "operation": operation, "service": service, "domain": domain}


def _ethernet(data):
    if len(data) < 14:
        return None
    source_mac = ":".join(f"{value:02x}" for value in data[6:12])
    destination_mac = ":".join(f"{value:02x}" for value in data[0:6])
    ether_type = int.from_bytes(data[12:14], "big")
    offset = 14
    while ether_type in {0x8100, 0x88A8, 0x9100}:
        if offset + 4 > len(data):
            return None
        ether_type = int.from_bytes(data[offset + 2 : offset + 4], "big")
        offset += 4
    return offset, ether_type, source_mac, destination_mac


def _wifi(data):
    if len(data) < 24:
        return None
    frame_control = int.from_bytes(data[0:2], "little")
    if (frame_control >> 2) & 0x3 != 2:
        return None
    subtype = (frame_control >> 4) & 0xF
    offset = 24
    if frame_control & 0x0300 == 0x0300:
        offset += 6
    if subtype & 0x8:
        offset += 2
    if frame_control & 0x8000 and subtype & 0x8:
        offset += 4
    if offset + 8 > len(data) or data[offset : offset + 3] != b"\xaa\xaa\x03":
        return None
    ether_type = int.from_bytes(data[offset + 6 : offset + 8], "big")
    return offset + 8, ether_type, None, None


def decode_frame(frame, asset_id):
    """Decode bounded packet bytes into a summary and normalized event metadata."""
    if not asset_id or not isinstance(frame.data, bytes) or not frame.data:
        return None
    data = frame.data[:MAX_PACKET_BYTES]
    timestamp = _timestamp(frame.timestamp_unix)
    if timestamp is None:
        return None
    packet_length = min(65535, max(0, int(frame.packet_length)))
    packet_type = int(frame.packet_type)
    link = _ethernet(data) if packet_type == 1 else _wifi(data) if packet_type == 2 else None
    source_mac = destination_mac = None
    if link:
        offset, ether_type, source_mac, destination_mac = link
    elif packet_type == 7:
        offset, ether_type = 0, 0x0806
    elif packet_type == 3:
        offset, ether_type = 0, 0x0800 if data[0] >> 4 == 4 else 0x86DD if data[0] >> 4 == 6 else 0
    else:
        return None

    if ether_type in {0x0800, 0x86DD}:
        packet = _ip_packet(data, offset, len(data), timestamp, packet_length)
    elif ether_type == 0x0806:
        if offset + 28 > len(data):
            return None
        htype = int.from_bytes(data[offset : offset + 2], "big")
        ptype = int.from_bytes(data[offset + 2 : offset + 4], "big")
        hlen, plen = data[offset + 4], data[offset + 5]
        opcode = int.from_bytes(data[offset + 6 : offset + 8], "big")
        if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4 or opcode != 2:
            return None
        arp_mac = ":".join(f"{value:02x}" for value in data[offset + 8 : offset + 14])
        source = str(IPv4Address(data[offset + 14 : offset + 18]))
        destination = str(IPv4Address(data[offset + 24 : offset + 28]))
        packet = DecodedPacket(timestamp, packet_length, source, destination)
        packet.events.append(_event_placeholder("network_connection", "arp_reply", "arp"))
        source_mac = arp_mac
    else:
        return None

    if packet is None:
        return None
    events = []
    for item in packet.events:
        domain = item.get("domain")
        event = _event(
            frame,
            asset_id,
            packet,
            item["event_type"],
            item["operation"],
            item["service"],
            domain=domain,
            mac=source_mac if item["operation"] == "arp_reply" else None,
        )
        if item["event_type"] == "dns_query":
            # Domain is normalized as metadata; no DNS payload is retained.
            event["domain"] = domain
        events.append(event)
    packet.events = events
    return packet


def decode_packet(frame, asset_id):
    """Convenience API returning only normalized events, never packet bytes."""
    packet = decode_frame(frame, asset_id)
    return packet.events if packet else []
