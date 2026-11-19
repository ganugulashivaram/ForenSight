
from collections import Counter
from pathlib import Path
from scapy.all import (
    PcapReader,
    IP,
    IPv6,
    TCP,
    UDP,
    DNS,
    DNSQR
)


SUPPORTED_EXTENSIONS = {".pcap", ".pcapng"}

SUSPICIOUS_PORTS = {
    21: "FTP",
    23: "Telnet",
    135: "MS-RPC",
    139: "NetBIOS",
    445: "SMB",
    4444: "Common reverse-shell port",
    5555: "Common Android/debug or alternate service port",
    3389: "RDP"
}


def analyze_pcap(file_path, max_packets=200000):
    """
    Analyze a PCAP/PCAPNG file without modifying the original evidence.

    Returns packet statistics, IP addresses, DNS queries and
    preliminary traffic indicators.
    """

    path = Path(file_path)

    if not path.exists() or not path.is_file():
        return {
            "success": False,
            "error": "Packet capture file does not exist."
        }

    if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        return {
            "success": False,
            "error": "Only PCAP and PCAPNG files are supported."
        }

    if type(max_packets) is not int or not 1 <= max_packets <= 1000000:
        return {
            "success": False,
            "error": "max_packets must be between 1 and 1000000."
        }

    total_packets = 0
    ipv4_packets = 0
    ipv6_packets = 0
    tcp_packets = 0
    udp_packets = 0
    dns_packets = 0

    protocol_counts = Counter()
    source_ips = Counter()
    destination_ips = Counter()
    destination_ports = Counter()
    connections = Counter()
    dns_queries = Counter()

    findings = []
    scanned_source_ports = {}

    try:
        with PcapReader(str(path)) as packets:
            for packet in packets:
                if total_packets >= max_packets:
                    break

                total_packets += 1

                source_ip = None
                destination_ip = None

                if IP in packet:
                    ipv4_packets += 1
                    source_ip = packet[IP].src
                    destination_ip = packet[IP].dst

                elif IPv6 in packet:
                    ipv6_packets += 1
                    source_ip = packet[IPv6].src
                    destination_ip = packet[IPv6].dst

                if source_ip:
                    source_ips[source_ip] += 1

                if destination_ip:
                    destination_ips[destination_ip] += 1

                if TCP in packet:
                    tcp_packets += 1
                    protocol_counts["TCP"] += 1

                    tcp = packet[TCP]
                    destination_ports[str(tcp.dport)] += 1

                    if source_ip and destination_ip:
                        connections[
                            (
                                source_ip,
                                destination_ip,
                                tcp.sport,
                                tcp.dport,
                                "TCP"
                            )
                        ] += 1

                        scanned_source_ports.setdefault(
                            source_ip, set()
                        ).add(tcp.dport)

                    if tcp.dport in SUSPICIOUS_PORTS:
                        findings.append({
                            "type": "SUSPICIOUS_DESTINATION_PORT",
                            "severity": "MEDIUM",
                            "source_ip": source_ip,
                            "destination_ip": destination_ip,
                            "port": tcp.dport,
                            "service": SUSPICIOUS_PORTS[tcp.dport],
                            "description": (
                                "Traffic observed to a commonly "
                                "sensitive or abused service port."
                            )
                        })

                elif UDP in packet:
                    udp_packets += 1
                    protocol_counts["UDP"] += 1

                    udp = packet[UDP]
                    destination_ports[str(udp.dport)] += 1

                    if source_ip and destination_ip:
                        connections[
                            (
                                source_ip,
                                destination_ip,
                                udp.sport,
                                udp.dport,
                                "UDP"
                            )
                        ] += 1

                elif IP in packet or IPv6 in packet:
                    protocol_counts["OTHER_IP"] += 1

                else:
                    protocol_counts["OTHER"] += 1

                if DNS in packet:
                    dns_packets += 1

                    if DNSQR in packet:
                        query = packet[DNSQR].qname

                        if isinstance(query, bytes):
                            query = query.decode(
                                "utf-8", errors="replace"
                            )

                        dns_queries[query.rstrip(".")] += 1

    except Exception as error:
        return {
            "success": False,
            "error": f"Packet analysis failed: {error}"
        }

    # Preliminary port-scan heuristic:
    # one source contacting many different TCP destination ports.
    for source_ip, ports in scanned_source_ports.items():
        if len(ports) >= 20:
            findings.append({
                "type": "POSSIBLE_PORT_SCAN",
                "severity": "MEDIUM",
                "source_ip": source_ip,
                "destination_ip": None,
                "port_count": len(ports),
                "description": (
                    "One source contacted at least 20 distinct "
                    "TCP destination ports."
                )
            })

    return {
        "success": True,
        "total_packets": total_packets,
        "ipv4_packets": ipv4_packets,
        "ipv6_packets": ipv6_packets,
        "tcp_packets": tcp_packets,
        "udp_packets": udp_packets,
        "dns_packets": dns_packets,
        "source_ips": dict(source_ips.most_common(100)),
        "destination_ips": dict(destination_ips.most_common(100)),
        "protocol_counts": dict(protocol_counts),
        "destination_ports": dict(destination_ports.most_common(100)),
        "connections": [
            {
                "source_ip": connection[0],
                "destination_ip": connection[1],
                "source_port": connection[2],
                "destination_port": connection[3],
                "protocol": connection[4],
                "packet_count": count
            }
            for connection, count in connections.most_common(500)
        ],
        "dns_queries": dict(dns_queries.most_common(100)),
        "findings": findings[:500],
        "truncated": total_packets >= max_packets
    }
