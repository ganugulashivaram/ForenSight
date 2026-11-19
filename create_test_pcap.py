
from scapy.all import (
    Ether,
    IP,
    TCP,
    UDP,
    DNS,
    DNSQR,
    Raw,
    wrpcap
)

from pathlib import Path


OUTPUT_FILE = Path("synthetic_network_test.pcap")

packets = [
    # TCP connection
    Ether() / IP(src="192.0.2.10", dst="198.51.100.20") /
    TCP(sport=51514, dport=80, flags="S"),

    # HTTP-like request payload
    Ether() / IP(src="192.0.2.10", dst="198.51.100.20") /
    TCP(sport=51514, dport=80, flags="PA") /
    Raw(load=b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"),

    # UDP traffic
    Ether() / IP(src="192.0.2.10", dst="198.51.100.30") /
    UDP(sport=53000, dport=5000),

    # DNS query
    Ether() / IP(src="192.0.2.10", dst="198.51.100.53") /
    UDP(sport=53001, dport=53) /
    DNS(rd=1, qd=DNSQR(qname="example.test")),

    # Test traffic to a commonly investigated port
    Ether() / IP(src="192.0.2.10", dst="198.51.100.40") /
    TCP(sport=51515, dport=4444, flags="S"),

    # Another TCP connection
    Ether() / IP(src="192.0.2.20", dst="198.51.100.20") /
    TCP(sport=51516, dport=443, flags="S"),
]

wrpcap(str(OUTPUT_FILE), packets)

print("Synthetic PCAP created successfully.")
print("File:", OUTPUT_FILE.resolve())
print("Packet count:", len(packets))
print("File size:", OUTPUT_FILE.stat().st_size, "bytes")
