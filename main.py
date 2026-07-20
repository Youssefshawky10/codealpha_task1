from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP

packet_count = 0


def process_packet(packet):
    global packet_count
    packet_count += 1

    print("=" * 60)
    print(f"Packet Number : {packet_count}")

    if packet.haslayer(IP):
        ip_layer = packet[IP]

        print(f"Source IP     : {ip_layer.src}")
        print(f"Destination IP: {ip_layer.dst}")

        if packet.haslayer(TCP):
            tcp = packet[TCP]

            print("Protocol      : TCP")
            print(f"Source Port   : {tcp.sport}")
            print(f"Destination   : {tcp.dport}")

        elif packet.haslayer(UDP):
            udp = packet[UDP]

            print("Protocol      : UDP")
            print(f"Source Port   : {udp.sport}")
            print(f"Destination   : {udp.dport}")

        elif packet.haslayer(ICMP):
            print("Protocol      : ICMP")

        else:
            print("Protocol      : Other")

        print(f"Packet Length : {len(packet)} Bytes")

        payload = bytes(packet.payload)

        if payload:
            print("Payload (First 32 Bytes)")
            print(payload[:32])

    print("=" * 60)


print("Starting Network Sniffer...")
print("Press CTRL + C to Stop.\n")

sniff(prn=process_packet, store=False)