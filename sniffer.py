from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw

def process_packet(packet):
    print("\n=== Packet Captured ===")

    if packet.haslayer(IP):
        ip_layer = packet[IP]
        print(f"Source IP      : {ip_layer.src}")
        print(f"Destination IP : {ip_layer.dst}")
        print(f"Protocol       : {ip_layer.proto}")

    if packet.haslayer(TCP):
        print("Protocol Type  : TCP")
    elif packet.haslayer(UDP):
        print("Protocol Type  : UDP")
    elif packet.haslayer(ICMP):
        print("Protocol Type  : ICMP")

    if packet.haslayer(Raw):
        print(f"Payload        : {packet[Raw].load[:50]}")

print("Starting packet capture...")
sniff(prn=process_packet, count=10)