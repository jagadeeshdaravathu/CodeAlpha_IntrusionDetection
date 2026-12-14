from collections import defaultdict
from datetime import datetime
from scapy.all import sniff, IP, TCP

SYN_THRESHOLD = 20
PORT_SCAN_THRESHOLD = 15
TIME_WINDOW = 10

connection_attempts = defaultdict(list)
syn_attempts = defaultdict(list)

alerts = []
packet_count = 0


def generate_alert(alert_type, source_ip, details):
    alert = {
        "time": datetime.now().strftime("%H:%M:%S"),
        "type": alert_type,
        "source": source_ip,
        "details": details
    }

    alerts.append(alert)
    print("\n[INTRUSION ALERT]", alert)


def analyze_packet(packet):
    global packet_count

    packet_count += 1

    if IP not in packet:
        return

    source_ip = packet[IP].src
    current_time = datetime.now()

    if TCP in packet:
        destination_port = packet[TCP].dport

        if packet[TCP].flags & 0x02:
            syn_attempts[source_ip].append(current_time)

            syn_attempts[source_ip] = [
                t for t in syn_attempts[source_ip]
                if (current_time - t).total_seconds() <= TIME_WINDOW
            ]

            if len(syn_attempts[source_ip]) >= SYN_THRESHOLD:
                generate_alert(
                    "Possible SYN Flood",
                    source_ip,
                    f"{len(syn_attempts[source_ip])} SYN packets detected"
                )
                syn_attempts[source_ip].clear()

        connection_attempts[source_ip].append(
            (current_time, destination_port)
        )

        connection_attempts[source_ip] = [
            item for item in connection_attempts[source_ip]
            if (current_time - item[0]).total_seconds() <= TIME_WINDOW
        ]

        unique_ports = {
            item[1] for item in connection_attempts[source_ip]
        }

        if len(unique_ports) >= PORT_SCAN_THRESHOLD:
            generate_alert(
                "Possible Port Scan",
                source_ip,
                f"{len(unique_ports)} different destination ports contacted"
            )
            connection_attempts[source_ip].clear()


def start_detection(interface=None):
    print("[*] Network Intrusion Detection Started")
    print("[*] Press CTRL+C to stop")

    try:
        sniff(
            iface=interface,
            prn=analyze_packet,
            store=False
        )

    except PermissionError:
        print("[!] Permission denied. Run as Administrator.")

    except Exception as error:
        print(f"[!] Capture error: {error}")
    print("[*] Network Intrusion Detection Started")
    print("[*] Press CTRL+C to stop")

    try:
        sniff(
            iface=interface,
            prn=analyze_packet,
            store=False
        )
    except PermissionError:
        print("[!] Permission denied. Run as Administrator.")
    except Exception as error:
        print(f"[!] Capture error: {error}")


if __name__ == "__main__":
    start_detection()
