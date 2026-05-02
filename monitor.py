from scapy.all import *
from datetime import datetime
from time import time
from colorama import Fore, init

init(autoreset=True)

LOG_FILE = "alerts.log"

# Trusted DNS servers
SAFE_DNS = ["8.8.8.8", "1.1.1.1"]

# Trusted domains (avoid false positives)
TRUSTED_DOMAINS = [
    "microsoft.com",
    "google.com",
    "amazon",
    "cloudapp.azure.com",
    "trafficmanager.net"
]

# Store request timestamps
request_log = {}

def log_alert(message):
    with open(LOG_FILE, "a") as file:
        file.write(f"[ALERT] {datetime.now()} | {message}\n")

def is_local_ip(ip):
    return ip.startswith("192.168.") or ip.startswith("127.") or ip.startswith("10.")

def is_trusted_domain(domain):
    return any(td in domain for td in TRUSTED_DOMAINS)

def process_packet(packet):
    if packet.haslayer(DNS) and packet.haslayer(IP):

        ip = packet[IP]
        dns = packet[DNS]

        # ----------------------------
        # 🚨 DNS Flood Detection (TIME-BASED)
        # ----------------------------
        if dns.qr == 0:
            src = ip.src

            # Ignore your own/local traffic
            if is_local_ip(src):
                return

            now = time()

            if src not in request_log:
                request_log[src] = []

            request_log[src].append(now)

            # Keep only last 10 seconds
            request_log[src] = [t for t in request_log[src] if now - t < 10]

            if len(request_log[src]) > 30:
                alert = f"🚨 Possible DNS flood from {src}"
                print(Fore.RED + alert)
                log_alert(alert)

        # ----------------------------
        # ⚠️ DNS Response Handling
        # ----------------------------
        if dns.qr == 1:

            source_ip = ip.src

            try:
                domain = dns.qd.qname.decode().strip(".")
            except:
                domain = "Unknown"

            # Ignore reverse DNS
            if "in-addr.arpa" in domain:
                return

            # Ignore trusted domains
            if is_trusted_domain(domain):
                return

            # Extract resolved IPs
            resolved_ips = []

            try:
                if dns.an:
                    for i in range(dns.ancount):
                        answer = dns.an[i]
                        ip_data = answer.rdata

                        if isinstance(ip_data, bytes):
                            ip_data = ip_data.decode()

                        resolved_ips.append(str(ip_data))
            except:
                pass

            # Print results
            if resolved_ips:
                for ip_addr in resolved_ips:
                    print(Fore.GREEN + f"{domain} → {ip_addr}")
            else:
                print(Fore.YELLOW + f"{domain} → N/A")

            # ----------------------------
            # 🚨 Suspicious Detection
            # ----------------------------

            # Ignore local DNS servers
            if is_local_ip(source_ip):
                return

            # Detect suspicious domain patterns
            if len(domain) > 50 or domain.count('.') > 5:
                alert = f"⚠️ Suspicious domain pattern: {domain}"
                print(Fore.RED + alert)
                log_alert(alert)

            # Detect unknown DNS servers
            elif source_ip not in SAFE_DNS:
                alert = f"⚠️ Unknown DNS server {source_ip} responded for {domain}"
                print(Fore.RED + alert)
                log_alert(alert)

print(Fore.CYAN + "🔍 DNS Monitoring Started... Press CTRL+C to stop")

sniff(filter="udp port 53", prn=process_packet, store=0)