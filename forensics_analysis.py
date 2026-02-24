import pyshark
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from collections import Counter

# Путь к дампу
PCAP_FILE = "dns_isp_hijack.pcapng"

print("[+] Загрузка дампа...")

capture = pyshark.FileCapture(PCAP_FILE)

dns_queries = []
ip_addresses = []

for packet in capture:
    try:
        # DNS-запросы
        if 'DNS' in packet:
            if hasattr(packet.dns, 'qry_name'):
                dns_queries.append(packet.dns.qry_name)

        # IP-адреса
        if 'IP' in packet:
            ip_addresses.append(packet.ip.src)
            ip_addresses.append(packet.ip.dst)

    except AttributeError:
        continue

capture.close()

print(f"[+] Найдено DNS-запросов: {len(dns_queries)}")
print(f"[+] Найдено IP-адресов: {len(ip_addresses)}")

# Подсчёт
dns_counter = Counter(dns_queries)
ip_counter = Counter(ip_addresses)

# Сохраняем в CSV
pd.DataFrame(dns_counter.items(), columns=["Domain", "Count"]).to_csv("dns_results.csv", index=False)
pd.DataFrame(ip_counter.items(), columns=["IP", "Count"]).to_csv("ip_results.csv", index=False)

print("[+] CSV-файлы сохранены")

# Визуализация топ-10 DNS
top_dns = dns_counter.most_common(10)

if top_dns:
    domains, counts = zip(*top_dns)

    plt.figure()
    sns.barplot(x=list(counts), y=list(domains))
    plt.title("Top 10 DNS Queries")
    plt.xlabel("Count")
    plt.ylabel("Domain")
    plt.tight_layout()
    plt.savefig("dns_plot.png")
    plt.show()

print("[+] Анализ завершён")