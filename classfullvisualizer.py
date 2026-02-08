import random
import csv
import pandas as pd
import matplotlib.pyplot as plt
import networkx as nx
import ipaddress

CSV_FILE = "ips.csv"


# -------------------------------------------------
# 1️⃣ Generate random IPv4 addresses
# -------------------------------------------------
def generate_random_ips(n=20):
    ips = []
    for _ in range(n):
        ip = ".".join(str(random.randint(1, 254)) for _ in range(4))
        ips.append(ip)
    return ips


def save_to_csv(ips):
    with open(CSV_FILE, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["IP"])
        for ip in ips:
            writer.writerow([ip])


# -------------------------------------------------
# 2️⃣ Detect class + calculations
# -------------------------------------------------
def detect_class(first_octet):
    if 1 <= first_octet <= 126:
        return "A", 8
    elif 128 <= first_octet <= 191:
        return "B", 16
    elif 192 <= first_octet <= 223:
        return "C", 24
    elif 224 <= first_octet <= 239:
        return "D", 4
    else:
        return "E", 4


def default_mask(prefix):
    return str(ipaddress.IPv4Network("0.0.0.0/" + str(prefix)).netmask)


def block_size(prefix):
    host_bits = 32 - prefix
    return 2 ** host_bits


def calculate(ip):
    first_octet = int(ip.split(".")[0])

    cls, prefix = detect_class(first_octet)

    if cls in ["D", "E"]:
        return [ip, cls, "-", "-", "-", "-", "-"]

    network = ipaddress.IPv4Network(ip + f"/{prefix}", strict=False)

    mask = default_mask(prefix)
    size = block_size(prefix)

    return [
        ip,
        cls,
        mask,
        size,
        str(network.network_address),
        str(network.broadcast_address),
        size - 2
    ]


# -------------------------------------------------
# 3️⃣ Parse CSV + process
# -------------------------------------------------
def analyze_ips():
    df = pd.read_csv(CSV_FILE)

    rows = []

    for ip in df["IP"]:
        rows.append(calculate(ip))

    result = pd.DataFrame(rows, columns=[
        "IP", "Class", "Mask", "Block Size",
        "Network ID", "Broadcast", "Usable Hosts"
    ])

    return result


# -------------------------------------------------
# 4️⃣ Visualization
# -------------------------------------------------
def plot_bar_chart(df):
    counts = df["Class"].value_counts()

    plt.figure(figsize=(6, 4))
    counts.plot(kind="bar")
    plt.title("IP Count per Class")
    plt.xlabel("Class")
    plt.ylabel("Number of IPs")
    plt.show()


def plot_tree(df):
    G = nx.Graph()

    for cls in df["Class"].unique():
        G.add_node(cls)

    for _, row in df.iterrows():
        G.add_edge(row["Class"], row["IP"])

    plt.figure(figsize=(8, 6))
    pos = nx.spring_layout(G)
    nx.draw(G, pos, with_labels=True, node_size=1200, font_size=8)
    plt.title("Class → IP Tree Visualization")
    plt.show()


# -------------------------------------------------
# 5️⃣ MAIN
# -------------------------------------------------
def main():
    print("Generating random IPs...")
    ips = generate_random_ips(20)
    save_to_csv(ips)

    print("Analyzing...")
    result_df = analyze_ips()

    print("\n===== Results =====\n")
    print(result_df)

    plot_bar_chart(result_df)
    plot_tree(result_df)


if __name__ == "__main__":
    main()
