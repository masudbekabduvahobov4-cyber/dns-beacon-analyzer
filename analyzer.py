import sys
from collections import Counter
from pathlib import Path


def analyze_dns_log(path: Path) -> None:
    counts: Counter[tuple[str, str]] = Counter()
    long_domains: list[tuple[str, str]] = []

    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.strip().split()
        if len(parts) < 2:
            continue
        ip, domain = parts[0], parts[1].lower()
        counts[(ip, domain)] += 1
        labels = domain.split(".")
        if labels and len(labels[0]) >= 24:
            long_domains.append((ip, domain))

    print("=== Repeated Queries ===")
    for (ip, domain), n in counts.most_common():
        if n >= 3:
            print(f"{n}x  {ip}  {domain}")

    print("\n=== Long Subdomain Labels (>=24 chars) ===")
    for ip, domain in long_domains:
        print(f"{ip}  {domain}")


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("samples/dns_queries.log")
    analyze_dns_log(target)
