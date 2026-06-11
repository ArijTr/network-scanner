import argparse
from datetime import datetime
from scanner.port_scanner import scan_range
from scanner.vuln_checker import get_cves
from reporter.html_report import generate_report


def calculate_risk(open_ports, cves):
    score = len(open_ports) * 2
    for cve in cves:
        try:
            score += float(cve["score"])
        except (ValueError, TypeError):
            pass
    if score < 10:
        return round(score, 1), "Low"
    elif score < 25:
        return round(score, 1), "Medium"
    elif score < 40:
        return round(score, 1), "High"
    else:
        return round(score, 1), "Critical"


def build_recommendations(open_ports):
    recos = []
    port_numbers = [p["port"] for p in open_ports]
    rules = {
        21:   ("⚠️",  "FTP ouvert. Préférez SFTP ou FTPS."),
        23:   ("🚨",  "Telnet ouvert. Remplacez par SSH."),
        80:   ("🔒",  "HTTP ouvert. Redirigez vers HTTPS."),
        3389: ("⚠️",  "RDP exposé. Limitez l'accès par VPN."),
        3306: ("🚨",  "MySQL accessible publiquement. À bloquer."),
        22:   ("ℹ️",  "SSH ouvert. Utilisez des clés SSH."),
        443:  ("✅",  "HTTPS ouvert. Vérifiez la config TLS."),
    }
    for port, (icon, text) in rules.items():
        if port in port_numbers:
            recos.append({"icon": icon, "text": text})
    return recos


def main():
    parser = argparse.ArgumentParser(description="Scanner de vulnérabilités réseau")
    parser.add_argument("--target",  required=True)
    parser.add_argument("--ports",   default="1-1024")
    parser.add_argument("--timeout", type=float, default=1.0)
    parser.add_argument("--output",  default="report.html")
    args = parser.parse_args()

    # Parsing des ports
    if "-" in args.ports:
        start, end = args.ports.split("-")
        ports = range(int(start), int(end) + 1)
    else:
        ports = [int(p) for p in args.ports.split(",")]

    # Scan
    print(f"\n🔍 Scan de {args.target} sur les ports {args.ports}...")
    results = scan_range(args.target, ports, args.timeout)
    open_ports = [r for r in results if r["state"] == "open"]
    print(f"   → {len(open_ports)} port(s) ouvert(s) trouvé(s)")

    # CVE
    all_cves = []
    for port_info in open_ports:
        service = port_info.get("service") or port_info.get("banner", "")
        if service:
            print(f"   🔎 Recherche CVE pour : {service[:40]}...")
            cves = get_cves(service)
            all_cves.extend(cves)
    print(f"   → {len(all_cves)} CVE(s) trouvée(s)")

    # Risque
    risk_score, risk_level = calculate_risk(open_ports, all_cves)
    recommendations = build_recommendations(open_ports)

    # Données pour le rapport
    scan_data = {
        "target":          args.target,
        "date":            datetime.now().strftime("%d/%m/%Y à %H:%M"),
        "port_range":      args.ports,
        "open_ports":      open_ports,
        "cves":            all_cves,
        "risk_score":      risk_score,
        "risk_level":      risk_level,
        "os":              None,
        "recommendations": recommendations,
    }

    # Rapport
    generate_report(scan_data, output=args.output)
    print(f"\n✅ Rapport généré : {args.output}")
    print(f"   Niveau de risque : {risk_level} ({risk_score})")
    print(f"   Ouvre avec : firefox ~/network_scanner/{args.output}\n")


if __name__ == "__main__":
    main()
