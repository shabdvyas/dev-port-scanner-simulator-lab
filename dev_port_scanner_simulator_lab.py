"""Port scanner SIMULATOR: fictional hosts only, zero network calls.
Built for learning concepts safely - it never opens a socket."""
import random
from dataclasses import dataclass

WELL_KNOWN = {
    21: ("FTP", "file transfer, plaintext credentials"),
    22: ("SSH", "secure shell remote login"),
    23: ("Telnet", "insecure remote login - disable"),
    25: ("SMTP", "outgoing mail"),
    53: ("DNS", "name resolution"),
    80: ("HTTP", "web, unencrypted"),
    110: ("POP3", "mail retrieval, often plaintext"),
    143: ("IMAP", "mail access"),
    443: ("HTTPS", "encrypted web"),
    3306: ("MySQL", "database - should not be public"),
    3389: ("RDP", "Windows remote desktop"),
    5432: ("PostgreSQL", "database - should not be public"),
    6379: ("Redis", "cache - should not be public"),
    8080: ("HTTP-alt", "dev/proxy web server"),
    27017: ("MongoDB", "database - should not be public"),
}
RISKY = {21, 23, 110, 3306, 3389, 5432, 6379, 27017}

@dataclass
class SimulatedHost:
    name: str
    ip: str  # fictional documentation-range address
    open_ports: set
    filtered_ports: set
    def probe(self, port):
        """Simulated probe: instant, deterministic, no packets."""
        if port in self.open_ports: return "open"
        if port in self.filtered_ports: return "filtered"
        return "closed"

HOSTS = [
    SimulatedHost("web-server", "192.0.2.10", {22, 80, 443}, {3306}),
    SimulatedHost("old-office-pc", "192.0.2.25", {23, 80, 3389}, set()),
    SimulatedHost("db-server", "192.0.2.40", {22, 5432, 6379}, {80, 443}),
    SimulatedHost("hardened-api", "192.0.2.55", {443}, set(range(1, 1025)) - {443}),
    SimulatedHost("mail-server", "192.0.2.70", {25, 110, 143, 443}, {22}),
]

def scan(host, ports):
    return {port: host.probe(port) for port in ports}

def risk_score(host, results):
    score = 0; findings = []
    for port, state in results.items():
        if state != "open": continue
        service, note = WELL_KNOWN.get(port, ("unknown", "unrecognised service"))
        points = 25 if port in RISKY else 5
        score += points
        findings.append((port, service, note, points))
    return min(100, score), findings

def risk_label(score):
    if score >= 60: return "HIGH"
    if score >= 30: return "MEDIUM"
    if score > 0: return "LOW"
    return "MINIMAL"

def hardening_advice(findings):
    advice = []
    for port, service, note, _ in findings:
        if port in RISKY:
            advice.append(f"close or firewall {port}/{service} ({note})")
        if port == 80:
            advice.append("redirect 80/HTTP to 443/HTTPS")
    return advice or ["no risky services exposed - keep patching"]

def main():
    print("SIMULATED scan of fictional hosts (192.0.2.x = TEST-NET, no real traffic)\n")
    ports = sorted(WELL_KNOWN)
    for host in HOSTS:
        results = scan(host, ports)
        score, findings = risk_score(host, results)
        print(f"=== {host.name} ({host.ip}) risk={score}/100 {risk_label(score)} ===")
        for port in ports:
            state = results[port]
            if state != "closed":
                service, note = WELL_KNOWN[port]
                print(f"  {port:6}/tcp {state:9} {service:12} {note}")
        closed = sum(1 for s in results.values() if s == "closed")
        print(f"  ({closed} of {len(ports)} probed ports closed)")
        for tip in hardening_advice(findings):
            print(f"  advice: {tip}")
        print()
    print("=== state meanings ===")
    print("  open     - service accepted the (simulated) connection")
    print("  closed   - host replied, nothing listening")
    print("  filtered - firewall silently dropped the probe")
    print("\n=== seeded random fictional host ===")
    rng = random.Random(6)
    random_open = set(rng.sample(ports, 4))
    host = SimulatedHost("mystery-box", "192.0.2.99", random_open, {22})
    results = scan(host, ports)
    score, findings = risk_score(host, results)
    print(f"  open ports: {sorted(random_open)} risk={score} {risk_label(score)}")
    for tip in hardening_advice(findings): print(f"  advice: {tip}")
    print("\nlesson: only scan systems you own or have written permission to test")

if __name__ == "__main__":
    main()
