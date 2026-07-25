# Firewall Rule Simulator — SOC Dashboard

**Developed by:** Rishitha S  
**Version:** 2.0 
**Tech Stack:** Java, HTML, CSS, JavaScript  

---

## What This Project Does

Built a Java-based Security Operations Center (SOC) dashboard that simulates enterprise firewall rule enforcement with real-time threat detection and DLP scanning.

Key features:
- Priority-based allow/deny rule engine with two-pass IP matching logic
- 22 enterprise-grade firewall rules including malicious IP blocking
- DLP scanner detecting credit cards, SSNs, passwords and API keys in network payloads using regex pattern matching
- Real-time threat intelligence feed with severity classification (critical/warning/info)
- Live traffic visualization and complete activity audit log
- REST API backend (Java HTTP server) + dark-themed SOC dashboard frontend
- 10 JUnit tests covering edge cases — all passing

---

## Features

- Firewall Rule Engine — priority-ordered allow/deny rules by IP, port, protocol
- Packet Simulator — test any packet against the active ruleset instantly
- Threat Detection — auto-flags known malicious IPs, dangerous ports, brute force
- DLP Scanner — detects credit cards, SSNs, passwords, API keys in payloads
- Live Traffic Chart — visualizes packet verdicts in real time
- Activity Log — complete audit trail of all events

---

## Project Structure

FirewallSimulator/
├── src/com/firewall/
│   ├── Rule.java              # Firewall rule model (IP, port, protocol, priority)
│   ├── RuleSet.java           # Rule storage with priority sorting + duplicate check
│   ├── PacketSimulator.java   # Packet evaluation engine
│   ├── FirewallServer.java    # Java HTTP server — REST API on port 8080
│   ├── FirewallTest.java      # JUnit tests — 10 scenarios, all passing
│   └── Main.java              # CLI interface
├── dashboard.html             # SOC Dashboard frontend
├── lib/                       # JUnit library
└── README.md

---

## How to Run

Step 1 — Start the Java server:
cd src
java -cp . com.firewall.FirewallServer

Step 2 — Open the dashboard:
Double-click dashboard.html in File Explorer

Step 3 — Try it:
- Packet Simulator — click any Quick Attack button
- DLP Scanner — paste text with a credit card number
- Threat Intel — see threats with severity levels

---

## Default Enterprise Rules (22 rules)

Priority 1-3   — Known malicious IPs (TOR, scanners)     — DENY
Priority 4-6   — Management (SSH, RDP, SNMP)             — ALLOW
Priority 7-9   — Web traffic (HTTP, HTTPS)               — ALLOW
Priority 10-12 — DNS and Email                           — ALLOW
Priority 13-16 — Database (internal only)                — ALLOW/DENY
Priority 17-21 — Dangerous ports (Telnet, FTP, SMB)      — DENY
Priority 99    — Catch-all                               — DENY

---

## Key Design Decisions

- Specific IP rules evaluated before wildcards — ensures malicious IPs are
  blocked even when a wildcard ALLOW rule exists for the same port
- Default DENY — any unmatched packet is blocked (security best practice)
- Priority ordering — lower number = higher priority, mirrors real firewall behaviour
- Two-pass matching — first pass checks specific IPs, second pass checks wildcards

---

## Testing

10 JUnit tests covering:
- Basic allow and deny
- Priority conflict resolution
- Overlapping IP ranges
- Duplicate rule prevention
- Unknown protocol handling
- Empty ruleset behaviour
- Wildcard port and IP matching
- Catch-all deny

Run tests:
java -jar lib/junit-platform-console-standalone-1.9.3.jar
  --class-path out --select-class com.firewall.FirewallTest

---

## Connection to Real-World Security

This Project              Skyhigh SSE
Firewall rule engine  ->  Cloud Firewall
DLP payload scanner   ->  Data Loss Prevention
Threat IP blocking    ->  Threat Protection
Priority-based policy ->  Unified Policy Engine
Default deny          ->  Zero Trust principle

---

## How This Helps Companies

Traditional firewalls only protect the network perimeter. This SOC dashboard
demonstrates data-aware security — protecting based on WHAT the traffic contains
(DLP) and WHO is sending it (threat intelligence), not just WHERE it is going.

This is exactly the problem Skyhigh Security solves at enterprise scale.
