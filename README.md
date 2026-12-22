<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/incidentdossier-logo-title-dark.svg">
    <img src="assets/logo/incidentdossier-logo-title-light.svg" alt="Incident Dossier" width="480">
  </picture>
</h1>

Evidence-led DFIR and SOC case studies developed from hands-on investigations in controlled lab environments. These are educational simulations, not production incidents.

Each report separates observed evidence from analyst assessment and documents scope, investigative reasoning, technical findings, confidence, impact, response actions, and remaining limitations.

## Featured Investigations

| Case | Why it is featured | Skills demonstrated |
|---|---|---|
| [Jinkies](htb-incidents/jinkies/) | Reconstructs a Windows workstation compromise and likely intellectual-property theft across multiple artifact sources | KAPE triage, Registry, `$MFT`, Windows events, Sysmon, browser history, credential analysis |
| [Recollection](htb-incidents/recollection/) | Uses volatile evidence to reconstruct malicious PowerShell activity, malware execution, and an attempted file transfer | Volatility, process relationships, console history, clipboard analysis, memory forensics |
| [Unit42](htb-incidents/unit42/) | Follows a masqueraded download through execution, MSI staging, timestomping, and cleanup | Sysmon analysis, process chains, network telemetry, ATT&CK mapping, detection opportunities |
| [PhantomRing](htb-incidents/phantom-ring/) | Profiles a Linux implant while carefully separating embedded capability from observed execution | ELF static analysis, `io_uring`, anti-eBPF behavior, C2 and detection engineering |

## Investigation Collection

| Case | Domain | Focus |
|---|---|---|
| [Brutus](htb-incidents/brutus/) | DFIR · Log Analysis | Linux authentication and persistence |
| [Campfire-1](htb-incidents/campfire-1/) | SOC · Log Analysis | Windows event logs, Prefetch, and Kerberoasting |
| [Jinkies](htb-incidents/jinkies/) | DFIR · Incident Response | Windows endpoint compromise and data theft |
| [LogJammer](htb-incidents/logjammer/) | SOC · Threat Detection | Windows logs, persistence, and defense evasion |
| [PhantomRing](htb-incidents/phantom-ring/) | Threat Analysis · Malware | Static analysis of a Linux implant |
| [Recollection](htb-incidents/recollection/) | DFIR · Memory Forensics | Windows memory analysis and malicious PowerShell |
| [ReliableThreat](htb-incidents/reliable-threat/) | DFIR · Threat Analysis | Windows memory, disk artifacts, and persistence |
| [RogueOne](htb-incidents/rogue-one/) | DFIR · Memory Forensics | Malicious process and C2 investigation |
| [Tracer](htb-incidents/tracer/) | DFIR · Log Analysis | Windows artifacts, PsExec, and lateral movement |
| [Trojan](htb-incidents/trojan/) | DFIR · Malware | Memory, disk, and network forensics |
| [Unit42](htb-incidents/unit42/) | SOC · Threat Detection | Sysmon analysis and malicious execution |

## Reporting Standard

The investigations use a consistent professional structure:

1. Define the scope, available artifacts, time standard, and evidence limitations.
2. Distinguish facts observed in the evidence from hypotheses and external enrichment.
3. Reconstruct the incident narrative and normalized UTC timeline.
4. Record indicators, affected assets, confidence, impact, and ATT&CK mappings where supported.
5. Recommend containment, eradication, recovery, and detection improvements.
6. Link material findings back to their supporting artifacts.

New investigations should use the [full investigation template](templates/investigation-report.md). Short-form alert decisions will be added under [SOC triage](soc-triage/) using the [SOC triage template](templates/soc-triage.md).

## Evidence and Scenario Disclosure

- The current cases are based on Hack The Box Sherlocks and other controlled lab material.
- Report text, analysis, timelines, and conclusions are the portfolio work presented here.
- Source-provided artifacts, screenshots, walkthrough material, and product names remain third-party material and are identified when used.
- An external reputation result or walkthrough statement is treated as enrichment, not as independent host evidence.
- A capability, attempted action, or suspicious indicator is not described as successful impact unless the available evidence supports that conclusion.

> **Spoiler notice:** The reports contain findings and solutions for their respective simulated scenarios, including Hack The Box Sherlocks.
