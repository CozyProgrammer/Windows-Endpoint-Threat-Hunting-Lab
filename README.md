@Author: Muhammad Hassan Javed
Time: November 21,2026 

# Windows Endpoint Threat Hunting Lab

A hands-on cybersecurity project that investigates suspicious activity on a Windows 10 endpoint using Sysmon, Windows Event Logs and controlled simulations from a Kali Linux VM. Each experiment ends with a written investigation report that states its findings and its limitations.

## 1. Objectives

- Understand how Windows records security-related activity.
- Configure and use Sysmon for endpoint monitoring.
- Investigate network reconnaissance, failed authentication and account lockout, suspicious PowerShell, and persistence.
- Correlate events across several log sources and draw conclusions only from the evidence.
- Document what the telemetry cannot prove, not only what it shows.

## 2. Laboratory environment

| Component | Purpose |
|---|---|
| Windows 10 VM (192.168.56.101) | Monitored endpoint |
| Kali Linux VM (192.168.56.102) | Controlled testing system |
| Oracle VirtualBox, host-only network | Isolated lab, no internet or external targets |
| Sysmon | Detailed endpoint telemetry |
| Windows Event Viewer / PowerShell | Security, PowerShell and Task Scheduler logs; log export |
| Nmap | Network reconnaissance |
| Splunk Enterprise (on the Windows VM) | Background noise that had to be filtered during analysis |

## 3. Experiments and key findings

| # | Experiment | Key finding | MITRE ATT&CK |
|---|---|---|---|
| 1 | Network Reconnaissance | An Nmap scan of ports 1-1000 found 1 open port (a simulated listener on 80) and 999 filtered. Windows Firewall default logging recorded only 3 of the 1000 probed ports (135, 139, 445), so the firewall log alone cannot show the scan's size. | T1046 |
| 2 | Authentication Activity and Account Lockout | Failed SMB logons appeared as Event ID 4625 with account, source IP and logon type. The account lockout appeared as Event ID 4740 after 10 genuine bad passwords. | T1110 (conceptual mapping, manual attempts) |
| 3 | Suspicious PowerShell Activity | Sysmon Event 1 showed every launch with its command line and parent; Script Block Logging (4104) exposed the decoded Base64 commands (3 of 3 matched). No single flag proves malice. | T1059.001, T1027.010 |
| 4 | Windows Persistence | Registry Run key, Startup folder and scheduled task each left a different creation trail but looked almost identical at execution. The parent process and the delay revealed the mechanism. | T1547.001, T1053.005 |

## 4. Methodology

1. Prepare the lab and verify that the required logging works (gate tests).
2. Record a baseline.
3. Run a controlled, harmless simulation.
4. Collect the relevant logs and screenshots.
5. Correlate events across sources (PIDs, source ports, timestamps).
6. Document findings, limitations and recommendations.

## 5. Repository structure

```
Project/
  README.md
  Experiment 1 Network Reconnaissance/    Pre Evidence, After, Report
  Experiment 2 Authentication Activity and Account Lockout Investigation/
  Experiment 3 Suspicious-powershell-activity/
  Experiment 4 Windows-Persistence-Investigation/
```

Each experiment folder holds its raw evidence (screenshots and exported logs) and its final report (.docx).

## 6. Limitations

- One Windows VM, one scanner, harmless simulated activity in an isolated lab; real malware and production networks behave differently.
- Evidence is mostly TXT exports, transcripts and screenshots rather than native .evtx files.
- Experiment 1 has no packet capture, so the number of probes sent rests on Nmap's own output.
- Experiment 2 used manual attempts, and 2 of 14 reported attempts have no matching 4625 event.
- Experiment 4 tested user-level persistence only.
- Details are in each report's Limitations section.

## 7. Safety and ethics

All simulations ran on systems I own, inside an isolated virtual lab. Only harmless test activity was used. No real malware, unauthorized systems or external targets were involved.

## 8. Conclusion

The project showed how different activity types appear in Windows telemetry and how correlating several sources rebuilds what happened. It also showed that no single log tells the whole story, and that missing events and configuration gaps have to be understood before drawing conclusions.

