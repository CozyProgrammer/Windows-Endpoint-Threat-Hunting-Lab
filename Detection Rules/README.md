# Detection Rules

These 4 rules turn what the investigations found into alerts. Each rule says: if the logs show this, raise an alert.
They are written in Sigma, a plain text rule format that many security tools can read, and each one also has a Splunk search (SPL) version below.

## What a detection rule is

- A detection rule is a saved condition on log data. If a log record matches the condition, the security system raises an alert.
- The investigations in this project were manual: an analyst looked at the logs after the activity. A rule does the same check automatically and continuously.
- Each rule below was built from a finding in one experiment, so it traces back to real evidence in this project.

## The rules

| # | Rule | Built from | What it looks for | Log source | MITRE ATT&CK |
|---|---|---|---|---|---|
| 1 | Encoded PowerShell command | Experiment 03, Stage 03 | powershell.exe started with -enc or -EncodedCommand | Sysmon Event 1 | T1059.001, T1027.010 |
| 2 | Hidden PowerShell with Bypass | Experiment 03, Stages 02 and 03 | powershell.exe with both Bypass and Hidden in its command line | Sysmon Event 1 | T1059.001, T1564.003 |
| 3 | Account lockout | Experiment 02, Part 2 | Security Event 4740 | Windows Security log | T1110 |
| 4 | Run key persistence | Experiment 04, Simulation 1 | A value added under the CurrentVersion Run registry key | Sysmon Event 13 | T1547.001 |

## Splunk versions (converted from the Sigma files)

1. `source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 (Image IN ("*\\powershell.exe", "*\\pwsh.exe")) (CommandLine IN ("* -enc *", "* -EncodedCommand *"))`
2. `source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 Image="*\\powershell.exe" CommandLine="*Bypass*" CommandLine="*Hidden*"`
3. `source="WinEventLog:Security" EventCode=4740`
4. `source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=13 TargetObject="*\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\*"`

## Important limits

- These rules were validated for format and converted with the pySigma tool. They were not run against live data in a SIEM.
- Every rule can fire on normal activity (administrator tools, installers, a user forgetting a password). Each .yml file lists its false positives, and an analyst must check the parent process, the user and the result before deciding.
- Rules 1 and 2 are broad on purpose, to match the exact command lines seen in the experiments. A production version would be tuned to the environment.
- Experiment 01 (port scan) is not covered here. Detecting a scan needs a count of blocked ports per source address over time, which needs a SIEM and network visibility. It is listed under Recommendations in the Experiment 01 report.
