# Incident Response Process for SOC Analysts

## Phases
1. Detection and triage: validate the alert, gather the related events and decide whether it is a true positive, benign true positive or false positive.
2. Scoping: identify every affected host, account and indicator. Correlate alerts that share hosts, users or IP addresses within a short time window.
3. Containment: limit further damage (isolate hosts, disable accounts, block indicators) while preserving evidence.
4. Eradication and recovery: remove persistence, reset credentials, restore systems.
5. Lessons learned: tune detections and document the incident.

## Evidence handling
- Separate facts observed in logs from hypotheses. Every conclusion in a report should reference the events that support it.
- Record timestamps in UTC and keep the original raw log lines.
- Note open questions and the data needed to answer them.

## Severity guidance
- Critical: confirmed or highly likely credential theft from domain controllers, ransomware activity, root/administrator compromise.
- High: successful logon after brute force, malicious code execution, privileged account changes.
- Medium: suspicious but unconfirmed activity such as encoded PowerShell or downloads by administrators.
- Low / informational: discovery commands, single failed logons, lockouts.

## Typical attack chain
Initial access (brute force or phishing) -> execution (PowerShell, scripts) -> persistence (new accounts)
-> privilege escalation -> credential access (LSASS, NTDS) -> lateral movement -> impact.
Mapping alerts onto this chain helps decide which stage the intrusion has reached and what to contain first.
