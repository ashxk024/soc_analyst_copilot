"""A small offline subset of MITRE ATT&CK used to label alerts and suggest investigation steps."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Technique:
    technique_id: str
    name: str
    tactic: str
    investigation_steps: tuple[str, ...]

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.technique_id.replace(".", "/") + "/"


TECHNIQUES: dict[str, Technique] = {
    technique.technique_id: technique
    for technique in (
        Technique("T1110", "Brute Force", "Credential Access", (
            "Count failed and successful logons from the source IP across all hosts.",
            "Check whether the targeted accounts exist and whether any were locked out.",
            "Block or rate-limit the source IP if it is external and not expected.",
        )),
        Technique("T1110.003", "Password Spraying", "Credential Access", (
            "List every account targeted by the source and reset any that later logged on.",
            "Review the authentication policy (lockout thresholds, MFA) for exposed services.",
        )),
        Technique("T1078", "Valid Accounts", "Defense Evasion / Initial Access", (
            "Confirm with the account owner whether the logon was expected.",
            "Review all activity of the account after the logon (processes, new accounts, access).",
            "Reset the credentials and revoke sessions if the logon is not legitimate.",
        )),
        Technique("T1059.001", "Command and Scripting Interpreter: PowerShell", "Execution", (
            "Decode any encoded command and review the script block logs (Event ID 4104).",
            "Identify the parent process and the user that launched PowerShell.",
            "Search other hosts for the same command line or script hash.",
        )),
        Technique("T1027", "Obfuscated Files or Information", "Defense Evasion", (
            "Decode the obfuscated content offline and extract indicators (URLs, IPs, file names).",
        )),
        Technique("T1105", "Ingress Tool Transfer", "Command and Control", (
            "Identify the downloaded file, its hash and where it was written.",
            "Check network logs for other connections to the download source.",
        )),
        Technique("T1003.003", "OS Credential Dumping: NTDS", "Credential Access", (
            "Treat as potential domain-wide credential exposure; check for created IFM/shadow copies.",
            "Identify the account that ran the tool and how it obtained the required privileges.",
            "Plan a coordinated reset of privileged accounts (including krbtgt) if confirmed.",
        )),
        Technique("T1003.001", "OS Credential Dumping: LSASS Memory", "Credential Access", (
            "Look for dump files and tools accessing lsass.exe; review EDR telemetry if available.",
        )),
        Technique("T1136.001", "Create Account: Local Account", "Persistence", (
            "Verify the account creation against change tickets and the creator's role.",
            "Check group memberships and the UID/privileges assigned to the new account.",
            "Disable the account while the investigation is ongoing if it is unexpected.",
        )),
        Technique("T1098", "Account Manipulation", "Persistence", (
            "Review which privileged groups the account was added to and by whom.",
        )),
        Technique("T1548.003", "Abuse Elevation Control Mechanism: Sudo", "Privilege Escalation", (
            "Review the full sudo command history of the user and the sudoers configuration.",
        )),
        Technique("T1490", "Inhibit System Recovery", "Impact", (
            "Check whether shadow copies or backups were deleted and protect remaining backups.",
        )),
        Technique("T1218", "System Binary Proxy Execution", "Defense Evasion", (
            "Review the command line of the signed binary and any files or URLs it referenced.",
        )),
        Technique("T1569.002", "System Services: Service Execution", "Execution", (
            "Identify the remote host that initiated the service and the binary that was run.",
        )),
        Technique("T1033", "System Owner/User Discovery", "Discovery", (
            "Correlate discovery commands with other activity by the same user in the same session.",
        )),
        Technique("T1071", "Application Layer Protocol", "Command and Control", (
            "Review proxy, DNS and firewall logs for further communication with the indicator.",
        )),
        Technique("T1531", "Account Access Removal", "Impact", (
            "Confirm why the account was locked out and whether the lockouts are widespread.",
        )),
    )
}


def describe(technique_ids: list[str]) -> list[Technique]:
    return [TECHNIQUES[tid] for tid in technique_ids if tid in TECHNIQUES]


def investigation_steps(technique_ids: list[str]) -> list[str]:
    steps: list[str] = []
    for technique in describe(technique_ids):
        for step in technique.investigation_steps:
            if step not in steps:
                steps.append(step)
    return steps
