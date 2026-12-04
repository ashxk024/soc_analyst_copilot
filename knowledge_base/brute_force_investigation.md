# Brute Force and Password Spraying Investigation Guide

## Overview
Brute force (MITRE ATT&CK T1110) is repeated guessing of passwords for one or a few accounts.
Password spraying (T1110.003) tries a small number of common passwords against many accounts to
stay under lockout thresholds. Both generate bursts of failed authentication events.

## Key log sources
- Windows Security log: 4625 (failed logon), 4624 (successful logon), 4771 (Kerberos pre-authentication failed), 4776 (NTLM credential validation), 4740 (account locked out).
- Linux: /var/log/auth.log or /var/log/secure lines from sshd such as "Failed password", "Invalid user" and "Accepted password".

## Triage questions
1. Is the source IP internal or external? External sources hitting exposed SSH or RDP are common background noise; internal sources may indicate a compromised host.
2. How many distinct accounts were targeted? One account suggests brute force or a user who forgot a password; many accounts suggest spraying.
3. Did any attempt succeed? A successful logon (4624 or "Accepted password") from the same source shortly after failures is the most important signal and must be investigated as a possible account compromise.
4. Were privileged accounts (Administrator, root, service accounts) targeted?
5. Windows logon type: type 3 is network (SMB), type 10 is RemoteInteractive (RDP).

## Investigation steps
- Count failures and successes per source IP and per account across all hosts, not just the alerting host.
- For any successful logon, review everything the account did afterwards: processes started, privileges assigned (4672), accounts created (4720), files downloaded.
- Check whether the source IP appears in threat intelligence or firewall logs.
- Confirm with the account owner whether the successful logon was theirs.

## Containment options
- Block the source IP at the perimeter if it is external and not a business partner.
- Reset passwords and revoke sessions for any account that logged on successfully from the attacking source.
- Enforce multi-factor authentication and account lockout policies on exposed services.

## Common false positives
- Users mistyping passwords after a password change, or devices with cached old credentials.
- Vulnerability scanners and monitoring systems with expired credentials.
- Shared NAT gateways where many legitimate users appear as one IP.
