# Credential Dumping from Domain Controllers (NTDS.dit)

## Overview
The Active Directory database NTDS.dit contains password hashes for every domain account.
Attackers with domain admin rights copy it to crack hashes or perform pass-the-hash (T1003.003).

## Typical techniques
- ntdsutil "ac i ntds" "ifm" "create full <path>" creates an Install-From-Media copy including NTDS.dit and the SYSTEM hive.
- vssadmin create shadow followed by copying NTDS.dit from the shadow copy.
- DCSync with tools such as Mimikatz (replication requests from a non-DC host).

## Evidence to collect
- Process creation events (4688) for ntdsutil.exe, vssadmin.exe, esentutl.exe with their command lines.
- Files created in temporary folders such as C:\temp or C:\ProgramData containing ntds.dit.
- Directory Service replication events (4662 with replication GUIDs) from non-domain-controller accounts.
- The logon session of the account that ran the tool: when and from where it logged on.

## Response
1. Treat a confirmed NTDS copy as a compromise of all domain credentials.
2. Determine how the actor obtained the privileged account.
3. Plan a coordinated reset of privileged accounts, service accounts and the krbtgt account (twice, with replication time in between).
4. Look for exfiltration of the copied files.

## Legitimate use
Domain controller promotion with Install From Media and some backup procedures use ntdsutil IFM.
Always confirm with the directory services team and change records.
