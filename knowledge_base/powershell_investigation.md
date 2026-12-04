# Suspicious PowerShell Investigation Guide

## Overview
PowerShell (T1059.001) is a legitimate administration tool that attackers abuse because it is
installed everywhere and can download and run code in memory.

## Indicators of malicious use
- Encoded commands: -EncodedCommand or -enc followed by a Base64 string (T1027). Decode it: the content is UTF-16LE Base64.
- Hidden execution: -WindowStyle Hidden, -NoProfile, -ExecutionPolicy Bypass.
- Download cradles: Net.WebClient, DownloadString, DownloadFile, Invoke-WebRequest, Start-BitsTransfer (T1105).
- In-memory execution: IEX / Invoke-Expression, especially combined with a download.
- Credential theft: Invoke-Mimikatz, sekurlsa, lsadump.
- AMSI tampering: references to AmsiUtils or amsiInitFailed.

## Relevant events
- 4688 process creation with command line logging enabled shows the full PowerShell command line and the parent process.
- 4104 script block logging records the actual script content, including decoded content.
- 4103 module logging records pipeline execution details.

## Investigation steps
1. Decode any encoded command offline and extract URLs, IP addresses and file names.
2. Identify the parent process. PowerShell started by Office applications, browsers or wscript is highly suspicious.
3. Identify the user and logon session; check how that session began (for example a logon after brute force).
4. Check network logs for connections to download URLs or IP addresses found in the script.
5. Search all hosts for the same command line, script block or URL.

## Containment
- Isolate the host if a payload was downloaded and executed.
- Block identified URLs, domains and IP addresses.
- Collect memory if credential theft tooling is suspected.

## Common false positives
- Software deployment and management tools (SCCM, Intune, monitoring agents) often use -NoProfile and -ExecutionPolicy Bypass.
- Administrators may use encoded commands to avoid quoting problems; verify with the change owner.
