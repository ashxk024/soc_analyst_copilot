# Linux SSH and Sudo Activity Investigation

## Authentication log lines
- "Failed password for <user> from <ip>" and "Invalid user <user> from <ip>": failed SSH logins.
- "Accepted password|publickey for <user> from <ip>": successful SSH login. Public key logins after password failures from the same IP suggest the attacker obtained a key or a different credential.
- "maximum authentication attempts exceeded": the client tried many passwords in one connection.
- pam_unix "authentication failure" lines from su or sudo: failed local privilege attempts.

## Sudo
Each sudo command is logged as "<user> : TTY=... ; PWD=... ; USER=root ; COMMAND=...".
Abuse of sudo is tracked as T1548.003. Pay attention to:
- Downloads with wget or curl into /tmp or /dev/shm, especially from raw IP addresses (T1105).
- Interactive root shells (sudo -i, sudo su, sudo bash).
- Reverse shells: bash -i >& /dev/tcp/<ip>/<port>, nc -e, ncat.
- "incorrect password attempts" and "NOT in sudoers" indicating privilege escalation attempts.

## Investigation steps
1. Build the session timeline for the user: login source, sudo commands, files touched, logout.
2. Retrieve any downloaded scripts and review their content in a sandbox.
3. Check cron, systemd units, authorized_keys and /etc/passwd for persistence.
4. Review outbound connections from the host to the IPs seen in commands.

## Response
- Disable the compromised account and rotate its SSH keys and passwords.
- Remove persistence and isolate the host if malicious code was executed as root.
