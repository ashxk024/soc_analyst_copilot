# Account Creation and Account Manipulation (Persistence)

## Overview
After gaining access, attackers often create accounts (T1136) or add accounts to privileged
groups (T1098) so they can return later even if the original access is removed.

## Windows events
- 4720: a user account was created. The Subject section shows who created it; the New Account section shows the new account.
- 4722: account enabled. 4724: password reset attempt.
- 4728 / 4732 / 4756: member added to a global, local or universal security group. Additions to Domain Admins, Administrators or Remote Desktop Users are high risk.
- 4740: account locked out, often a side effect of password guessing.

## Linux evidence
- useradd / adduser lines in auth.log ("new user: name=..., UID=...").
- An account created with UID 0 has full root privileges and is a classic backdoor.
- Changes to /etc/passwd, /etc/shadow, /etc/sudoers and authorized_keys files.

## Investigation steps
1. Compare the creation with change tickets and the normal role of the creating account.
2. Check the privileges of the new account (group membership, UID, sudo rights).
3. Review the creator's session: how did it start, and what else did it do?
4. Look for logons by the new account.

## Response
- Disable (do not delete) suspicious accounts to preserve evidence.
- Remove unauthorized group memberships and SSH keys.
- Reset credentials of the account that performed the change if it may be compromised.
