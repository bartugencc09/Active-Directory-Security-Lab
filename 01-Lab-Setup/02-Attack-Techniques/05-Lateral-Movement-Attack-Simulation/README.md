# Active Directory Lateral Movement Simulation (`DC01`)

This laboratory documentation examines privilege transitions and lateral movement mechanics within a controlled Active Directory environment (`lab.local`). Prepared as part of a Computer Engineering portfolio for academic and research internship applications, the exercise demonstrates how an initial low-privilege domain account (`jdoe`) is used for authenticated enumeration before transitioning to an administrative account (`asmith`, member of `IT_ADMINS` / `Domain Admins`) to validate write permissions on domain shares and explore SMB/RPC boundaries on a single-host subnet.

## Laboratory Environment and Topology

* **Attacker Workstation:** `Bartununlaptobu` (Kali Linux) operating on the `172.21.89.0/24` subnet.
* **Target Domain Controller:** `DC01` (`dc01.lab.local`, `172.21.89.219`) running Samba `4.19.5-Ubuntu` as an Active Directory Domain Controller.
* **Domain Accounts Evaluated:**
  * `jdoe` — Standard domain user utilized for initial SMB authentication, RID brute-force discovery, and read-only (`READ`) share verification.
  * `asmith` — Privileged user (`IT_ADMINS` → `Domain Admins`) utilized for administrative share access (`READ,WRITE` on `sysvol` and `netlogon`), RPC user enumeration, and interactive SMB session inspection.
  * `Administrator` (`RID 500`) & `svc_backup` (`RID 1106`) — Identified during domain enumeration; no direct sessions were initiated against these accounts during this run.
* **Toolkit:** `netexec`, `rpcclient`, `smbclient`, and `impacket-smbclient`.

## Access Analysis: Privilege Transition vs. Cross-Host Lateral Movement

In multi-host enterprise networks, lateral movement typically involves pivoting from one compromised machine to another using harvested credentials or tokens. Subnet discovery across `172.21.89.0/24` confirmed that `172.21.89.219` (`DC01`) is the sole active SMB host in this isolated lab segment.

Consequently, lateral movement in this scenario is modeled as an **identity and privilege boundary transition** on `DC01`: moving from a standard user context (`jdoe`, restricted to `READ` access on `sysvol` and `netlogon`) to a `Domain Admins` context (`asmith`), unlocking `READ,WRITE` control over domain-wide Group Policy (`Policies`) and login script (`scripts`) directories, alongside full RPC domain account enumeration.

## Step-by-Step Laboratory Walkthrough

### 1. Privileged Share Enumeration and Subnet Scope Validation (`asmith`)
Authenticated SMB enumeration using `asmith` across `172.21.89.0/24` confirms that `172.21.89.219` (`DC01`) is the only active target, SMB signing is disabled (`signing:False`), null authentication is enabled (`Null Auth:True`), and `asmith` holds `READ,WRITE` permissions on both `sysvol` and `netlogon`.

![Privileged Share Enumeration](01_privileged_share_enumeration.png)

### 2. Domain User and Group Boundary Enumeration via RPC
Using `rpcclient` (`enumdomusers`) under the `asmith` security context enumerates all active domain principals (`Administrator`, `Guest`, `krbtgt`, `jdoe`, `asmith`, and `svc_backup`) along with their Relative Identifiers (RIDs), confirming the administrative group hierarchy (`IT_ADMINS` → `Domain Admins`).

![Domain User Enumeration via RPC](02_domain_user_enumeration_rpc.png)

### 3. Authenticated Share Traversal and Write/Delete Verification
An interactive `impacket-smbclient` session and targeted `smbclient` file operations validate write access on `netlogon` and `sysvol` (uploading and immediately removing a benign test file) and inspect the `lab.local/Policies` and `lab.local/scripts` directory structure.

![Share Traversal and Write Verification](03_share_traversal_write_verification.png)

## Defensive Controls and Engineering Takeaways

* **Enforce SMB Signing:** `DC01` reported `signing:False`. Enforcing SMB signing across all Domain Controllers and member hosts prevents man-in-the-middle tampering and NTLM relay attacks against SMB services.
* **Disable Null Sessions:** `Null Auth:True` allows unauthenticated enumeration of basic service metadata. Restricting anonymous SMB and RPC access reduces pre-authentication reconnaissance exposure.
* **Least Privilege and Tiered Administration:** Granting `Domain Admins` privileges via `IT_ADMINS` exposes `sysvol` and `netlogon` to unauthorized modification—a critical vector for malicious Group Policy Object (GPO) or logon script deployment. Administrative accounts should follow a tiered access model and avoid routine workstation/network usage.
* **SYSVOL and NETLOGON Integrity Monitoring:** Auditing file creation, modification, and deletion events within `sysvol` and `netlogon` helps security teams detect unauthorized GPO or script changes early.