# 01 - Active Directory Lab Architecture & Setup

## Overview
To simulate real-world enterprise Active Directory (AD) environments and test offensive security vectors in an isolated network, I built a custom lab infrastructure running natively on **WSL2 (ARM64 architecture)**.

## Lab Topology & Components

| Role | Operating System | Hostname / Domain | IP Address | Key Services & Tools |
| :--- | :--- | :--- | :--- | :--- |
| **Domain Controller (DC)** | Ubuntu Server 24.04 LTS | `DC01.CORP.LOCAL` | `172.21.89.219` | Samba AD DC, Kerberos, LDAP, SMB, DNS |
| **Attacker Machine** | Kali Linux | `kali` | WSL2 Internal | Impacket, NetExec, BloodHound, Responder, Hashcat |

---

## Step 1: Attacker Environment Setup (Kali Linux)
Deployed Kali Linux on WSL2 and installed the primary Active Directory enumeration, exploitation, and offline cracking toolkits (`impacket-scripts`, `netexec`, `responder`, `hashcat`, `bloodhound.py`, `ldap-utils`, `smbclient`) along with `rockyou.txt`:

![Kali Offensive Tools Installation](./images/01-kali-tools.png)
![Wordlists Configuration](./images/02-kali-wordlists.png)

---

## Step 2: Domain Controller Deployment (`CORP.LOCAL`)
Provisioned a dedicated Ubuntu 24.04 LTS instance via WSL2 and automated the deployment of a Samba Active Directory Domain Controller (`CORP.LOCAL`) with RFC2307 extensions and internal DNS using a custom provisioning script (`setup_ad.sh`):

![Ubuntu WSL2 Deployment](./images/03-ubuntu-wsl-install.png)
![Samba AD DC Provisioning](./images/04-ad-domain-provision.png)

---

## Step 3: Intentional Misconfigurations & Vulnerable Accounts
Using a custom automation script (`add_vulns.sh`), specific enterprise misconfigurations were introduced to model real-world attack paths:

* **`asrep_user`:** Modified `userAccountControl` (`4194816` / `DONT_REQ_PREAUTH`) to simulate **AS-REP Roasting**.
* **`svc_sql`:** Registered a Service Principal Name (`MSSQLSvc/dc01.corp.local:1433`) with a crackable password to simulate **Kerberoasting**.
* **`j.doe` & `it_admin`:** Added `j.doe` to privileged management groups (`Account Operators`) to model **ACL Abuse & Privilege Escalation** paths.

![Vulnerable Accounts Deployment](./images/05-ad-vulns-deployed.png)
