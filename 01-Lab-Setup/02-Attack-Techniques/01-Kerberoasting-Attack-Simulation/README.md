# 01 - Kerberoasting Attack Simulation (`svc_sql`)

## Scenario & Objective
Starting with the credentials of a standard, unprivileged domain user (`j.doe`), the objective of this simulation is to identify high-value service accounts within `CORP.LOCAL` and escalate privileges by extracting and cracking their Kerberos service ticket credentials offline (**MITRE ATT&CK T1558.003**).

---

## Step 1: Service Principal Name (SPN) Enumeration
Using `impacket-GetUserSPNs` with standard domain credentials (`j.doe`), I queried Active Directory via LDAP to enumerate user accounts linked to an SPN. The query revealed the SQL service account **`svc_sql`** associated with `MSSQLSvc/dc01.corp.local:1433`:

```bash
impacket-GetUserSPNs CORP.LOCAL/j.doe:'P@ssw0rd123!' -dc-ip 172.21.89.219
```

![SPN Discovery](./images/01-spn-discovery.png)

---

## Step 2: TGS Ticket Extraction & Offline Cracking
Because any authenticated domain user can request a Kerberos Ticket Granting Service (**TGS**) ticket for any SPN—and the ticket is encrypted using the service account's NTLM password hash—I executed the following three-step workflow:

1. **Request the TGS Ticket (`kvno`):** Requested a Kerberos service ticket for `MSSQLSvc/dc01.corp.local:1433` directly from the Domain Controller and cached it locally.
2. **Convert Ticket & Extract Hash (`impacket-ticketConverter` & `kirbi2john.py`):** Converted the cached Kerberos ticket into standard `.kirbi` format and extracted the crackable `krb5tgs` cryptographic hash into `kerberoast_hashes.txt`.
3. **Offline Dictionary Attack (`john`):** Cracked the extracted TGS hash offline using **John the Ripper** without generating failed authentication logs or triggering account lockout policies on the Domain Controller:

```bash
kvno MSSQLSvc/dc01.corp.local:1433
impacket-ticketConverter /tmp/svc.ccache svc_only.kirbi && /usr/share/john/kirbi2john.py svc_only.kirbi > kerberoast_hashes.txt
john --wordlist=custom_words.txt kerberoast_hashes.txt
```

* **Compromised Service Account:** `CORP\svc_sql : Password123!`

![TGS Ticket Extraction and Cracking](./images/02-tgs-hash-cracked.png)

---

## Detection & Blue Team Indicators
* **Windows Event ID 4769 (A Kerberos service ticket was requested):** Monitor for TGS requests utilizing weak **RC4-HMAC (`0x17`)** encryption (`DEPRECATED:arcfour-hmac`) originating from standard user workstations rather than application servers.
* **Abnormal SPN Enumeration:** Alert on single user accounts requesting multiple TGS tickets for diverse SPNs within a short timeframe.

## Remediation & Hardening
1. **Enforce Long, Complex Service Account Passwords:** Require 25+ character randomly generated passwords for all accounts with registered SPNs to render offline cracking infeasible.
2. **Migrate to Group Managed Service Accounts (gMSA):** Replace standard user-based service accounts with gMSAs, which automatically manage and rotate 120-character complex passwords.
3. **Enforce AES Encryption:** Disable RC4-HMAC for Kerberos tickets via Group Policy (`Network security: Configure encryption types allowed for Kerberos`) and mandate **AES128/AES256**.
