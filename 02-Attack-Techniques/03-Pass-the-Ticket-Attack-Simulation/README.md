# 03 - Pass-the-Ticket (PtT) Kerberos Attack Simulation (`Administrator`)

## Scenario & Objective
Starting with a valid Kerberos Ticket Granting Ticket (**TGT**) cached locally for a domain account within `CORP.LOCAL`, the objective of this simulation is to authenticate against the Domain Controller over Kerberos without supplying a plaintext password or NT hash, verify ticket usage via `KRB5CCNAME`, and access domain shares and domain accounts via RPC (**MITRE ATT&CK T1550.003**).

---

## Step 1: TGT Request & Ticket Cache Verification
Because `impacket-getTGT` hit an ASN.1 serialization issue against the Samba `4.19.5` Domain Controller (`172.21.89.219`, `bartununlaptobu.corp.local`), I requested a TGT for `Administrator@CORP.LOCAL` via MIT Kerberos `kinit`, exported it into `KRB5CCNAME` (`/tmp/admin.ccache`), and verified the cached ticket with `klist`:

```bash
echo "172.21.89.219 bartununlaptobu.corp.local bartununlaptobu" | sudo tee -a /etc/hosts
export KRB5CCNAME=/tmp/admin.ccache
echo '<PASSWORD>' | kinit Administrator@CORP.LOCAL
klist
```

![TGT Request and klist Verification](./images/01-tgt-request-klist.png)

---

## Step 2: Kerberos Authentication & SMB Share Access
Because `impacket-smbclient -k` and `NetExec` (`--use-kcache`) failed against Samba's Heimdal KDC with `KRB_AP_ERR_INAPP_CKSUM` / `STATUS_USER_SESSION_DELETED`, I authenticated directly to the `sysvol` share over SMB using Samba's `smbclient -k` and the cached `.ccache` ticket without supplying a password or NT hash:

```bash
export KRB5CCNAME=/tmp/admin.ccache
smbclient -k //bartununlaptobu.corp.local/sysvol -c "ls"
```

![Kerberos SMB Share Access](./images/02-ptt-smb-shares.png)

---

## Step 3: Domain User Enumeration via RPC Using Cached Kerberos Ticket
Using the active Kerberos ticket in `KRB5CCNAME` (`-k`), I queried domain user accounts and RIDs over MSRPC against `bartununlaptobu.corp.local` without supplying credentials:

```bash
export KRB5CCNAME=/tmp/admin.ccache
rpcclient -k bartununlaptobu.corp.local -c "enumdomusers"
```

![Domain User Enumeration via Kerberos Ticket](./images/03-ptt-domain-users.png)

---

## Detection & Blue Team Indicators
* **Windows Event ID 4768 / 4769 (Kerberos Authentication & TGS Request):** Monitor for unusual TGT or TGS requests, abnormal ticket lifetimes, or service ticket requests originating from unexpected source hosts.
* **Samba / Kerberos & SMB Audit Logs:** Watch for anomalous TGT/TGS activity, `KRB_AP_ERR_*` / checksum anomalies, and privileged SMB/RPC access (`sysvol`, SAMR/LSARPC) without corresponding interactive sessions.

## Remediation & Hardening
1. **Protect Ticket Cache & Sensitive Sessions:** Prevent credential/ticket theft on endpoints, restrict administrative sessions to hardened jump/PAW hosts, and clear/expire tickets promptly.
2. **Enforce Least Privilege & Tiering:** Keep privileged accounts (`Administrator`, Domain Admins) out of standard workstations and limit where tickets can be requested or used.
3. **Monitor Kerberos & SMB Telemetry:** Correlate Kerberos ticket issuance (`4768`/`4769`) with SMB/RPC access logs to detect ticket reuse across hosts.