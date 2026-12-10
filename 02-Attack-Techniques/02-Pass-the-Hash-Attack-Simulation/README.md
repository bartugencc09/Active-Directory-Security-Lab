# 02 - Pass-the-Hash (PtH) NTLM Attack Simulation (`Administrator`)

## Scenario & Objective
Starting with an extracted NT hash for a domain account within `CORP.LOCAL`, the objective of this simulation is to authenticate against the Domain Controller over SMB without knowing or cracking the cleartext password, verify cryptographic hash validation behavior, and enumerate domain shares and users (**MITRE ATT&CK T1550.002**).

---

## Step 1: Valid NT Hash Authentication & SMB Share Enumeration
Using `netexec` (`nxc`) over SMB (`TCP/445`) against the Samba `4.19.5` Domain Controller (`172.21.89.219`), I authenticated with the account's NT hash instead of a plaintext password and enumerated accessible shares:

```bash
nxc smb 172.21.89.219 -u Administrator -H <NT_HASH> --shares
```

![Valid NT Hash Authentication and Shares](./images/01-valid-hash-smb-shares.png)

---

## Step 2: Negative Control & `sysvol` Share Access
Because NTLM authentication relies directly on cryptographic challenge-response verification using the NT hash, I validated both negative and positive access states across the domain shares:

1. **Invalid NT Hash Rejection (`STATUS_LOGON_FAILURE`):** Tested authentication with an invalid NT hash to verify that mismatched hashes are rejected by the Domain Controller.
2. **Authenticated `sysvol` Access:** Verified read access to `sysvol` and `netlogon` shares using the valid NT hash, exposing Group Policy Objects (GPOs) and logon scripts:

```bash
nxc smb 172.21.89.219 -u Administrator -H <INVALID_NT_HASH> --shares
nxc smb 172.21.89.219 -u Administrator -H <NT_HASH> --shares
```

![Invalid Hash Rejection](./images/02-invalid-hash-logon-failure.png)

![sysvol Share Access](./images/03-sysvol-share-listing.png)

---

## Step 3: Domain User Enumeration via NT Hash
Using the authenticated SMB session established with the NT hash, I enumerated active domain user accounts within `CORP.LOCAL`:

```bash
nxc smb 172.21.89.219 -u Administrator -H <NT_HASH> --users
```

![Domain User Enumeration](./images/04-domain-user-enumeration.png)

---

## Detection & Blue Team Indicators
* **Windows Event ID 4624 / 4625 (Logon Type 3 — Network):** Monitor for network logons utilizing **NTLM** (`Authentication Package: NTLM`) without a corresponding interactive logon or workstation session.
* **Repeated `STATUS_LOGON_FAILURE` (`0xC000006D`) or Rapid Share/User Enumeration:** Alert on anomalous SMB share or user enumeration bursts originating from non-administrative or unexpected hosts.

## Remediation & Hardening
1. **Enforce SMB Signing:** Require SMB signing across all domain controllers, servers, and workstations to prevent NTLM relay and tampering.
2. **Restrict Privileged & Local Admin Reuse:** Apply **LAPS** for local administrator accounts and place privileged accounts into the **Protected Users** group where applicable.
3. **Phase Out NTLM & Enforce Kerberos:** Audit NTLM usage across `CORP.LOCAL`, disable legacy **NTLMv1**, and restrict NTLM authentication over the network where Kerberos is supported.