# NTLM Relay Mechanics and Authentication Requirement Analysis (Controlled Negative Lab Scenario)

This laboratory documentation examines the NTLM authentication handshake and explains why an NTLM relay attempt does not complete when the target service does not require authentication. Prepared as part of a Computer Engineering portfolio for academic and research internship applications, the experiment intentionally models a controlled, non-exploitative negative scenario against an unauthenticated test service to highlight protocol preconditions, safe experimentation practices, and defensive controls.

## Laboratory Environment and Topology

* **Target Service:** Python standard library HTTP server (`python3 -m http.server 8080 --bind 0.0.0.0`) listening on `172.21.89.219:8080`.
* **Relay Listener:** `impacket-ntlmrelayx` (`--no-smb-server --http-port 8081 -smb2support`) configured with an HTTP listener on port `8081` and a single target (`http://172.21.89.219:8080`).
* **Client Probes:** Local `curl` requests sent to `127.0.0.1:8081` to observe listener behavior and HTTP response flow.

## Protocol Analysis: Why the Relay Does Not Complete

NTLM authentication relies on a challenge-response exchange (`Negotiate` → `Challenge` → `Authenticate`). A service enforcing NTLM authentication responds with an authentication challenge (`401` status with `WWW-Authenticate: NTLM`) so the client can compute a response tied to the server-issued challenge.

In this lab setup, the target HTTP server on port `8080` does not enforce authentication and immediately returns `200 OK`. Because no NTLM authentication challenge is requested or negotiated by the target endpoint, the relay sequence terminates without completing NTLM authentication.

## Step-by-Step Laboratory Walkthrough

### 1. Target IP Discovery and Test HTTP Server Startup
The local IP address (`172.21.89.219`) is identified, and a test HTTP server is started on port `8080`.

![Target IP and HTTP Server](01_target_ip_and_http_server.png)

### 2. `impacket-ntlmrelayx` HTTP Listener Initialization
`impacket-ntlmrelayx` is started in single-target mode pointing to `http://172.21.89.219:8080` with an HTTP listener bound to port `8081`.

![ntlmrelayx Listener Start](02_ntlmrelayx_listener_start.png)

### 3. Baseline `curl -I` Connectivity Check
A `HEAD` request is sent to `127.0.0.1:8081/` to verify basic reachability and observe the initial `HTTP/1.1 200 OK` response.

![curl HEAD Connectivity Test](03_curl_head_connectivity_test.png)

### 4. Socket and Port Verification with `ss`
`ss -tulpn` confirms that both port `8081` (relay HTTP listener) and port `8080` (target HTTP server) are actively listening.

![ss Listening Ports Check](04_ss_listening_ports_check.png)

### 5. Request Carrying an `Authorization: NTLM` Header
A verbose `curl -v` request containing an `Authorization: NTLM` header is sent to `127.0.0.1:8081/`.

![curl NTLM Header Request](05_curl_ntlm_header_request.png)

### 6. Target Authentication Evaluation in `ntlmrelayx`
`ntlmrelayx` logs the incoming connection toward `http://172.21.89.219:8080`, records status code `200`, notes that no authentication is requested by the target, and reports that NTLM negotiation failed.

![ntlmrelayx Negotiation Failed](06_ntlmrelayx_negotiation_failed.png)

### 7. Request Log on the Target HTTP Server
The target HTTP server on port `8080` logs `GET / HTTP/1.1` returning status `200`.

![HTTP Server GET 200 Log](07_http_server_get_200_log.png)

## Defensive Controls and Engineering Takeaways

* **Authentication Preconditions:** Services that do not require authentication do not initiate an NTLM challenge-response flow, illustrating how protocol state governs relay feasibility.
* **Hardening Authenticated Services:** In environments where authentication is required, protocol signing and binding mechanisms—such as SMB Signing, LDAP Signing and Channel Binding, and Extended Protection for Authentication (EPA)—are essential to prevent unauthorized credential relaying.
* **Telemetry and Monitoring:** Correlating web/service access logs, unexpected authentication attempts, and network connection anomalies helps distinguish benign traffic from suspicious relay activity.