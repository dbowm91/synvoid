# HTTPS handshake admission

Each HTTPS/TCP listener instance permits up to 128 in-flight handshakes. Excess sockets are closed before spawning handshake work. One ten-second deadline covers ClientHello/SNI selection and the handshake; shutdown cancels work still in that stage. This is a fixed initial budget, not a per-client quota, host-wide cap, or established-connection limit. Site TLS selection, mTLS and HTTP WAF policy are unchanged. HTTP/3 has independent admission.

Observe `synvoid.tls.handshake_admission_rejected_total` and `synvoid.tls.handshake_budget_ended_total` (reason: deadline or shutdown).

## HTTPS socket admission

Each HTTPS/TCP listener instance holds at most 1,024 admitted sockets, including in-flight TLS handshakes and established connections. Excess accepted sockets close without waiting; monitor `synvoid.tls.socket_admission_rejected_total`. The budget follows the socket through protocol ownership transfers. It is distinct from HTTP request, TCP backlog, and handshake limits, and does not apply to plaintext HTTP or HTTP/3.
