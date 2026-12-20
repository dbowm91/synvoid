# HTTPS handshake admission

Each HTTPS/TCP listener instance permits up to 128 in-flight handshakes. Excess sockets are closed before spawning handshake work. One ten-second deadline covers ClientHello/SNI selection and the handshake; shutdown cancels work still in that stage. This is a fixed initial budget, not a per-client quota, host-wide cap, or established-connection limit. Site TLS selection, mTLS and HTTP WAF policy are unchanged. HTTP/3 has independent admission.

Observe `synvoid.tls.handshake_admission_rejected_total` and `synvoid.tls.handshake_budget_ended_total` (reason: deadline or shutdown).
