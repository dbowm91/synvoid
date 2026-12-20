#!/usr/bin/env bash
set -euo pipefail
binary=$1
tmp=$(mktemp -d)
pid=
cleanup() {
    if [[ -n "$pid" ]]; then
        kill -TERM "$pid" 2>/dev/null || true
        wait "$pid" || true
    fi
    [[ ! -f "$tmp/server.log" ]] || cat "$tmp/server.log"
    rm -rf "$tmp"
}
trap cleanup EXIT
cd "$tmp"
export HOME="$tmp" XDG_DATA_HOME="$tmp/data" XDG_CONFIG_HOME="$tmp/user-config"
mkdir -p config
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
openssl req -x509 -nodes -newkey rsa:2048 -days 1 -subj /CN=SynVoid-Test-CA -keyout ca.key -out ca.crt
openssl req -nodes -newkey rsa:2048 -subj /CN=loopback.test -keyout server.key -out server.csr
printf '%s\n' 'subjectAltName=DNS:loopback.test' 'extendedKeyUsage=serverAuth' > cert.ext
openssl x509 -req -days 1 -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -extfile cert.ext
cat > config/main.toml <<EOF
[server]
host = "127.0.0.1"
port = $port
[[http.listeners]]
name = "qualification-https"
address = "127.0.0.1"
port = $port
tls = true
http2 = true
http3 = false
[fallback]
mode = "return_404"
[admin]
enabled = false
[metrics]
enabled = false
[logging]
level = "info"
[defaults]
[persistence]
enabled = false
[tls]
enabled = true
cert_path = "$tmp/server.crt"
key_path = "$tmp/server.key"
[tls.acme]
enabled = false
EOF
"$binary" --config-path "$tmp/config" --configtest
"$binary" --config-path "$tmp/config" --foreground > server.log 2>&1 &
pid=$!
for _ in $(seq 1 50); do
    kill -0 "$pid"
    status=$(curl --silent --user-agent "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/128.0" --noproxy '*' --connect-timeout 1 --max-time 3 --http1.1 \
        --cacert ca.crt --resolve "loopback.test:$port:127.0.0.1" \
        --output response --write-out '%{response_code}' "https://loopback.test:$port/qualification") && break
    sleep 0.2
done
test "$status" = 404
echo "Foreground HTTPS listener returned the configured 404 after verified local TLS"
