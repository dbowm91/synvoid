#!/usr/bin/env bash
# Boot the packaged non-root service with no external network or published ports.
set -euo pipefail

image=${1:?usage: bash scripts/smoke-public-sites.sh <local-image>}
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
fixture="$root/examples/public-sites"
container=
cleanup() {
    local result=$?
    if [[ -n "$container" ]]; then
        if (( result != 0 )); then
            docker logs "$container" >&2 || true
        fi
        docker rm -fv "$container" >/dev/null || true
    fi
}
trap cleanup EXIT

# Temporary key for this isolated single-use instance.
export SYNVOID_IPC_KEY
SYNVOID_IPC_KEY=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
config_path=/opt/synvoid/public-sites
mount="type=bind,src=$fixture,dst=$config_path,readonly"
docker run --rm --network none --env SYNVOID_IPC_KEY --mount "$mount" \
    "$image" --configtest --config-path "$config_path"
container=$(docker run --detach --network none --env SYNVOID_IPC_KEY --mount "$mount" \
    "$image" --foreground --config-path "$config_path")

# Use the image's default user; do not mask a packaging regression with --user.
runtime_uid=$(timeout 6 docker exec "$container" id -u)
[[ $runtime_uid =~ ^[1-9][0-9]*$ ]]

request() {
    timeout 6 docker exec "$container" bash -ec '
        exec 3<>/dev/tcp/127.0.0.1/8080
        printf "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36\r\nConnection: close\r\n\r\n" "$1" >&3
        cat <&3
    ' bash "$1"
}

check_site() {
    local response
    response=$(request "$1") || return
    [[ $response == HTTP/1.1\ 200\ * && $response == *"$2"* && $response != *"$3"* ]]
}

for ((attempt = 0; attempt < 30; attempt++)); do
    if check_site personal.example.test synvoid-personal-site synvoid-project-site 2>/dev/null; then
        break
    fi
    sleep 1
done
check_site personal.example.test synvoid-personal-site synvoid-project-site
check_site project.example.test synvoid-project-site synvoid-personal-site
response=$(request unknown.example.test)
[[ $response == HTTP/1.1\ 404\ * && $response != *synvoid-personal-site* && $response != *synvoid-project-site* ]]
echo "Packaged smoke passed: two static origins and closed unknown-host fallback."
