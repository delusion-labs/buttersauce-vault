#!/bin/sh
# Point provider hostnames at a local mock TLS upstream on a disposable test VM.
# Run as root after installing buttersauce-vault.
set -eu
here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
d=/var/lib/bsv-repro
mkdir -p "$d"
hosts=$(python3 "$here/mock_upstream.py" --hosts)
san=$(for h in $hosts; do printf 'DNS:%s,' "$h"; done | sed 's/,$//')
if [ ! -f "$d/ca.pem" ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
        -subj /CN=bsv-repro-ca -keyout "$d/ca.key" -out "$d/ca.pem" \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -subj /CN=api.github.com -keyout "$d/srv.key" -out "$d/srv.csr" 2>/dev/null
    printf 'subjectAltName=%s\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' "$san" > "$d/ext"
    openssl x509 -req -in "$d/srv.csr" -CA "$d/ca.pem" -CAkey "$d/ca.key" -CAcreateserial \
        -days 30 -extfile "$d/ext" -out "$d/srv.pem" 2>/dev/null
fi
grep -q bsv-repro /etc/hosts || echo "127.0.0.1 $hosts # bsv-repro" >> /etc/hosts
install -d -o root -g root -m 0755 /etc/buttersauce-vault
install -o root -g root -m 0644 "$d/ca.pem" /etc/buttersauce-vault/extra-ca.pem
if ! curl -fs http://127.0.0.1:8081/ >/dev/null; then
    nohup python3 "$here/mock_upstream.py" "$d" >"$d/mock.log" 2>&1 &
    sleep 3
fi
curl -fs http://127.0.0.1:8081/ >/dev/null
systemctl restart buttersauce-vaultd
sleep 1
echo "mock upstream ready"
