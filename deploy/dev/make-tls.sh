#!/usr/bin/env sh
# Makes a throwaway CA and a server certificate for the dev stack, in deploy/tls/.
# For a real install, use your own CA; Keyholder trusts only the CA file you give it.
set -eu
dir=$(cd "$(dirname "$0")/.." && pwd)/tls
mkdir -p "$dir"
cd "$dir"
[ -e server.crt ] && { echo "deploy/tls already has certificates"; exit 0; }
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
  -subj "/CN=Keyholder dev CA" -keyout ca.key -out ca.crt 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj "/CN=openbao" -keyout server.key -out server.csr 2>/dev/null
printf 'subjectAltName=DNS:openbao,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > ext.cnf
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 \
  -extfile ext.cnf -out server.crt 2>/dev/null
rm -f server.csr ext.cnf ca.srl
chmod 600 ca.key
# The container runs as uid 100 and must read the key. Dev only: on a real host, chown it to 100.
chmod 644 server.key
echo "wrote deploy/tls/ca.crt and server.crt"
