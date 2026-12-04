#!/bin/bash

# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements. See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership. The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License. You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied. See the License for the
# specific language governing permissions and limitations
# under the License.

# Captures the TLS handshake baseline of a locally running Fineract (read-only probe).
# Optional env: HOST, PORT, TARGET_DESC (how the server was started), SERVER_DESC (server JDK/runtime).
H=${HOST:-localhost}; P=${PORT:-8443}
probe() { echo | timeout 10 openssl s_client -connect $H:$P -servername $H "$@" 2>&1; }

echo "# Fineract TLS handshake baseline"
echo "# Captured: $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
echo "# Target:   https://$H:$P/fineract-provider (${TARGET_DESC:-./gradlew devRun, default application.properties})"
echo "# Client:   $(openssl version -a | head -1)"
echo "# Server:   ${SERVER_DESC:-$(java -version 2>&1 | head -1)} / embedded Tomcat (Spring Boot), JSSE provider"
echo

echo "================================================================"
echo "## 1. Default negotiation: openssl s_client -connect $H:$P -brief"
echo "================================================================"
probe -brief
echo

echo "================================================================"
echo "## 2. Full default handshake: openssl s_client -connect $H:$P"
echo "##    (certificate PEM body elided)"
echo "================================================================"
probe | sed '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/c\[certificate PEM elided]'
echo

echo "================================================================"
echo "## 3. Forced TLS 1.2: openssl s_client -tls1_2 -brief"
echo "================================================================"
probe -tls1_2 -brief
echo

echo "================================================================"
echo "## 4. Legacy protocols: openssl s_client -tls1 / -tls1_1 -cipher 'DEFAULT:@SECLEVEL=0'"
echo "##    (SECLEVEL=0 so the OpenSSL 3 client is actually willing to offer them)"
echo "================================================================"
for v in tls1 tls1_1; do
  printf '%-8s ' "$v"; probe -$v -cipher 'DEFAULT:@SECLEVEL=0' -brief | grep -m1 -E "Protocol version|alert|error" || echo "(no response line)"
done
echo

echo "================================================================"
echo "## 5. Server certificate"
echo "================================================================"
probe -showcerts </dev/null | openssl x509 -noout -subject -issuer -dates -ext basicConstraints,subjectAltName 2>&1
probe -showcerts </dev/null | openssl x509 -noout -text | grep -E "Public Key Algorithm|Public-Key:|Signature Algorithm" | sort -u
echo

echo "================================================================"
echo "## 6. Key-exchange groups accepted (TLS 1.3, one group offered at a time)"
echo "================================================================"
for g in X25519 X448 P-256 P-384 P-521 ffdhe2048 ffdhe3072 ffdhe4096 X25519MLKEM768 MLKEM768; do
  out=$(probe -tls1_3 -groups $g -brief)
  if echo "$out" | grep -q "Negotiated TLS1.3 group\|Server Temp Key"; then
    printf '%-16s ACCEPTED  %s\n' "$g" "$(echo "$out" | grep -m1 -E 'Negotiated TLS1.3 group|Server Temp Key')"
  elif echo "$out" | grep -qi "Call to SSL_CONF_cmd\|Error with command\|bad value\|unknown group"; then
    printf '%-16s CLIENT-UNSUPPORTED (OpenSSL %s cannot offer this group)\n' "$g" "$(openssl version | cut -d' ' -f2)"
  else
    printf '%-16s REJECTED  %s\n' "$g" "$(echo "$out" | grep -m1 -iE 'alert|error' )"
  fi
done
echo

echo "================================================================"
echo "## 7. TLS 1.3 cipher suites accepted (one offered at a time)"
echo "================================================================"
for c in TLS_AES_256_GCM_SHA384 TLS_AES_128_GCM_SHA256 TLS_CHACHA20_POLY1305_SHA256; do
  if probe -tls1_3 -ciphersuites $c -brief | grep -q "Ciphersuite: $c"; then echo "ACCEPTED  $c"; else echo "rejected  $c"; fi
done
echo

echo "================================================================"
echo "## 8. TLS 1.2 cipher suites accepted (each OpenSSL TLS1.2 suite offered alone)"
echo "================================================================"
for c in $(openssl ciphers 'ALL:@SECLEVEL=0' | tr ':' ' '); do
  out=$(probe -tls1_2 -cipher "$c:@SECLEVEL=0" -brief)
  if echo "$out" | grep -q "Ciphersuite: $c"; then
    echo "ACCEPTED  $c  [$(echo "$out" | grep -m1 'Server Temp Key' | sed 's/^ *//')]"
  fi
done
echo "(all other suites in 'openssl ciphers ALL:@SECLEVEL=0' were rejected)"
