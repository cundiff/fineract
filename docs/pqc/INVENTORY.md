# Fineract cryptography inventory (PQC baseline)

Read-only baseline of every cryptographic use found in Fineract's code and shipped configuration, captured on branch `demo/pqc-base` (based on `develop` at `8bf3e732c`). No code was changed. Companion files:

- [`baseline-handshake.txt`](baseline-handshake.txt): live `openssl s_client` capture of the HTTPS listener under `./gradlew devRun`.
- [`baseline-handshake-docker.txt`](baseline-handshake-docker.txt): the same capture against the README's Docker path (Jib image `fineract:latest` on `azul/zulu-openjdk-alpine:21`, `docker-compose-development.yml`). Negotiated parameters, accepted groups and suites, and certificate are identical to `devRun`. The `docker-compose-postgresql.yml` deployment was probed with the same result.
- [`capture-handshake.sh`](capture-handshake.sh): the script that produced both.

## How this was gathered

- **Static:** searched the main (non-test) source sets of all modules, `buildSrc`, `docker/`, `kubernetes/`, and `*.properties` for JCA/JSSE APIs (`Cipher`, `KeyStore`, `SSLContext`, `TrustManager`, `MessageDigest`, `SecretKeyFactory`, `Signature`, `KeyPairGenerator`, `SecureRandom`), Spring Security encoders, Nimbus/Spring Authorization Server JWT, BouncyCastle, and TLS/SSL properties. Test-only code (`integration-tests`, `oauth2-tests`, `twofactor-tests`, e2e modules, `src/test`) is excluded except where it configures the runtime.
- **Runtime:** ran Fineract locally (`./gradlew devRun`, JDK 21.0.13, PostgreSQL 18.7, and later the README Docker path on Zulu 21.0.13.1) and observed the TLS handshake, keystore contents (`keytool -list -v`), stored password hashes (`m_appuser.password`), and, in a second run with `FINERACT_SECURITY_OAUTH_ENABLED=true`, the `/oauth2/jwks` key and a minted access token's JWT header.

## Quantum-risk rubric

| Risk | Meaning |
|---|---|
| **High** | Public-key crypto broken by Shor's algorithm on a cryptographically relevant quantum computer (RSA, DH/FFDHE, ECDH/X25519, ECDSA, DSA). Key exchange is exposed to *harvest-now, decrypt-later* today. |
| **Medium** | Symmetric or hash constructions whose margin Grover's algorithm halves to a concerning level (128-bit keys, SHA-1, weak/fast password hashing), or high-risk primitives limited to dev/test paths. |
| **Low** | AES-256, SHA-256+ (non-password), bcrypt, CSPRNG use. Not materially weakened by known quantum attacks. |

Several items also carry **classical** weaknesses (trust-all TLS, committed private keys, default secrets). Those are noted because they would undermine any PQC migration, but they don't change the quantum-risk column.

## 1. Inbound TLS (HTTPS listener, port 8443)

| # | What | File:line | Algorithm / parameters | Quantum risk | Notes |
|---|---|---|---|---|---|
| 1.1 | TLS enabled by default | `fineract-provider/src/main/resources/application.properties:385-386` | `server.ssl.enabled=true`, `server.ssl.protocol=TLS` | — | Embedded Tomcat on JSSE (JDK 21). |
| 1.2 | Cipher suites / protocols | `fineract-provider/src/main/resources/application.properties:387-388` | **Not configured** (both lines commented out; the commented example is `TLS_RSA_WITH_AES_128_CBC_SHA256` / `TLSv1.2`) | High | Effective policy = JDK 21 + Tomcat defaults. **Observed:** TLS 1.3 and 1.2 only (1.0/1.1 rejected with alert 70); TLS 1.3 suites AES-256-GCM, AES-128-GCM, ChaCha20-Poly1305; 14 TLS 1.2 suites, all ECDHE-RSA or DHE-RSA (no static-RSA key exchange). See `baseline-handshake.txt` §7-8. |
| 1.3 | Key exchange (named groups) | (JDK default, no config) | **Observed default: X25519.** Also accepted: X448, P-256, P-384, P-521, ffdhe2048/3072/4096 | **High** | All classical (EC)DH, so recorded traffic is exposed to harvest-now-decrypt-later. JDK 21 JSSE has no ML-KEM / hybrid groups (e.g. `X25519MLKEM768`), and the OpenSSL 3.0.13 client can't offer them either, so PQ-group support couldn't be probed from either side. |
| 1.4 | Handshake signature | (derived from 1.5) | **Observed:** RSA-PSS + SHA-256 (TLS 1.3 and 1.2) | **High** | Server authentication rests on RSA-2048. |
| 1.5 | Server keystore | `fineract-provider/src/main/resources/keystore.jks` (binary, committed) referenced at `application.properties:389` | **JKS**, alias `selfsigned`, **RSA 2048-bit**, cert `SHA256withRSA`, self-signed `CN=localhost, O=Mifos.org`, valid 2014-05-09 → **2024-05-06 (expired)**, no SAN/extensions | **High** | Classical issues: the private key is public (it's committed to the repo), the cert has expired, and JKS is a legacy keystore format. |
| 1.6 | Keystore password | `fineract-provider/src/main/resources/application.properties:390` | `${FINERACT_SERVER_SSL_KEY_STORE_PASSWORD:openmf}` | — | Source is an environment variable, falling back to a hardcoded default `openmf`. |
| 1.7 | HSTS | `fineract-provider/src/main/resources/application.properties:27` | `fineract.security.hsts.enabled=false` by default | — | Informational. |
| 1.8 | Alternative Tomcat (WAR) TLS config | `docker/server.xml:73-82` | JSSE connector, `sslProtocol="TLS"`, `keystoreFile=/opt/bitnami/tomcat/tomcat.keystore`, `keystorePass="xyz123"`; commented `type="RSA"` examples at `:83-106` | High | Same JDK-default (EC)DHE + RSA posture. Hardcoded keystore password; AJP `secret="xyz123"` at `:112`. |
| 1.9 | Integration-test server TLS | `integration-tests/build.gradle:79-83` | Cargo Tomcat reuses `keystore.jks`, `JKS`, pass `openmf`, `sslProtocol=TLS` | Medium | Test-only, but same RSA-2048 key. |
| 1.10 | K8s reverse proxy to backend | `kubernetes/fineract-mifoscommunity-deployment.yml:47-48` | nginx `proxy_pass https://…:8443`, **`proxy_ssl_verify off`** | High | Inherits backend (EC)DHE/RSA; classical MITM exposure because upstream cert isn't verified. |

## 2. OAuth2 / JWT

| # | What | File:line | Algorithm / parameters | Quantum risk | Notes |
|---|---|---|---|---|---|
| 2.1 | OAuth2 authorization server + resource server | `fineract-provider/src/main/java/org/apache/fineract/infrastructure/security/config/AuthorizationServerConfig.java:92` (`@ConditionalOnProperty`), `:173-174` (`oauth2ResourceServer().jwt(...)`) | Spring Authorization Server; disabled by default (`application.properties:25`, `FINERACT_SECURITY_OAUTH_ENABLED:false`) | — | Mutually exclusive with basic auth (`application.properties:24`). |
| 2.2 | JWT signing key | `AuthorizationServerConfig.java` defines **no `JWKSource` bean**, so Spring Boot auto-config generates one | **Observed (`/oauth2/jwks`): `kty=RSA`, 2048-bit modulus, `e=AQAB`, random `kid`**, regenerated on every start | **High** | Ephemeral, in-memory key: tokens become invalid on restart and aren't shared across nodes. A quantum adversary holding the public key could forge tokens. |
| 2.3 | JWT signature algorithm | (Spring Authorization Server default) | **Observed access-token header: `{"alg":"RS256"}`** | **High** | Metadata also advertises DPoP algs `RS256…PS512, ES256…ES512` (all RSA/ECDSA). Evidence: `/.well-known/oauth-authorization-server`. |
| 2.4 | Client authentication | `AuthorizationServerConfig.java:250` | `ClientAuthenticationMethod.NONE` (public clients + PKCE `S256`) | Low | PKCE uses SHA-256. |
| 2.5 | Tenant resolution from bearer token | `fineract-security/src/main/java/org/apache/fineract/infrastructure/security/filter/TenantAwareAuthenticationFilter.java:47` | `JWTParser.parse(token)` (Nimbus), explicitly **not validated** before reading the `tenant` claim | — | Signature is verified later by the resource-server filter; listed because any JWT-alg migration must keep this pre-parse path consistent. |
| 2.6 | Default OAuth client | `fineract-provider/src/main/resources/application.properties:38-42` | `frontend-client`, grants `authorization_code,refresh_token`, redirect `http://localhost:3000/callback` | — | Informational. |

## 3. Password hashing and secrets at rest

| # | What | File:line | Algorithm / parameters | Quantum risk | Notes |
|---|---|---|---|---|---|
| 3.1 | User password encoder | `fineract-provider/src/main/java/org/apache/fineract/infrastructure/core/config/SecurityConfig.java:466-467`; `AuthorizationServerConfig.java:232-233` | `PasswordEncoderFactories.createDelegatingPasswordEncoder()`: **bcrypt** for new hashes; also accepts legacy `{SHA-256}`, `{MD5}`, `{noop}`, etc. | Low (bcrypt) | Wired through `DefaultPlatformPasswordEncoder` (`fineract-provider/.../core/domain/DefaultPlatformPasswordEncoder.java:28-35`). |
| 3.2 | Seeded admin/user passwords | `fineract-provider/src/main/resources/db/changelog/tenant/parts/0002_initial_data.xml:1178-1179` | `{SHA-256}{1}5787…c63a`: Spring `MessageDigestPasswordEncoder`, **one round of SHA-256, salt = user id** | Medium | **Observed in DB:** `mifos`, `system`, `interopUser` all stored as `{SHA-256}{<id>}…`. Fast unsalted-equivalent hash; classically weak, and Grover further reduces preimage cost. They're upgraded to bcrypt only when the password is changed. |
| 3.3 | Tenant DB password encryption | `fineract-core/src/main/java/org/apache/fineract/infrastructure/security/utils/EncryptionUtil.java:42,67` (cipher), `:91-94` (KDF) | **AES-256-CBC/PKCS5Padding**; key = **PBKDF2-HMAC-SHA1**, 65,536 iterations, 16-byte random salt and IV | Low | AES-256 retains ~128-bit security under Grover. CBC without a MAC (no integrity). PBKDF2-SHA1 is dated but not a quantum concern at this iteration count. |
| 3.4 | Cipher transformation config | `fineract-provider/src/main/resources/application.properties:54`; `fineract-core/.../core/service/database/DatabasePasswordEncryptor.java:35` | `fineract.tenant.encrytion="AES/CBC/PKCS5Padding"` (sic) | Low | Configurable per deployment. |
| 3.5 | Master password (KDF input) and its hash | `application.properties:53` (`FINERACT_DEFAULT_TENANTDB_MASTER_PASSWORD:fineract`), `:206` (`FINERACT_DEFAULT_MASTER_PASSWORD:fineract`); hash via `DatabasePasswordEncryptor.java:82,90` | Environment variable, falling back to hardcoded default `fineract`; stored hash = **bcrypt** | Low | Classical: the default master password makes 3.3 trivially decryptable. |
| 3.6 | OWASP ESAPI encryptor config | `fineract-provider/src/main/resources/ESAPI.properties:222-224,263,314,316,332` | AES/CBC, **128-bit** key, SHA-512 hash, **`SHA1withDSA` signatures**, HMAC-SHA256 KDF | Medium (if used) | ESAPI is on the classpath (`fineract-provider/dependencies.gradle:181`, `fineract-security/dependencies.gradle:66`) but no Fineract code calls `ESAPI.encryptor()`. Dormant config, but DSA would be High if activated. |

## 4. Outbound TLS clients

| # | What | File:line | Algorithm / parameters | Quantum risk | Notes |
|---|---|---|---|---|---|
| 4.1 | Shared OkHttp client (hooks, etc.) | `fineract-provider/src/main/java/org/apache/fineract/infrastructure/core/config/OkHttp3Config.java:50-70` | `SSLContext.getInstance("TLS")`, **trust-all `X509TrustManager` + hostname verifier `true`** when `insecure-http-client` is set | High | **Enabled by default:** `application.properties:220` `fineract.insecure-http-client=${FINERACT_INSECURE_HTTP_CLIENT:true}`. JDK-default (EC)DHE. Classical MITM. |
| 4.2 | Webhook processor | `fineract-provider/src/main/java/org/apache/fineract/infrastructure/hooks/processor/ProcessorHelper.java:67,93-95` | Same trust-all `SSLContext("TLS")`, gated by `-Dfineract.insecureHttpClient` | High | Off unless the system property is set. |
| 4.3 | Template merge URL fetch | `fineract-provider/src/main/java/org/apache/fineract/template/service/TemplateMergeService.java:159` → `template/service/TrustModifier.java:63-64,84` | **Unconditional** trust-all `SSLContext("TLS")` + permissive hostname verifier | High | Always on; sends `Authorization: Basic` over unverified TLS. |
| 4.4 | SMTP (report mailing, campaigns) | `fineract-provider/.../reportmailingjob/service/ReportMailingJobEmailServiceImpl.java:94-96`; `.../campaigns/email/service/EmailMessageJobEmailServiceImpl.java:82` | `mail.smtp.starttls.enable=true`; `mail.smtp.ssl.trust=<configured host>` | High | STARTTLS with JDK-default (EC)DHE; `ssl.trust` pins trust by hostname rather than validating the chain. |
| 4.5 | Database connection | `fineract-provider/src/main/resources/application.properties:405` | JDBC URL from environment; no `ssl`/`sslmode` set by default | — | Plaintext to DB unless the operator adds TLS params. Any added TLS would inherit JDK defaults. |
| 4.6 | Java client SDK | `fineract-client/src/main/java/org/apache/fineract/client/util/FineractClient.java:485-508` | Optional `insecure(true)`: trust-all, `SSLContext.getInstance("SSL")` | High | Client library; opt-in. |
| 4.7 | Feign client SDK | `fineract-client-feign/src/main/java/org/apache/fineract/client/feign/FineractFeignClientConfig.java:134-135,193-197` | Optional `disableSslVerification`: trust-all `SSLContext("TLS")` | High | Client library; opt-in. |

## 5. Randomness, OTP, signing, misc

| # | What | File:line | Algorithm / parameters | Quantum risk | Notes |
|---|---|---|---|---|---|
| 5.1 | 2FA OTP generation | `fineract-security/src/main/java/org/apache/fineract/infrastructure/security/service/RandomOTPGenerator.java:27,36` | `SecureRandom` token (delivered by SMS/email; not TOTP/HMAC) | Low | — |
| 5.2 | Random password generation | `fineract-core/src/main/java/org/apache/fineract/infrastructure/security/service/RandomPasswordGenerator.java:26,36` | `SecureRandom`, lowercase a-z only | Low | Small alphabet (classical entropy concern). |
| 5.3 | GCM push sender | `fineract-provider/src/main/java/org/apache/fineract/infrastructure/gcm/domain/Sender.java:92` | `SecureRandom` (backoff jitter); HTTPS to Google via JDK TLS | Low / High (transport) | Transport inherits JDK-default (EC)DHE. |
| 5.4 | Release artifact signing (build tooling) | `buildSrc/src/main/groovy/org/apache/fineract/gradle/service/GpgService.groovy:107` | BouncyCastle OpenPGP, signer key algorithm from the releaser's key (typically RSA), **digest `PGPUtil.SHA1`** | High | Long-lived signatures over release artifacts. SHA-1 digest is also a classical collision weakness. |
| 5.5 | Image/document Base64 | `fineract-core/.../core/domain/Base64EncodedImage.java`, `fineract-document/.../contentstore/processor/Base64*ContentProcessor.java` | Base64 encoding only | — | Not cryptography; listed to show it was reviewed. |
| 5.6 | Kafka / ActiveMQ / S3 | `application.properties` (messaging, `fineract.report.export.s3.*`) | No TLS/SASL settings in shipped defaults; MSK IAM jar on classpath | — | Any TLS here would come from the operator's config and the JDK defaults. |

## Top risks (ranked for PQC planning)

1. **TLS key exchange is classical-only (1.3).** Every HTTPS session negotiates X25519 by default (also P-256/384/521 and FFDHE). Captured traffic, including basic-auth credentials and financial data, is exposed to harvest-now-decrypt-later. JDK 21 offers no hybrid ML-KEM group, so this needs a JDK upgrade or a PQ-capable TLS terminator in front of Fineract.
2. **Server identity is RSA-2048 from a committed, expired, self-signed JKS keystore (1.5, 1.6, 1.8).** It's quantum-vulnerable, and classically already compromised: the private key is public in git, and the store password defaults to `openmf`.
3. **OAuth2 access tokens are RS256 with an ephemeral RSA-2048 key (2.2, 2.3).** They'd be forgeable by a quantum adversary. The key is also regenerated per restart, with no configurable `JWKSource` to rotate to PQ or hybrid signatures.
4. **Outbound TLS trusts everything by default (4.1, 4.3, plus 1.10).** `fineract.insecure-http-client=true` by default, and template fetches always trust-all. Until certificates are validated, upgrading the key exchange buys little, because an active MITM wins regardless.
5. **Release signatures use SHA-1 over (typically) RSA keys (5.4), and seeded users' passwords are single-round SHA-256 keyed by user id (3.2).** These are the long-lived artifacts most exposed to future attacks.

## What this inventory doesn't cover

- Transitive library internals (Tomcat, Spring, Nimbus, AWS SDK, Kafka client) beyond the defaults observed on the wire.
- Operator-supplied config (custom keystores, DB/Kafka TLS, external IdPs). Only shipped defaults were assessed.
- The external-WAR Tomcat config `docker/server.xml` was reviewed statically only. The Jib image and the `docker-compose-development.yml` / `docker-compose-postgresql.yml` deployments were run and probed. The image serves the same committed `keystore.jks` (same SHA-256 certificate fingerprint) with the same JDK-21 TLS defaults.
- PQ group support on the server. Neither the JDK 21 server nor the OpenSSL 3.0.13 client can negotiate ML-KEM, so its absence is inferred from the JDK version, not probed.
