# AGENTS.md

## Cursor Cloud specific instructions

### Product Overview

Apache Fineract is an open-source core banking platform (Java 21, Spring Boot 3.5.13, Gradle 8.14.3). It's a single deployable artifact (`fineract-provider`) built from a multi-module Gradle project.

### Required Services

| Service | Purpose | How to Start |
|---------|---------|--------------|
| PostgreSQL 16+ | Data store (tenant DB + default tenant) | `sudo pg_ctlcluster 16 main start` |
| Fineract Server | Core banking API (port 8443) | `./gradlew devRun` |

### Network Requirements (CRITICAL)

This project's Gradle build requires access to `plugins.gradle.org` (Gradle Plugin Portal) which hosts 20+ plugins used by the build. If this domain is blocked by network restrictions, the build **cannot compile from source**. The following domains must be accessible:

- `plugins.gradle.org` (HTTPS, port 443) — Gradle Plugin Portal (required for 20+ build plugins)
- `services.gradle.org` (HTTPS, port 443) — Gradle distribution downloads
- `repo.maven.apache.org` (HTTPS, port 443) — Maven Central (dependencies)

### Database Setup

PostgreSQL databases required:
```bash
# Start PostgreSQL
sudo pg_ctlcluster 16 main start

# Create databases (if not exist)
PGPASSWORD=postgres psql -U root -h localhost -c "CREATE DATABASE fineract_tenants;" 2>/dev/null || true
PGPASSWORD=postgres psql -U root -h localhost -c "CREATE DATABASE fineract_default;" 2>/dev/null || true
```

PostgreSQL credentials:
- User: `root` (superuser), Password: `postgres`
- User: `postgres` (superuser), Password: `postgres`

### Environment Variables for Running Fineract

```bash
export FINERACT_DEFAULT_TENANTDB_PORT=5432
export FINERACT_HIKARI_DRIVER_SOURCE_CLASS_NAME=org.postgresql.Driver
export FINERACT_HIKARI_JDBC_URL=jdbc:postgresql://localhost:5432/fineract_tenants
export POSTGRES_PASSWORD=postgres
export FINERACT_HIKARI_PASSWORD=$POSTGRES_PASSWORD
export FINERACT_DEFAULT_TENANTDB_PWD=$POSTGRES_PASSWORD
```

### Running the Server

```bash
./gradlew devRun
```

The server listens on `https://localhost:8443/fineract-provider/` with default credentials `mifos:password`.

### Running Tests

See `CONTRIBUTING.md` for complete testing instructions. Summary:
- Unit tests: `./gradlew test -x :twofactor-tests:test -x :oauth2-tests:test -x :integration-tests:test`
- Lint/format: `./gradlew spotlessCheck` or `./gradlew spotlessApply`
- Checkstyle: runs automatically during `build`

### Health Check

```bash
curl --insecure https://localhost:8443/fineract-provider/actuator/health
```

### Authenticated API Call

```bash
curl --insecure \
  https://localhost:8443/fineract-provider/api/v1/clients \
  --header 'Content-Type: application/json' \
  --header 'Fineract-Platform-TenantId: default' \
  --header 'Authorization: Basic bWlmb3M6cGFzc3dvcmQ='
```
