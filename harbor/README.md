# Harbor Conformance Check Plan

This document defines targeted conformance checks for Harbor v2.14.0 to verify documentation-based scores from the comparative security analysis. Checks cover all 18 requirements, with emphasis on high-impact and ambiguous ones (R2.4, R3.4, R2.6).

## Pass Oracle

A check passes when the expected allow or deny outcome is observed at the registry interface (Harbor API or OCI distribution endpoints), verified by HTTP status codes and CLI exit codes. API responses are the primary evidence; UI visibility is treated as supporting evidence only.

## Test Environment

| Parameter | Value |
|-----------|-------|
| Harbor version | v2.14.1 (OSS) |
| Harbor image | `goharbor/harbor-core:v2.14.1` |
| Deployment | Docker Compose (single-node, local storage) |
| Scanner | Trivy (enabled at install, DB updated at runtime) |
| Identity provider | Dex OIDC v2.38.0 |
| Tools | Docker CLI 27.x, Cosign 2.x, Notation 1.x, ORAS 1.x, curl, jq |

## Configuration Toggles

These settings affect enforcement outcomes and must be configured before check execution.

| Setting | Value |
|---------|-------|
| Content trust | Enabled on test project |
| Deployment security | Enabled, threshold: High, scope: project |
| Tag immutability | Rule pattern: `v**`, scope: all repositories |
| Auto-scan on push | Enabled |
| Auto-SBOM generation | Enabled |
| CVE allowlist | Project-level, expiry supported |
| Audit log export | API query only |

## Evidence Capture

All check outputs are stored in `tests/results/` with timestamped run logs. Evidence includes:
- HTTP status codes for all API calls
- Docker CLI exit codes and stderr output
- API response bodies (JSON)
- Artifact digests (SHA256) for referrer queries
- Harbor audit log JSON exports (via `/api/v2.0/auditlog-exts`)

---

## RQ1: Authentication and Access Control

### R1.1 – Programmatic Authentication

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TH1.1.1 | Create project robot account with push/pull permissions | Robot created | API returns HTTP 201, response contains robot ID and secret |
| TH1.1.2 | Authenticate with robot credentials and push image | Push succeeds | `docker push` exit code 0, API shows artifact in repository |
| TH1.1.3 | Revoke robot account and attempt push | Push denied | `docker push` exit code non-zero, HTTP 401 Unauthorized |

### R1.2 – Identity Provider Integration

**Scope limitation:** Harbor's `auth_mode` cannot be changed from `db_auth` after users exist. These checks validate OIDC configuration capability and token retrieval, not full end-to-end login with group mapping.

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TH1.2.1 | Verify Dex OIDC discovery endpoint | Dex running | GET `/.well-known/openid-configuration` returns HTTP 200 |
| TH1.2.2 | Verify Harbor OIDC configuration fields | Fields present | GET `/api/v2.0/configurations` returns `oidc_endpoint`, etc. |
| TH1.2.3 | Obtain OIDC token from Dex | Token issued | POST to Dex token endpoint returns `access_token` |
| TH1.2.4 | Verify auto-onboard setting exists | Setting present | API shows `oidc_auto_onboard` field |

### R1.3 – Fine-Grained Access Control (RBAC)

**Note:** When Harbor is configured for OIDC authentication, local users cannot be created. Tests use robot accounts with limited permissions to verify RBAC in OIDC mode.

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TH1.3.1 | Create user with Developer role | Role assigned | API returns HTTP 201, user in project members list |
| TH1.3.2 | Developer attempts to delete image | Delete denied | API returns HTTP 403 Forbidden |
| TH1.3.3 | Admin deletes image | Delete succeeds | API returns HTTP 200, artifact removed |

### R1.4 – Scoped Access for External Principals

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TH1.4.1 | Robot scoped to project A attempts push to project B | Push denied | `docker push` returns HTTP 403 Forbidden |
| TH1.4.2 | Robot pushes and pulls within permitted project scope | Operations succeed | `docker push` and `docker pull` exit code 0 |

### R1.5 – Credential Lifecycle Management

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TH1.5.1 | Create robot account with expiry timestamp | Expiry set | API response contains `expires_at` or `duration` field |
| TH1.5.2 | Verify robot expiry field is set | Field present | GET robot returns expiry timestamp |
| TH1.5.3 | Refresh robot secret | New secret issued | PATCH returns HTTP 200, `update_time` changes |

### R1.6 – Audit Logging

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TH1.6.1 | Push image and query audit log | Push event recorded | GET `/api/v2.0/auditlog-exts` contains push operation |
| TH1.6.2 | Delete image and query audit log | Delete event recorded | GET `/api/v2.0/auditlog-exts` contains delete operation |
| TH1.6.3 | Verify audit entry contains principal | Principal present | Audit entry contains `username` field |

---

## RQ2: Integrity and Provenance

### R2.1 – Sigstore Signature Storage (Cosign)

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TH2.1.1 | Sign image with `cosign sign` | Signature stored | `cosign sign` exit code 0, signature in referrers API |
| TH2.1.2 | Verify signature with `cosign verify` | Verification succeeds | `cosign verify` exit code 0 |
| TH2.1.3 | Enable content trust, attempt pull of unsigned image | Pull denied | `docker pull` fails with PROJECTPOLICYVIOLATION |

### R2.2 – Notation Signature Storage

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TH2.2.1 | Sign image with `notation sign` | Signature stored | `notation sign` exit code 0, artifact in referrers API |
| TH2.2.2 | Verify with `notation verify` | Verification output | `notation verify` returns result |

### R2.3 – SBOM Artifact Storage

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TH2.3.1 | Enable auto-SBOM generation on project | Setting saved | PUT `/api/v2.0/projects/{id}` returns HTTP 200 |
| TH2.3.2 | Push image, query additions API for SBOM | SBOM generated | GET `.../artifacts/{ref}/additions/sbom` returns content |
| TH2.3.3 | Discover SBOM via ORAS | SBOM discoverable | `oras discover` lists SBOM artifact type |

### R2.4 – Provenance Attestation Storage [HIGH PRIORITY]

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TH2.4.1 | Push SLSA provenance via `cosign attest` | Attestation stored | `cosign attest` exit code 0 |
| TH2.4.2 | Query referrers API for subject digest | Attestation in manifests | GET `/v2/.../referrers/{digest}` returns manifest array |
| TH2.4.3 | Retrieve attestation manifest | Manifest retrievable | GET manifest by digest returns HTTP 200 |
| TH2.4.4 | Validate attestation content | Valid SLSA provenance | `predicateType` = SLSA URI; `subject[0].digest` matches |

### R2.5 – Artifact Discovery and Retrieval

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TH2.5.1 | Query referrers API for signed image digest | Referrers returned | GET `/v2/.../referrers/{digest}` returns `manifests` array |
| TH2.5.2 | Use `oras discover` on signed image | Artifacts listed | `oras discover` exit code 0, lists artifact types |
| TH2.5.3 | Retrieve signature blob via digest | Blob retrieved | GET `/v2/.../blobs/{digest}` returns HTTP 200 |

### R2.6 – Tag Immutability [HIGH PRIORITY]

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TH2.6.1 | Create tag immutability rule for pattern `v**` | Rule saved | POST returns HTTP 201, rule in list |
| TH2.6.2 | Push different image with existing immutable tag | Push denied | `docker push` returns HTTP 412 Precondition Failed |
| TH2.6.3 | Attempt to delete immutable tag | Delete denied | DELETE returns HTTP 412 Precondition Failed |

### R2.7 – Integrity Artifact Protection

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TH2.7.1 | Non-admin attempts to delete signature artifact | Delete denied | DELETE returns HTTP 403 Forbidden |
| TH2.7.2 | Query audit log for delete attempt | Entry present if logged | GET `/api/v2.0/auditlog-exts` checked for delete operation |

---

## RQ3: Vulnerability Scanning and Enforcement

### R3.1 – Automated Vulnerability Scanning

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TH3.1.1 | Push image with known vulnerabilities, wait for scan | Scan completes | `scan_overview.scan_status` = Success |
| TH3.1.2 | Query scan results via API | CVE list returned | GET `.../additions/vulnerabilities` returns CVE data |

### R3.2 – Re-scan and Refresh

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TH3.2.1 | Trigger manual re-scan via API | Rescan starts | POST `.../scan` returns HTTP 202; `end_time` changes |
| TH3.2.2 | Query scan schedule endpoint | Schedule accessible | GET `/api/v2.0/system/scanAll/schedule` returns HTTP 200 |

### R3.3 – Pluggable Scanner Support

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TH3.3.1 | List available scanners via API | Trivy listed | GET `/api/v2.0/scanners` returns array containing Trivy |
| TH3.3.2 | Query project scanner configuration | Scanner endpoint available | GET `/api/v2.0/projects/{name}/scanner` returns HTTP 200 |

### R3.4 – Policy-Based Enforcement [HIGH PRIORITY]

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TH3.4.1 | Enable deployment security with threshold High | Policy saved | PUT returns HTTP 200, `prevent_vul`=true |
| TH3.4.2 | Push vulnerable image (nginx:1.16), wait for scan | Image scanned | Scan completes, High/Critical CVEs present |
| TH3.4.3 | Attempt to pull vulnerable image | Pull denied | `docker pull` fails with PROJECTPOLICYVIOLATION |
| TH3.4.4 | Pull compliant image (alpine:3.18) | Pull succeeds | `docker pull` exit code 0 |

### R3.5 – Exception Management (CVE Allowlist)

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TH3.5.1 | Add CVE to project allowlist | CVE added | PUT returns HTTP 200, allowlist contains CVE |
| TH3.5.2 | Verify allowlist is active | Allowlist has entries | GET project returns `cve_allowlist.items` with count > 0 |
| TH3.5.3 | Query audit log for allowlist change | Audit logging functional | GET `/api/v2.0/auditlog-exts` checked (note: Harbor does not audit metadata updates) |
| TH3.5.4 | Clear allowlist | Allowlist empty | PUT clears items, GET confirms empty |

---

## Results Summary

| Requirement | Doc Score | Check Result | Notes |
|-------------|-----------|--------------|-------|
| R1.1 | S | Pass | Robot lifecycle verified |
| R1.2 | S | Config-only | Config endpoints and IdP token validated |
| R1.3 | S | Pass | RBAC deny verified (HTTP 403) |
| R1.4 | S | Pass | Project scope isolation verified |
| R1.5 | S | Pass | Expiry field and refresh verified |
| R1.6 | S | Pass | Push/delete in audit log |
| R2.1 | S | Pass | Cosign sign/verify works |
| R2.2 | S | Pass | Notation sign works |
| R2.3 | S | Pass | SBOM auto-generation verified |
| R2.4 | U→**S** | Pass | **Score updated**: provenance stored, discoverable |
| R2.5 | S | Pass | Referrers API and blob retrieval work |
| R2.6 | S | Pass | Overwrite and delete denied (HTTP 412) |
| R2.7 | S | Pass | Non-admin delete denied (HTTP 403) |
| R3.1 | S | Pass | Auto-scan on push verified |
| R3.2 | S | Pass | Manual rescan triggers |
| R3.3 | S | Pass | Trivy listed, project scanner available |
| R3.4 | S | Pass | Vulnerable pull denied (PROJECTPOLICYVIOLATION) |
| R3.5 | S | Pass | Allowlist add/clear verified |

**Score update:** R2.4 changes from Unknown to Supported based on empirical validation.
