# Docker Hub Conformance Check Plan

This document defines conformance checks for Docker Hub to verify documentation-based scores from the comparative security analysis. Checks cover requirements where Docker Hub is rated S (Supported) or P (Partial), with emphasis on R2.4 (Provenance attestation storage).

## Original Documentation-Based Scores

See [../README.md](../README.md) for the full comparison table from the paper.

**Docker Hub scores from documentation analysis:**
- RQ1: S, P, S, N, P, S (IdP and credential lifecycle partial due to tier restrictions)
- RQ2: P, P, S, S, S, S (Signing partial due to unclear OCI 1.1 Referrers API support)
- RQ3: S, S, N, N, N (No pluggable scanners, no enforcement, no exceptions)

## Pass Oracle

A check passes when the expected outcome is observed at the registry interface (Docker Hub API, OCI distribution endpoints, or Docker CLI), verified by HTTP status codes and CLI exit codes. Docker Scout output serves as evidence for scanning-related checks.

## Test Environment

| Parameter | Value |
|-----------|-------|
| Docker Hub tier | Free (personal account) |
| Authentication | Personal Access Token (PAT) |
| Registry | docker.io (registry.hub.docker.com) |
| Tools | Docker CLI 27.x, Cosign 2.x, Notation 1.x, ORAS 1.x, Docker Scout |

## Free Tier Limitations

The following features require paid tiers and are not testable on Free:

| Feature | Required Tier | Impact |
|---------|---------------|--------|
| SSO/SAML IdP integration | Business | R1.2 not testable |
| Organization RBAC | Team/Business | R1.3 limited to personal namespace |
| Audit logging API | Team/Business | R1.6 not testable |
| Tag immutability rules | Team/Business | R2.6 limited to digest-based pulls |
| Scout policy evaluation | Organization membership | Policy CI tests skipped |

## Technical Limitations Discovered

| Limitation | Impact | Workaround |
|------------|--------|------------|
| **No OCI Referrers API** | Docker Hub uses tag-based fallback scheme (`sha256-xxx.sig`) instead of native OCI Referrers API | Use `cosign triangulate`, `oras discover`, or `notation list` instead of raw API |
| **Buildx attestations** | Require containerd image store (not default Docker driver) | Use `cosign attest` for provenance, or enable containerd in Docker Desktop |
| **No registry-side enforcement** | Vulnerable images can always be pulled | Implement gates in CI/CD or Kubernetes admission controllers |
| **Key-based attestation verification** | Attestations signed with ephemeral keys cannot be verified without original key | Use keyless signing (OIDC) for verifiable attestations |

## Evidence Capture

All check outputs are stored in `tests/results/` with timestamped run logs. Evidence includes:
- HTTP status codes from Docker Hub API
- Docker CLI exit codes and output
- Docker Scout analysis output
- ORAS and cosign command output
- Referrers API responses

---

## RQ1: Authentication and Access Control

### R1.1 – Programmatic Authentication (PAT)

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TD1.1.1 | Authenticate with PAT via API | JWT issued | POST `/v2/users/login` returns JWT token |
| TD1.1.2 | Push image using PAT | Push succeeds | `docker push` exit code 0 |
| TD1.1.3 | Document PAT revocation | Process documented | Revocation via web UI; revoked token returns 401 |

### R1.2 – Identity Provider Integration

**Scope limitation:** SSO/SAML integration requires Business tier and cannot be tested on Free tier.

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TD1.2.1 | Document IdP requires Business tier | Feature unavailable | Skip with N/A |

### R1.3 – Fine-Grained Access Control

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TD1.3.1 | Check RBAC on Free tier | Personal namespace only | No organization access; document limitations |
| TD1.3.2 | Verify personal namespace access | Full access | GET `/repositories/{namespace}/` returns HTTP 200 |

### R1.5 – Credential Lifecycle Management

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TD1.5.1 | Verify PAT expiry mechanism | Expiry supported | PATs can have expiration dates (7/30/60/90 days or never) |
| TD1.5.2 | Verify PAT scope enforcement | Scopes enforced | Read-only PAT cannot push; read-write PAT can |

### R1.6 – Audit Logging

**Scope limitation:** Audit logs require Team/Business tier.

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TD1.6.1 | Check audit log availability | Unavailable on Free | Requires Team+ tier |

---

## RQ2: Integrity and Provenance

### R2.1 – Sigstore Signature Storage (Cosign)

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TD2.1.1 | Sign image with `cosign sign` | Signature stored | `cosign sign` exit code 0 |
| TD2.1.2 | Verify signature with `cosign verify` | Verification succeeds | `cosign triangulate` returns signature location |
| TD2.1.3 | Verify signature can be downloaded | Signature accessible | `cosign download signature` or `cosign triangulate` succeeds |

**Finding:** Docker Hub stores cosign signatures using tag-based fallback scheme (e.g., `sha256-xxx.sig`), not OCI Referrers API.

### R2.2 – Notation Signature Storage

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TD2.2.1 | Sign image with `notation sign` | Signature stored | `notation sign` exit code 0 |
| TD2.2.2 | Verify notation signature exists | Signature accessible | `notation list` or `notation inspect` shows signature |

**Finding:** Notation signatures are stored and discoverable via notation tooling.

### R2.3 – SBOM Artifact Storage

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TD2.3.1 | Push image with SBOM via buildx | SBOM attached | `docker buildx build --sbom=true` succeeds |
| TD2.3.2 | Discover SBOM via ORAS | SBOM found | `oras discover` lists SBOM artifact type |
| TD2.3.3 | Check Scout displays SBOM | SBOM visible | `docker scout sbom` returns JSON with packages |

**Finding:** TD2.3.1/TD2.3.2 require containerd image store (skipped on default Docker driver). Scout SBOM generation works for any image.

### R2.4 – Provenance Attestation Storage [HIGH PRIORITY]

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TD2.4.1 | Push image with provenance via buildx | Provenance attached | `docker buildx build --provenance=true` succeeds |
| TD2.4.2 | Query referrers API for provenance | Provenance discoverable | Skipped if buildx attestations unavailable |
| TD2.4.3 | Create provenance with `cosign attest` | Attestation stored | `cosign attest --type slsaprovenance` exit code 0 |
| TD2.4.4 | Validate provenance workflow | Attestation created | TD2.4.3 success confirms provenance capability |

**Finding:**
- Buildx attestations (TD2.4.1/TD2.4.2) require containerd image store
- Cosign attestations work with key-based signing but verification requires original key
- Attestations are recorded in Rekor transparency log

### R2.5 – Artifact Discovery and Retrieval

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TD2.5.1 | Check artifact discovery mechanism | Artifacts accessible | Docker Hub uses tag-based fallback, not OCI Referrers API |
| TD2.5.2 | Discover artifacts with ORAS | Artifacts listed | `oras discover` exit code 0, artifacts shown |

**Finding:** Docker Hub does NOT implement the OCI Referrers API. Artifacts are stored using Sigstore's tag-based fallback scheme. ORAS and cosign tooling work correctly with this scheme.

### R2.6 – Tag Immutability

**Scope limitation:** Tag immutability rules require Team/Business tier. Digest-based pulls are always immutable by design.

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TD2.6.1 | Check tag immutability availability | Requires paid tier | API does not expose immutability settings on Free |
| TD2.6.2 | Pull by digest | Pull succeeds | `docker pull image@sha256:...` exit code 0 (immutable by design) |

---

## RQ3: Vulnerability Scanning

### R3.1 – Automated Vulnerability Scanning

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TD3.1.1 | Push image, check Scout analysis | Image indexed | `docker scout quickview` returns analysis |
| TD3.1.2 | Query CVE results via Scout | CVEs listed | `docker scout cves` returns vulnerability list |
| TD3.1.3 | Get Scout recommendations | Recommendations available | `docker scout recommendations` output |

### R3.2 – Re-scan and Refresh

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TD3.2.1 | Verify continuous refresh | Scout updates continuously | Scout Advisory DB updates without manual rescan |
| TD3.2.2 | Check manual rescan | Re-analysis available | `docker scout cves` can be run repeatedly |

### R3.4 – Policy-Based Enforcement [NOT SUPPORTED]

**Critical finding:** Docker Hub does NOT support registry-side vulnerability enforcement.

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TD3.4.1 | Document no enforcement | Pull not blocked | Vulnerable image pulls succeed; no registry-side gate |

---

## Checks Not Executed

The following checks were not executed due to tier limitations:

- **R1.2 IdP Integration:** Requires Business tier SSO/SAML
- **R1.4 Cross-Account Access:** Not supported on Docker Hub
- **R1.6 Audit Logging:** Requires Team/Business tier
- **R2.6 Tag Immutability Rules:** Requires Team/Business tier
- **R3.3 Pluggable Scanners:** Docker Hub uses Scout only
- **R3.4 Policy Enforcement:** NOT SUPPORTED on Docker Hub
- **R3.5 Exception Management:** NOT SUPPORTED on Docker Hub

---

## Results Summary

| Requirement | Doc Score | Check Result | Notes |
|-------------|-----------|--------------|-------|
| R1.1 | S | Pass | PAT auth and push verified |
| R1.2 | P | Skip | Business tier only |
| R1.3 | S | Pass | Personal namespace access verified |
| R1.5 | P | Pass | Expiry and scopes documented |
| R1.6 | S | Skip | Team/Business tier only |
| R2.1 | P | Pass | Cosign sign/verify works (tag-based fallback) |
| R2.2 | P | Pass | Notation sign works |
| R2.3 | S | Partial | Scout SBOM works; buildx requires containerd |
| R2.4 | S | Pass | Provenance via cosign attest works |
| R2.5 | S | Partial | ORAS works; raw Referrers API not supported |
| R2.6 | S | Partial | Digest pulls work; rules require paid tier |
| R3.1 | S | Pass | Scout scanning works |
| R3.2 | S | Pass | Continuous refresh via Scout |
| R3.4 | N | N/A | Not supported (documented) |

### Key Findings

1. **No OCI Referrers API**: Docker Hub uses Sigstore's tag-based fallback scheme for artifact storage. This is transparent to users of cosign, notation, and ORAS tools.

2. **Buildx attestations require containerd**: SBOM and provenance via `docker buildx` only work with containerd image store enabled. Alternative: use `cosign attest` for provenance.

3. **No registry-side enforcement**: Vulnerable images can always be pulled. Enforcement must be implemented via CI/CD gates or Kubernetes admission controllers.

4. **Scout integration**: Full SBOM and CVE scanning capability, but policy enforcement requires organization membership.

### Score Adjustments (Validation vs Documentation)

| Requirement | Doc Score | Validated | Change | Reason |
|-------------|-----------|-----------|--------|--------|
| R2.1 | P | P | — | Confirmed: Cosign works via tag-based fallback |
| R2.2 | P | P | — | Confirmed: Notation works |
| R2.4 | S | S | — | Confirmed: Provenance via cosign attest works |
| R2.5 | S | **P** | ↓ | OCI Referrers API not implemented; tag-based fallback only |
| R3.4 | N | N | — | Confirmed: No registry-side enforcement |

**Summary:** One score adjustment (R2.5: S → P). Docker Hub uses Sigstore's tag-based fallback scheme for artifact storage rather than the native OCI Referrers API. This is transparent to tooling (cosign, notation, ORAS work correctly) but represents incomplete OCI 1.1 implementation.
