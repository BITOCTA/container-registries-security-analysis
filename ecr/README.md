# AWS ECR Conformance Check Plan

This document defines conformance checks for Amazon Elastic Container Registry (ECR) to verify documentation-based scores from the comparative security analysis. Checks cover all requirements with emphasis on AWS-specific implementations.

## Pass Oracle

A check passes when the expected outcome is observed at the registry interface (ECR API, OCI distribution endpoints, or AWS CLI), verified by HTTP status codes and CLI exit codes. CloudTrail events serve as evidence for audit-related checks.

## Test Environment

| Parameter | Value |
|-----------|-------|
| ECR type | Private registry |
| Authentication | AWS IAM credentials |
| Region | Configurable via AWS_REGION |
| Scanner | Basic (Clair) or Enhanced (Amazon Inspector) |
| Tools | Docker CLI 27.x, AWS CLI 2.x, Cosign 2.x, Notation 1.x, ORAS 1.x |

## ECR-Specific Considerations

| Feature | Implementation |
|---------|---------------|
| Authentication | 12-hour tokens via `aws ecr get-login-password` |
| RBAC | IAM policies and repository policies |
| Audit logging | AWS CloudTrail |
| Scanning | Basic (on-push) or Enhanced (continuous via Inspector) |
| Enforcement | External only (EventBridge, Lambda, admission controllers) |

## Evidence Capture

All check outputs are stored in `tests/results/` with timestamped run logs. Evidence includes:
- AWS CLI exit codes and output
- ECR API responses (JSON)
- Docker CLI exit codes
- CloudTrail event queries
- Scan findings from ECR API

---

## RQ1: Authentication and Access Control

### R1.1 – Programmatic Authentication

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TE1.1.1 | Authenticate to ECR using AWS CLI | Login succeeds | `aws ecr get-login-password` returns token |
| TE1.1.2 | Push image using programmatic credentials | Push succeeds | `docker push` exit code 0 |

### R1.2 – Identity Provider Integration

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TE1.2.1 | Document IAM Identity Center integration | IdP options documented | SAML, OIDC, and IAM Identity Center supported |

### R1.3 – Fine-Grained Access Control (IAM)

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TE1.3.1 | Verify IAM policy-based RBAC | Access controlled | `ecr:*` actions controlled by IAM policies |
| TE1.3.2 | Set repository-level access policy | Policy saved | `aws ecr set-repository-policy` succeeds |

### R1.4 – Cross-Account Access

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TE1.4.1 | Document cross-account access mechanism | Mechanism documented | Repository policies can grant cross-account access |

### R1.5 – Credential Lifecycle Management

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TE1.5.1 | Query ECR authorization token expiry | 12-hour expiry | `expiresAt` field in token response |
| TE1.5.2 | Verify token refresh mechanism | Refresh works | New token obtained via AWS CLI |

### R1.6 – Audit Logging (CloudTrail)

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TE1.6.1 | Generate ECR audit events | Events generated | CreateRepository, DeleteRepository logged |
| TE1.6.2 | Query CloudTrail for ECR events | Events queryable | `aws cloudtrail lookup-events` returns ECR events |

---

## RQ2: Integrity and Provenance

### R2.1 – Sigstore Signature Storage (Cosign)

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TE2.1.1 | Sign image with `cosign sign` | Signature stored | `cosign sign` exit code 0 |
| TE2.1.2 | Verify signature with `cosign verify` | Verification succeeds | `cosign verify` exit code 0 |

### R2.2 – Notation Signature Storage

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TE2.2.1 | Sign image with `notation sign` | Signature stored | `notation sign` exit code 0 |
| TE2.2.2 | Verify with `notation verify` | Verification output | `notation verify` returns result |

### R2.3 – SBOM Artifact Storage

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TE2.3.1 | Push SBOM via ORAS | SBOM stored | ORAS push with artifact type succeeds |
| TE2.3.2 | Discover SBOM via ORAS | SBOM discoverable | `oras discover` lists SBOM artifact |

### R2.4 – Provenance Attestation Storage

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TE2.4.1 | Push SLSA provenance via `cosign attest` | Attestation stored | `cosign attest` exit code 0 |
| TE2.4.2 | Verify attestation with `cosign` | Verification succeeds | `cosign verify-attestation` works |

### R2.5 – Artifact Discovery and Retrieval

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TE2.5.1 | Query referrers mechanism | Referrers documented | ECR supports OCI referrers |
| TE2.5.2 | Discover artifacts with ORAS | Artifacts listed | `oras discover` shows attached artifacts |

### R2.6 – Tag Immutability

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TE2.6.1 | Create repository with immutable tags | Setting saved | `imageTagMutability=IMMUTABLE` in repository |
| TE2.6.2 | Attempt to overwrite immutable tag | Overwrite denied | Push returns error for existing tag |

---

## RQ3: Vulnerability Scanning and Enforcement

### R3.1 – Automated Vulnerability Scanning

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TE3.1.1 | Create repository with scan-on-push | Scan triggers | `scanOnPush=true` in repository config |
| TE3.1.2 | Query scan results | Findings returned | `ecr describe-image-scan-findings` returns CVEs |
| TE3.1.3 | Get findings severity summary | Summary available | `findingSeverityCounts` in response |

### R3.2 – Re-scan and Refresh

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TE3.2.1 | Trigger manual re-scan | Scan starts | `ecr start-image-scan` returns status |
| TE3.2.2 | Document enhanced scanning | Continuous monitoring | Amazon Inspector integration documented |

### R3.4 – Policy-Based Enforcement [NOT SUPPORTED]

**Critical finding:** ECR does NOT support registry-side vulnerability enforcement. Must use external controls.

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TE3.4.1 | Document enforcement options | External controls required | EventBridge, Lambda, K8s admission documented |
| TE3.4.2 | Verify no native pull blocking | Pull succeeds | Vulnerable image pulls are not blocked |

### R3.5 – Exception Management

| Check ID | Action | Expected Outcome | Observable Evidence |
|----------|--------|------------------|---------------------|
| TE3.5.1 | Document exception mechanism | Security Hub suppression | No native CVE allowlist |
| TE3.5.2 | Configure lifecycle policy | Policy saved | `ecr put-lifecycle-policy` succeeds |

---

## ECR-Specific Limitations

The following features are NOT natively supported by ECR:

- **Registry-side enforcement:** No pull blocking based on vulnerabilities
- **CVE allowlist:** Must use Security Hub suppression
- **Content trust enforcement:** No unsigned image blocking
- **Pluggable scanners:** Basic or Enhanced only (no third-party)

---

## Results Summary

| Requirement | Doc Score | Check Result | Notes |
|-------------|-----------|--------------|-------|
| R1.1 | S | Pass | IAM programmatic auth verified |
| R1.2 | S | Pass | IAM Identity Center documented |
| R1.3 | S | Pass | IAM policies and repository policies work |
| R1.4 | S | Pass | Cross-account via repository policies |
| R1.5 | S | Pass | 12-hour tokens with auto-refresh |
| R1.6 | S | Pass | CloudTrail logging verified |
| R2.1 | S | Pass | Cosign sign/verify works |
| R2.2 | S | Pass | Notation sign works |
| R2.3 | P | Pass | Manual SBOM via ORAS |
| R2.4 | S | Pass | Provenance attestation works |
| R2.5 | S | Pass | ORAS discover works |
| R2.6 | S | Pass | Immutable tags enforced |
| R3.1 | S | Pass | Scan-on-push works |
| R3.2 | S | Pass | Enhanced scanning via Inspector |
| R3.4 | N | N/A | Not supported natively |
| R3.5 | P | Partial | Lifecycle policies only, no CVE allowlist |

**Key finding:** ECR requires external controls (EventBridge, Lambda, admission controllers) for vulnerability enforcement.
