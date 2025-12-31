# Container Registry Security Validation Test Suite

This test suite validates security requirements across three container registries: Harbor, Docker Hub, and AWS ECR.

## Documentation-Based Scores

The following table shows the original documentation-based scores from the comparative security analysis (December 2025):

| Requirement | Definition | Harbor | Docker Hub | ECR |
|-------------|------------|:------:|:----------:|:---:|
| **RQ1: Authentication and access control** |||||
| R1.1 | Programmatic authentication | S | S | S |
| R1.2 | Identity provider integration | S | P | S |
| R1.3 | Fine-grained access control (RBAC) | S | S | S |
| R1.4 | Cross-account/org access | S | N | S |
| R1.5 | Credential lifecycle management | S | P | S |
| R1.6 | Audit logging | S | S | S |
| **RQ2: Image integrity and provenance** |||||
| R2.1 | Image signing (Sigstore) | S | P | S |
| R2.2 | Image signing (Notation) | S | P | S |
| R2.3 | SBOM attestation storage | S | S | S |
| R2.4 | Provenance attestation storage | U | S | S |
| R2.5 | Artifact discovery and retrieval | S | P | S |
| R2.6 | Tag immutability or protection | S | S | S |
| **RQ3: Vulnerability scanning and enforcement** |||||
| R3.1 | Automated vulnerability scanning | S | S | S |
| R3.2 | Re-scan and refresh | S | S | P |
| R3.3 | Pluggable scanner support | S | N | N |
| R3.4 | Policy-based enforcement | S | N | N |
| R3.5 | Exception management | S | N | P |

**Legend:** S = Supported, P = Partial, N = Not supported, U = Unknown

## Overview

The tests verify 17 security requirements across three categories:

| Category | Requirements | Description |
|----------|-------------|-------------|
| RQ1 | R1.1 - R1.6 | Authentication and Access Control |
| RQ2 | R2.1 - R2.6 | Integrity and Provenance |
| RQ3 | R3.1 - R3.5 | Vulnerability Scanning and Enforcement |

## Test ID Convention

Test IDs follow the format `T{Registry}{RQ}.{Requirement}.{Test}`:

| Prefix | Registry | Example |
|--------|----------|---------|
| TH | Harbor | TH1.1.1, TH2.4.1 |
| TD | Docker Hub | TD1.1.1, TD2.4.1 |
| TE | ECR | TE1.1.1, TE2.4.1 |

## Quick Start

```bash
# Run Docker Hub tests (PAT required)
DOCKERHUB_USER=<user> DOCKERHUB_TOKEN=<token> ./run_all_registries.sh dockerhub

# Run Harbor tests (local instance required)
HARBOR_URL=https://localhost HARBOR_USER=admin HARBOR_PASS=Harbor12345 \
  ./run_all_registries.sh harbor

# Run ECR tests (AWS credentials required)
AWS_REGION=us-east-1 ./run_all_registries.sh ecr

# Run all registries
./run_all_registries.sh all

# Run specific requirement category
./run_all_registries.sh dockerhub rq2  # Run RQ2 tests for Docker Hub
```

## Directory Structure

```
tests/
├── README.md                 # This file
├── common.sh                 # Shared utilities (logging, assertions)
├── run_all_registries.sh     # Global orchestrator
├── FINDINGS.md               # Cross-registry findings summary
│
├── harbor/
│   ├── TESTS.md              # Test definitions (TH prefix)
│   ├── harbor_common.sh      # Harbor API helpers
│   ├── test_rq1_auth.sh      # Authentication tests
│   ├── test_rq2_integrity.sh # Integrity tests
│   ├── test_rq3_scanning.sh  # Scanning tests
│   ├── run.sh                # Harbor orchestrator
│   ├── setup.sh              # Deploy Harbor
│   └── teardown.sh           # Cleanup Harbor
│
├── dockerhub/
│   ├── TESTS.md              # Test definitions (TD prefix)
│   ├── dockerhub_common.sh   # Docker Hub API helpers
│   ├── test_rq1_auth.sh      # Authentication tests
│   ├── test_rq2_integrity.sh # Integrity tests
│   ├── test_rq3_scanning.sh  # Scanning tests
│   └── run.sh                # Docker Hub orchestrator
│
├── ecr/
│   ├── TESTS.md              # Test definitions (TE prefix)
│   ├── ecr_common.sh         # ECR/AWS API helpers
│   ├── test_rq1_auth.sh      # Authentication tests
│   ├── test_rq2_integrity.sh # Integrity tests
│   ├── test_rq3_scanning.sh  # Scanning tests
│   └── run.sh                # ECR orchestrator
│
├── dockerfiles/              # Shared test images
└── results/                  # Test output logs
```

## Requirements Tested

### RQ1: Authentication and Access Control

| Req | Description | Harbor | Docker Hub | ECR |
|-----|-------------|--------|-----------|-----|
| R1.1 | Programmatic Auth | Robot accounts | PAT tokens | IAM credentials |
| R1.2 | IdP Integration | OIDC (Dex) | Business tier | IAM Identity Center |
| R1.3 | RBAC | Project roles | Personal namespace | IAM policies |
| R1.4 | Cross-Account Access | Project isolation | N/A | Repository policies |
| R1.5 | Credential Lifecycle | Expiry + refresh | PAT expiry | 12-hour tokens |
| R1.6 | Audit Logging | Built-in API | Business tier | CloudTrail |

### RQ2: Integrity and Provenance

| Req | Description | Harbor | Docker Hub | ECR |
|-----|-------------|--------|-----------|-----|
| R2.1 | Cosign Signatures | ✅ + Enforcement | ✅ | ✅ |
| R2.2 | Notation Signatures | ✅ | ✅ | ✅ |
| R2.3 | SBOM Storage | Auto-generation | Buildx | Manual (ORAS) |
| R2.4 | Provenance | ✅ Referrers API | ✅ Buildx | ✅ Cosign |
| R2.5 | Artifact Discovery | Referrers + ORAS | Referrers + ORAS | Referrers + ORAS |
| R2.6 | Tag Immutability | Rules | Team tier | Repository setting |
| R2.7 | Artifact Protection | Admin-only delete | N/A | N/A |

### RQ3: Vulnerability Scanning and Enforcement

| Req | Description | Harbor | Docker Hub | ECR |
|-----|-------------|--------|-----------|-----|
| R3.1 | Auto Scanning | Trivy | Docker Scout | Basic/Enhanced |
| R3.2 | Re-scan | API trigger | Continuous | API trigger |
| R3.3 | Pluggable Scanners | Multiple | Scout only | Inspector only |
| R3.4 | Enforcement | **Pull blocking** | ❌ | ❌ (external) |
| R3.5 | CVE Allowlist | Expiry-based | ❌ | Security Hub |

## Per-Registry Documentation

- [Harbor Tests](harbor/TESTS.md) - Full test definitions for Harbor
- [Docker Hub Tests](dockerhub/TESTS.md) - Full test definitions for Docker Hub
- [ECR Tests](ecr/TESTS.md) - Full test definitions for ECR

## Key Findings

See [FINDINGS.md](FINDINGS.md) for detailed cross-registry comparison and recommendations.

### Summary

| Registry | Total Tests | Enforcement | Key Strength |
|----------|-------------|-------------|--------------|
| Harbor | 46 | Native pull blocking | Most comprehensive |
| Docker Hub | 30 | External only | Docker Scout integration |
| ECR | 28 | External only | AWS service integration |

## Prerequisites

### Tools Required

- Docker CLI 27.x
- Cosign 2.x
- Notation 1.x
- ORAS 1.x
- curl, jq

### Per-Registry Requirements

| Registry | Requirements |
|----------|-------------|
| Harbor | Local instance (use `harbor/setup.sh`) |
| Docker Hub | Personal Access Token |
| ECR | AWS CLI configured with valid credentials |

## Output

Test results are saved to `tests/results/` with timestamped logs and reports.

```bash
results/
├── harbor_YYYYMMDD_HHMMSS.log
├── dockerhub_YYYYMMDD_HHMMSS.log
├── ecr_YYYYMMDD_HHMMSS.log
└── all_YYYYMMDD_HHMMSS.log
```
