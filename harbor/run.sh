#!/bin/bash
# Harbor Validation Tests - Main Test Runner
# Orchestrates setup, all tests, and teardown

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/harbor_common.sh"

#=============================================================================
# Configuration
#=============================================================================
RESULTS_DIR="${SCRIPT_DIR}/../results"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
LOG_FILE="${RESULTS_DIR}/run_${TIMESTAMP}.log"
SKIP_SETUP="${SKIP_SETUP:-false}"
SKIP_TEARDOWN="${SKIP_TEARDOWN:-false}"
TEST_FILTER="${TEST_FILTER:-all}"  # all, rq1, rq2, rq3

#=============================================================================
# Banner
#=============================================================================
print_banner() {
    echo ""
    echo "╔═══════════════════════════════════════════════════════════════╗"
    echo "║                                                               ║"
    echo "║            HARBOR VALIDATION TEST SUITE                       ║"
    echo "║                                                               ║"
    echo "║  Testing Harbor v2.14.0 security requirements                 ║"
    echo "║  RQ1: Authentication & Access Control                         ║"
    echo "║  RQ2: Integrity & Provenance                                  ║"
    echo "║  RQ3: Vulnerability Scanning & Enforcement                    ║"
    echo "║                                                               ║"
    echo "╚═══════════════════════════════════════════════════════════════╝"
    echo ""
    echo "Started: $(date)"
    echo "Log file: ${LOG_FILE}"
    echo ""
}

#=============================================================================
# Setup
#=============================================================================
run_setup() {
    if [[ "$SKIP_SETUP" == "true" ]]; then
        log_info "Skipping setup (SKIP_SETUP=true)"
        return 0
    fi

    echo ""
    echo "==========================================="
    echo "              SETUP PHASE"
    echo "==========================================="
    echo ""

    "${SCRIPT_DIR}/setup.sh"
}

#=============================================================================
# Run Tests
#=============================================================================
run_tests() {
    echo ""
    echo "==========================================="
    echo "              TEST PHASE"
    echo "==========================================="

    # Initialize counters
    export PASSED=0
    export FAILED=0
    export SKIPPED=0

    # Note: We use || true to continue even if individual test scripts have failures
    # The test scripts update PASSED/FAILED/SKIPPED counters, and we report at the end
    case "$TEST_FILTER" in
        all)
            "${SCRIPT_DIR}/test_rq1_auth.sh" || true
            "${SCRIPT_DIR}/test_rq2_integrity.sh" || true
            "${SCRIPT_DIR}/test_rq3_scanning.sh" || true
            ;;
        rq1)
            "${SCRIPT_DIR}/test_rq1_auth.sh" || true
            ;;
        rq2)
            "${SCRIPT_DIR}/test_rq2_integrity.sh" || true
            ;;
        rq3)
            "${SCRIPT_DIR}/test_rq3_scanning.sh" || true
            ;;
        *)
            log_error "Unknown test filter: $TEST_FILTER"
            log_info "Valid options: all, rq1, rq2, rq3"
            exit 1
            ;;
    esac
}

#=============================================================================
# Teardown
#=============================================================================
run_teardown() {
    if [[ "$SKIP_TEARDOWN" == "true" ]]; then
        log_info "Skipping teardown (SKIP_TEARDOWN=true)"
        return 0
    fi

    echo ""
    echo "==========================================="
    echo "            TEARDOWN PHASE"
    echo "==========================================="
    echo ""

    "${SCRIPT_DIR}/teardown.sh" --keep-data
}

#=============================================================================
# Generate Report
#=============================================================================
generate_report() {
    local report_file="${RESULTS_DIR}/report_${TIMESTAMP}.md"

    cat > "$report_file" <<EOF
# Harbor Validation Test Report

**Date:** $(date)
**Harbor Version:** 2.14.0
**Test Filter:** ${TEST_FILTER}

## Summary

| Metric | Count |
|--------|-------|
| Passed | ${PASSED:-0} |
| Failed | ${FAILED:-0} |
| Skipped | ${SKIPPED:-0} |
| **Total** | **$((${PASSED:-0} + ${FAILED:-0} + ${SKIPPED:-0}))** |

## Test Configuration

- Harbor URL: ${HARBOR_URL}
- Test Project: ${PROJECT}
- Log File: ${LOG_FILE}

## Requirements Tested

### RQ1: Authentication and Access Control
- R1.1 Programmatic Authentication (Robot Accounts)
- R1.2 Identity Provider Integration (OIDC) - *Skipped: requires external IdP*
- R1.3 Fine-Grained Access Control (RBAC)
- R1.4 Cross-Organization Access
- R1.5 Credential Lifecycle Management
- R1.6 Audit Logging

### RQ2: Integrity and Provenance
- R2.1 Sigstore Signature Storage (Cosign)
- R2.2 Notation Signature Storage
- R2.3 SBOM Artifact Storage
- R2.4 Provenance Attestation Storage **[HIGH PRIORITY]**
- R2.5 Artifact Discovery and Retrieval
- R2.6 Tag Immutability
- R2.7 Integrity Artifact Protection

### RQ3: Vulnerability Scanning and Enforcement
- R3.1 Automated Vulnerability Scanning
- R3.2 Re-scan and Refresh
- R3.3 Pluggable Scanner Support
- R3.4 Policy-Based Enforcement **[HIGH PRIORITY]**
- R3.5 Exception Management (CVE Allowlist)

## Notes

- Tests marked SKIP require additional infrastructure (OIDC IdP, specific tools)
- HIGH PRIORITY tests validate ambiguous or undocumented behaviors
- Review log file for detailed test output

---
*Generated by Harbor Validation Test Suite*
EOF

    log_success "Report generated: $report_file"
}

#=============================================================================
# Final Summary
#=============================================================================
print_final_summary() {
    echo ""
    echo "╔═══════════════════════════════════════════════════════════════╗"
    echo "║                    FINAL TEST SUMMARY                         ║"
    echo "╠═══════════════════════════════════════════════════════════════╣"
    printf "║  %-20s %38s  ║\n" "Passed:" "${PASSED:-0}"
    printf "║  %-20s %38s  ║\n" "Failed:" "${FAILED:-0}"
    printf "║  %-20s %38s  ║\n" "Skipped:" "${SKIPPED:-0}"
    echo "╠═══════════════════════════════════════════════════════════════╣"
    printf "║  %-20s %38s  ║\n" "Total:" "$((${PASSED:-0} + ${FAILED:-0} + ${SKIPPED:-0}))"
    echo "╚═══════════════════════════════════════════════════════════════╝"
    echo ""
    echo "Completed: $(date)"
    echo ""

    if [[ "${FAILED:-0}" -gt 0 ]]; then
        log_error "Some tests failed. Review the log file for details."
        return 1
    else
        log_success "All tests passed!"
        return 0
    fi
}

#=============================================================================
# Usage
#=============================================================================
usage() {
    cat <<EOF
Usage: $0 [OPTIONS]

Harbor Validation Test Suite

Options:
  -h, --help          Show this help message
  --skip-setup        Skip Harbor deployment (assume already running)
  --skip-teardown     Keep Harbor running after tests
  --filter FILTER     Run specific tests: all, rq1, rq2, rq3 (default: all)

Environment Variables:
  HARBOR_URL          Harbor URL (default: https://localhost)
  HARBOR_USER         Admin username (default: admin)
  HARBOR_PASS         Admin password (default: Harbor12345)
  PROJECT             Test project name (default: test-validation)
  SKIP_SETUP          Skip setup if "true"
  SKIP_TEARDOWN       Skip teardown if "true"
  TEST_FILTER         Test filter (all, rq1, rq2, rq3)

Examples:
  # Full run (setup, all tests, teardown)
  $0

  # Run only RQ1 tests against existing Harbor
  $0 --skip-setup --skip-teardown --filter rq1

  # Keep Harbor running after tests
  $0 --skip-teardown

EOF
}

#=============================================================================
# Main
#=============================================================================
main() {
    # Parse arguments
    while [[ $# -gt 0 ]]; do
        case $1 in
            -h|--help)
                usage
                exit 0
                ;;
            --skip-setup)
                SKIP_SETUP="true"
                shift
                ;;
            --skip-teardown)
                SKIP_TEARDOWN="true"
                shift
                ;;
            --filter)
                TEST_FILTER="$2"
                shift 2
                ;;
            *)
                log_warn "Unknown option: $1"
                shift
                ;;
        esac
    done

    # Ensure results directory exists
    mkdir -p "$RESULTS_DIR"

    # Start logging
    exec > >(tee -a "$LOG_FILE") 2>&1

    print_banner

    # Run phases
    run_setup
    run_tests
    generate_report
    run_teardown

    # Final summary
    print_final_summary
}

# Run if executed directly
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
