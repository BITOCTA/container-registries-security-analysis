#!/bin/bash
# Docker Hub Validation Tests - Test Orchestrator
# Runs all Docker Hub validation tests and generates a report

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RESULTS_DIR="${SCRIPT_DIR}/../results"

#=============================================================================
# Configuration
#=============================================================================
TEST_FILTER="${1:-all}"  # all, rq1, rq2, rq3

# Ensure results directory exists
mkdir -p "$RESULTS_DIR"

# Generate unique run ID
RUN_TIMESTAMP=$(date +%Y%m%d_%H%M%S)
export TEST_RUN_ID="$RUN_TIMESTAMP"
LOG_FILE="${RESULTS_DIR}/dockerhub_${RUN_TIMESTAMP}.log"

#=============================================================================
# Helper Functions
#=============================================================================

usage() {
    echo "Docker Hub Validation Tests"
    echo ""
    echo "Usage: $0 [filter]"
    echo ""
    echo "Filters:"
    echo "  all   Run all tests (default)"
    echo "  rq1   Run only RQ1 (Authentication) tests"
    echo "  rq2   Run only RQ2 (Integrity) tests"
    echo "  rq3   Run only RQ3 (Scanning) tests"
    echo ""
    echo "Environment variables required:"
    echo "  DOCKERHUB_USER   Docker Hub username"
    echo "  DOCKERHUB_TOKEN  Docker Hub Personal Access Token"
    echo ""
    echo "Optional environment variables:"
    echo "  DOCKERHUB_NAMESPACE  Namespace for test images (default: DOCKERHUB_USER)"
    echo ""
    echo "Example:"
    echo "  DOCKERHUB_USER=myuser DOCKERHUB_TOKEN=dckr_pat_xxx $0 rq2"
}

check_credentials() {
    if [[ -z "${DOCKERHUB_USER:-}" ]]; then
        echo "Error: DOCKERHUB_USER environment variable not set"
        echo ""
        usage
        exit 1
    fi

    if [[ -z "${DOCKERHUB_TOKEN:-}" ]]; then
        echo "Error: DOCKERHUB_TOKEN environment variable not set"
        echo ""
        usage
        exit 1
    fi
}

print_banner() {
    echo ""
    echo "╔═══════════════════════════════════════════════════════════════╗"
    echo "║           Docker Hub Validation Tests                         ║"
    echo "╚═══════════════════════════════════════════════════════════════╝"
    echo ""
    echo "Run ID:        $TEST_RUN_ID"
    echo "Filter:        $TEST_FILTER"
    echo "User:          $DOCKERHUB_USER"
    echo "Namespace:     ${DOCKERHUB_NAMESPACE:-$DOCKERHUB_USER}"
    echo "Log file:      $LOG_FILE"
    echo "Date:          $(date)"
    echo ""
}

run_tests() {
    local start_time
    start_time=$(date +%s)

    case "$TEST_FILTER" in
        all)
            echo "Running all tests..."
            source "${SCRIPT_DIR}/test_rq1_auth.sh"
            run_rq1_tests

            source "${SCRIPT_DIR}/test_rq2_integrity.sh"
            run_rq2_tests

            source "${SCRIPT_DIR}/test_rq3_scanning.sh"
            run_rq3_tests
            ;;
        rq1)
            echo "Running RQ1 (Authentication) tests..."
            source "${SCRIPT_DIR}/test_rq1_auth.sh"
            run_rq1_tests
            ;;
        rq2)
            echo "Running RQ2 (Integrity) tests..."
            source "${SCRIPT_DIR}/test_rq2_integrity.sh"
            run_rq2_tests
            ;;
        rq3)
            echo "Running RQ3 (Scanning) tests..."
            source "${SCRIPT_DIR}/test_rq3_scanning.sh"
            run_rq3_tests
            ;;
        *)
            echo "Unknown filter: $TEST_FILTER"
            usage
            exit 1
            ;;
    esac

    local end_time
    end_time=$(date +%s)
    local duration=$((end_time - start_time))

    echo ""
    echo "==========================================="
    echo "           OVERALL SUMMARY"
    echo "==========================================="
    echo "Total time:    ${duration}s"
    echo "Log file:      $LOG_FILE"
    echo "==========================================="
}

generate_report() {
    local report_file="${RESULTS_DIR}/dockerhub_${RUN_TIMESTAMP}_report.md"

    cat > "$report_file" <<EOF
# Docker Hub Validation Test Report

**Run ID:** $TEST_RUN_ID
**Date:** $(date)
**Filter:** $TEST_FILTER
**User:** $DOCKERHUB_USER

## Summary

| Metric | Count |
|--------|-------|
| Passed | $PASSED |
| Failed | $FAILED |
| Skipped | $SKIPPED |

## Test Log

See full log at: \`$LOG_FILE\`

## Notes

- Tests executed against Docker Hub Free tier
- Some features require Team/Business tier and were documented as N/A
- R2.4 (Provenance) is high priority for validation
- R3.4 (Enforcement) is NOT SUPPORTED on Docker Hub

EOF

    echo "Report generated: $report_file"
}

#=============================================================================
# Main
#=============================================================================

# Handle help flag
if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi

# Check credentials
check_credentials

# Print banner
print_banner

# Run tests with logging
{
    print_banner
    run_tests
    generate_report
} 2>&1 | tee "$LOG_FILE"

# Exit with appropriate code
if [[ "${FAILED:-0}" -gt 0 ]]; then
    exit 1
fi
exit 0
