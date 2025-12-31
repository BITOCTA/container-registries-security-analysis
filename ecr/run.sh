#!/bin/bash
# ECR Validation Tests - Test Orchestrator
# Runs all ECR validation tests and generates a report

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
LOG_FILE="${RESULTS_DIR}/ecr_${RUN_TIMESTAMP}.log"

#=============================================================================
# Helper Functions
#=============================================================================

usage() {
    echo "ECR Validation Tests"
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
    echo "  AWS_REGION      AWS region (e.g., us-east-1)"
    echo "  AWS_ACCOUNT_ID  AWS account ID"
    echo ""
    echo "Optional environment variables:"
    echo "  UNIQUE_NAME     Unique prefix for test resources"
    echo ""
    echo "Example:"
    echo "  AWS_REGION=us-east-1 AWS_ACCOUNT_ID=123456789012 $0 rq2"
}

check_credentials() {
    if [[ -z "${AWS_REGION:-}" ]]; then
        echo "Error: AWS_REGION environment variable not set"
        echo ""
        usage
        exit 1
    fi

    if [[ -z "${AWS_ACCOUNT_ID:-}" ]]; then
        # Try to get it automatically
        export AWS_ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text 2>/dev/null) || true
        if [[ -z "${AWS_ACCOUNT_ID:-}" ]]; then
            echo "Error: AWS_ACCOUNT_ID environment variable not set"
            echo ""
            usage
            exit 1
        fi
    fi
}

print_banner() {
    echo ""
    echo "╔═══════════════════════════════════════════════════════════════╗"
    echo "║              ECR Validation Tests                             ║"
    echo "╚═══════════════════════════════════════════════════════════════╝"
    echo ""
    echo "Run ID:        $TEST_RUN_ID"
    echo "Filter:        $TEST_FILTER"
    echo "Region:        $AWS_REGION"
    echo "Account:       $AWS_ACCOUNT_ID"
    echo "Unique name:   ${UNIQUE_NAME:-auto-generated}"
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
    local report_file="${RESULTS_DIR}/ecr_${RUN_TIMESTAMP}_report.md"

    cat > "$report_file" <<EOF
# ECR Validation Test Report

**Run ID:** $TEST_RUN_ID
**Date:** $(date)
**Filter:** $TEST_FILTER
**Region:** $AWS_REGION
**Account:** $AWS_ACCOUNT_ID

## Summary

| Metric | Count |
|--------|-------|
| Passed | $PASSED |
| Failed | $FAILED |
| Skipped | $SKIPPED |

## Test Log

See full log at: \`$LOG_FILE\`

## Notes

- Tests executed against AWS ECR
- Requires valid AWS credentials with ECR permissions
- CloudTrail events may have 15+ minute propagation delay
- Enhanced scanning requires separate configuration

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

# Set default unique name if not provided
export UNIQUE_NAME="${UNIQUE_NAME:-ecr-validation-$(date +%Y%m%d%H%M%S)}"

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
