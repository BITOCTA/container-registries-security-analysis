#!/bin/bash
# Registry Validation Tests - Global Orchestrator
# Runs validation tests for Harbor, Docker Hub, and/or ECR

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RESULTS_DIR="${SCRIPT_DIR}/results"

#=============================================================================
# Configuration
#=============================================================================
REGISTRY_FILTER="${1:-all}"  # all, harbor, dockerhub, ecr
RQ_FILTER="${2:-all}"        # all, rq1, rq2, rq3

# Ensure results directory exists
mkdir -p "$RESULTS_DIR"

# Generate unique run ID
RUN_TIMESTAMP=$(date +%Y%m%d_%H%M%S)
export TEST_RUN_ID="$RUN_TIMESTAMP"
LOG_FILE="${RESULTS_DIR}/all_${RUN_TIMESTAMP}.log"

#=============================================================================
# Colors
#=============================================================================
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BLUE='\033[0;34m'
NC='\033[0m'

#=============================================================================
# Helper Functions
#=============================================================================

usage() {
    echo "Registry Validation Tests - Global Orchestrator"
    echo ""
    echo "Usage: $0 [registry] [filter]"
    echo ""
    echo "Registry options:"
    echo "  all        Run tests for all registries (default)"
    echo "  harbor     Run only Harbor tests"
    echo "  dockerhub  Run only Docker Hub tests"
    echo "  ecr        Run only ECR tests"
    echo ""
    echo "Filter options:"
    echo "  all        Run all test categories (default)"
    echo "  rq1        Run only RQ1 (Authentication) tests"
    echo "  rq2        Run only RQ2 (Integrity) tests"
    echo "  rq3        Run only RQ3 (Scanning) tests"
    echo ""
    echo "Environment variables (registry-specific):"
    echo ""
    echo "  Harbor:"
    echo "    HARBOR_URL, HARBOR_USER, HARBOR_PASS"
    echo ""
    echo "  Docker Hub:"
    echo "    DOCKERHUB_USER, DOCKERHUB_TOKEN"
    echo ""
    echo "  ECR:"
    echo "    AWS_REGION, AWS_ACCOUNT_ID (or valid AWS credentials)"
    echo ""
    echo "Examples:"
    echo "  $0                           # Run all registries, all tests"
    echo "  $0 harbor                    # Run all Harbor tests"
    echo "  $0 dockerhub rq2            # Run Docker Hub integrity tests"
    echo "  $0 ecr rq1                  # Run ECR auth tests"
}

print_banner() {
    echo ""
    echo "╔═══════════════════════════════════════════════════════════════╗"
    echo "║         Registry Validation Test Suite                        ║"
    echo "║                                                               ║"
    echo "║  Testing: Harbor | Docker Hub | ECR                          ║"
    echo "╚═══════════════════════════════════════════════════════════════╝"
    echo ""
    echo "Run ID:        $TEST_RUN_ID"
    echo "Registries:    $REGISTRY_FILTER"
    echo "Test filter:   $RQ_FILTER"
    echo "Log file:      $LOG_FILE"
    echo "Date:          $(date)"
    echo ""
}

#=============================================================================
# Registry Test Runners
#=============================================================================

run_harbor_tests() {
    echo ""
    echo -e "${BLUE}═══════════════════════════════════════════════════════════════${NC}"
    echo -e "${BLUE}                    HARBOR TESTS                               ${NC}"
    echo -e "${BLUE}═══════════════════════════════════════════════════════════════${NC}"

    if [[ ! -f "${SCRIPT_DIR}/harbor/run.sh" ]]; then
        echo -e "${YELLOW}Harbor tests not found, skipping${NC}"
        return 0
    fi

    # Check if Harbor is configured
    if [[ -z "${HARBOR_URL:-}" ]]; then
        echo -e "${YELLOW}HARBOR_URL not set, skipping Harbor tests${NC}"
        return 0
    fi

    cd "${SCRIPT_DIR}/harbor"

    case "$RQ_FILTER" in
        all) TEST_FILTER=all ./run.sh ;;
        rq1) TEST_FILTER=rq1 ./run.sh ;;
        rq2) TEST_FILTER=rq2 ./run.sh ;;
        rq3) TEST_FILTER=rq3 ./run.sh ;;
    esac

    cd "$SCRIPT_DIR"
}

run_dockerhub_tests() {
    echo ""
    echo -e "${BLUE}═══════════════════════════════════════════════════════════════${NC}"
    echo -e "${BLUE}                  DOCKER HUB TESTS                             ${NC}"
    echo -e "${BLUE}═══════════════════════════════════════════════════════════════${NC}"

    if [[ ! -f "${SCRIPT_DIR}/dockerhub/run.sh" ]]; then
        echo -e "${YELLOW}Docker Hub tests not found, skipping${NC}"
        return 0
    fi

    # Check if Docker Hub is configured
    if [[ -z "${DOCKERHUB_USER:-}" || -z "${DOCKERHUB_TOKEN:-}" ]]; then
        echo -e "${YELLOW}DOCKERHUB_USER/DOCKERHUB_TOKEN not set, skipping Docker Hub tests${NC}"
        return 0
    fi

    cd "${SCRIPT_DIR}/dockerhub"
    ./run.sh "$RQ_FILTER"
    cd "$SCRIPT_DIR"
}

run_ecr_tests() {
    echo ""
    echo -e "${BLUE}═══════════════════════════════════════════════════════════════${NC}"
    echo -e "${BLUE}                      ECR TESTS                                ${NC}"
    echo -e "${BLUE}═══════════════════════════════════════════════════════════════${NC}"

    if [[ ! -f "${SCRIPT_DIR}/ecr/run.sh" ]]; then
        echo -e "${YELLOW}ECR tests not found, skipping${NC}"
        return 0
    fi

    # Check if ECR/AWS is configured
    if [[ -z "${AWS_REGION:-}" ]]; then
        echo -e "${YELLOW}AWS_REGION not set, skipping ECR tests${NC}"
        return 0
    fi

    cd "${SCRIPT_DIR}/ecr"
    ./run.sh "$RQ_FILTER"
    cd "$SCRIPT_DIR"
}

#=============================================================================
# Main Runner
#=============================================================================

run_tests() {
    local start_time
    start_time=$(date +%s)

    case "$REGISTRY_FILTER" in
        all)
            run_harbor_tests || true
            run_dockerhub_tests || true
            run_ecr_tests || true
            ;;
        harbor)
            run_harbor_tests
            ;;
        dockerhub)
            run_dockerhub_tests
            ;;
        ecr)
            run_ecr_tests
            ;;
        *)
            echo "Unknown registry: $REGISTRY_FILTER"
            usage
            exit 1
            ;;
    esac

    local end_time
    end_time=$(date +%s)
    local duration=$((end_time - start_time))

    echo ""
    echo "==========================================="
    echo "        GLOBAL TEST SUMMARY"
    echo "==========================================="
    echo "Total time:    ${duration}s"
    echo "Log file:      $LOG_FILE"
    echo "==========================================="
}

generate_report() {
    local report_file="${RESULTS_DIR}/all_${RUN_TIMESTAMP}_report.md"

    cat > "$report_file" <<EOF
# Registry Validation Test Report

**Run ID:** $TEST_RUN_ID
**Date:** $(date)
**Registries:** $REGISTRY_FILTER
**Filter:** $RQ_FILTER

## Registries Tested

| Registry | Status |
|----------|--------|
| Harbor | ${HARBOR_URL:-Not configured} |
| Docker Hub | ${DOCKERHUB_USER:-Not configured} |
| ECR | ${AWS_REGION:-Not configured} |

## Notes

See individual registry logs in the results directory for detailed test output.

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

# Print banner
print_banner

# Run tests with logging
{
    print_banner
    run_tests
    generate_report
} 2>&1 | tee "$LOG_FILE"

echo ""
echo -e "${GREEN}All registry tests completed.${NC}"
echo "Results saved to: $RESULTS_DIR"
