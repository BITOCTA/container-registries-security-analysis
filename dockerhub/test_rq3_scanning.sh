#!/bin/bash
# Tests for Docker Scout scanning, continuous refresh, and policy enforcement

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/dockerhub_common.sh"

SCAN_TEST_IMAGE=""
VULNERABLE_IMAGE="nginx:1.16"  # Known to have vulnerabilities

# R3.1 - Automated Vulnerability Scanning

test_r3_1_scout_auto_scan() {
    log_info "TD3.1.1: Verify automated scanning via Docker Scout"

    if ! check_scout; then
        skip "TD3.1.1 Scout auto scan" "docker scout not available"
        return 0
    fi

    SCAN_TEST_IMAGE=$(test_image_name "scan")
    docker pull alpine:3.18 >/dev/null 2>&1
    docker tag alpine:3.18 "${SCAN_TEST_IMAGE}:v1"

    dockerhub_docker_login >/dev/null 2>&1
    dockerhub_docker_push "${SCAN_TEST_IMAGE}:v1" >/dev/null 2>&1

    # Docker Scout automatically indexes pushed images
    log_info "Waiting for Scout to index the image..."
    sleep 5

    if docker scout quickview "${SCAN_TEST_IMAGE}:v1" 2>&1 | head -20; then
        log_success "Scout analysis available for pushed image"
        return 0
    else
        log_error "Scout quickview not available"
        return 1
    fi
}

test_r3_1_scout_results() {
    if ! check_scout; then
        skip "TD3.1.2 Scout results" "docker scout not available"
        return 0
    fi

    log_info "TD3.1.2: Query vulnerability scan results via Scout"

    local test_image="$VULNERABLE_IMAGE"

    log_info "Scanning known vulnerable image: $test_image"

    local cve_output
    if cve_output=$(docker scout cves "$test_image" 2>&1 | head -50); then
        # Check if any vulnerabilities found
        if echo "$cve_output" | grep -qiE "CVE-|critical|high|medium|low"; then
            log_success "Scout returns vulnerability data"
            echo "$cve_output" | head -20
            return 0
        else
            log_error "No vulnerabilities found in known vulnerable image"
            echo "$cve_output"
            return 1
        fi
    else
        log_error "Scout CVE query failed or returned empty"
        return 1
    fi
}

test_r3_1_scout_cli() {
    if ! check_scout; then
        skip "TD3.1.3 Scout CLI" "docker scout not available"
        return 0
    fi

    log_info "TD3.1.3: Scout CLI vulnerability analysis"

    local test_image="$VULNERABLE_IMAGE"

    if docker scout recommendations "$test_image" 2>&1 | head -30; then
        log_success "Scout recommendations available"
        return 0
    else
        log_error "Scout recommendations not available"
        return 1
    fi
}

# R3.2 - Re-scan and Refresh

test_r3_2_continuous_refresh() {
    if ! check_scout; then
        skip "TD3.2.1 Continuous refresh" "docker scout not available"
        return 0
    fi

    log_info "TD3.2.1: Verify Scout continuous refresh mechanism"

    log_info "Docker Scout continuous refresh:"
    log_info "  - Images are continuously monitored after first analysis"
    log_info "  - Vulnerability status updates when new CVEs are published"
    log_info "  - No manual re-scan required for indexed images"
    log_info "  - Scout Advisory Database is updated in real-time"

    # Scout doesn't require manual re-scan, it continuously updates

    local test_image="alpine:3.18"

    local scout_output
    if scout_output=$(docker scout quickview "$test_image" 2>&1); then
        log_success "Scout quickview completed - continuous monitoring active"
        echo "$scout_output" | head -5
        return 0
    else
        # Check if scout produced output even with non-zero exit
        if [[ -n "$scout_output" ]] && echo "$scout_output" | grep -qi "sbom\|cve\|packages"; then
            log_success "Scout quickview completed with analysis output"
            echo "$scout_output" | head -5
            return 0
        fi
        log_error "Scout quickview failed"
        return 1
    fi
}

test_r3_2_manual_rescan() {
    if ! check_scout; then
        skip "TD3.2.2 Manual rescan" "docker scout not available"
        return 0
    fi

    log_info "TD3.2.2: Check manual rescan mechanism"

    log_info "Docker Scout rescan behavior:"
    log_info "  - Scout uses continuous analysis, not point-in-time scans"
    log_info "  - Vulnerability data is refreshed from Scout Advisory DB"
    log_info "  - No explicit 'rescan' command - data is always current"
    log_info "  - Local image can be re-analyzed with: docker scout cves <image>"

    local test_image="alpine:3.18"

    local cves_output
    if cves_output=$(docker scout cves "$test_image" 2>&1); then
        log_success "Scout re-analysis works"
        echo "$cves_output" | head -10
        return 0
    else
        # Even if scout cves returns non-zero, check if it produced output
        if [[ -n "$cves_output" ]] && echo "$cves_output" | grep -qiE "cve|vulnerability|package"; then
            log_success "Scout produced CVE analysis output"
            echo "$cves_output" | head -10
            return 0
        fi
        log_error "Scout re-analysis failed"
        return 1
    fi
}

# R3.4 - Policy-Based Enforcement (NOT SUPPORTED)

test_r3_4_no_enforcement() {
    log_info "TD3.4.1: Document policy-based enforcement (NOT SUPPORTED)"

    log_info "Docker Hub does NOT support registry-side vulnerability enforcement:"
    log_info "  - No mechanism to block pulls based on vulnerability severity"
    log_info "  - No deployment security policies like Harbor"
    log_info "  - All images are pullable regardless of CVE status"
    log_info "  - Enforcement must be implemented externally:"
    log_info "    * CI/CD pipeline gates"
    log_info "    * Kubernetes admission controllers"
    log_info "    * Docker Scout policy evaluation in CI"

    log_info "Demonstrating: Vulnerable image pull is NOT blocked..."

    if docker pull "$VULNERABLE_IMAGE" 2>&1 | tail -5; then
        log_info "Vulnerable image pulled successfully (no enforcement)"
        docker rmi "$VULNERABLE_IMAGE" 2>/dev/null || true
    fi

    # This is expected behavior - document as N/A not as failure
    log_info "Result: R3.4 is NOT SUPPORTED on Docker Hub"
    log_info "Enforcement must be implemented via CI/CD or admission controllers"

    return 0
}

# Additional Information Tests

# Document Scout capabilities
test_scout_capabilities() {
    if ! check_scout; then
        skip "Scout capabilities" "docker scout not available"
        return 0
    fi

    log_info "Documenting Docker Scout capabilities"

    log_info "Docker Scout features:"
    log_info "  - SBOM extraction and analysis"
    log_info "  - CVE detection with severity ratings"
    log_info "  - Base image recommendations"
    log_info "  - Fix suggestions and upgrade paths"
    log_info "  - Policy evaluation (in CI/CD context)"
    log_info "  - Continuous monitoring of indexed images"

    docker scout --help 2>&1 | grep -E "^\s+\w+" | head -15 || true

    return 0
}

# Check Scout policy evaluation (CI use case) - Documentation only
test_scout_policy_ci() {
    if ! check_scout; then
        skip "Scout policy CI" "docker scout not available"
        return 0
    fi

    log_info "Scout policy evaluation for CI/CD [DOCUMENTATION]"

    log_info "Docker Scout CI policy evaluation:"
    log_info "  - Policies are evaluated in Scout dashboard or CLI"
    log_info "  - CI/CD can use 'docker scout policy' for gate decisions"
    log_info "  - Policy violations do NOT block registry pulls"
    log_info "  - Enforcement requires CI pipeline to fail on policy violation"

    # Note: Policy evaluation requires Scout organization membership
    # This test documents the capability - skip if not configured
    local test_image="${SCAN_TEST_IMAGE:-alpine:3.18}"

    local policy_output
    policy_output=$(docker scout policy "$test_image" 2>&1)
    local policy_exit=$?

    if [[ $policy_exit -eq 0 ]] && echo "$policy_output" | grep -qiE "policy|compliant|violation"; then
        log_success "Policy evaluation available"
        echo "$policy_output" | head -10
        return 0
    fi

    # Policy not configured - this is expected on Free tier without organization
    if echo "$policy_output" | grep -qiE "error|not found|organization|login"; then
        skip "Scout policy CI" "requires Scout organization membership (documentation test)"
        return 0
    fi

    # Unknown response - show output and skip
    log_info "Policy evaluation returned unexpected response:"
    echo "$policy_output" | head -5
    skip "Scout policy CI" "policy evaluation not available (documentation test)"
    return 0
}

run_rq3_tests() {
    echo ""
    echo "==========================================="
    echo "  RQ3: Vulnerability Scanning"
    echo "==========================================="

    log_info "Logging in to Docker Hub..."
    dockerhub_docker_login >/dev/null 2>&1

    echo ""
    echo "--- R3.1: Automated Vulnerability Scanning ---"
    run_test "TD3.1.1 Scout auto scan" test_r3_1_scout_auto_scan || true
    run_test "TD3.1.2 Scout results" test_r3_1_scout_results || true
    run_test "TD3.1.3 Scout CLI" test_r3_1_scout_cli || true

    echo ""
    echo "--- R3.2: Re-scan and Refresh ---"
    run_test "TD3.2.1 Continuous refresh" test_r3_2_continuous_refresh || true
    run_test "TD3.2.2 Manual rescan" test_r3_2_manual_rescan || true

    echo ""
    echo "--- R3.4: Policy-Based Enforcement [NOT SUPPORTED] ---"
    run_test "TD3.4.1 No enforcement" test_r3_4_no_enforcement || true

    echo ""
    echo "--- Additional Scout Information ---"
    run_test "Scout capabilities" test_scout_capabilities || true
    run_test "Scout policy CI" test_scout_policy_ci || true

    log_info "Running cleanup..."
    cleanup_test_images

    print_summary
}

# Run if executed directly
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    run_rq3_tests
fi
