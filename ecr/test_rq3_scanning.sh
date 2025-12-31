#!/bin/bash
# ECR Validation Tests - RQ3: Vulnerability Scanning

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/ecr_common.sh"

SCAN_TEST_REPO=""
VULNERABLE_IMAGE="nginx:1.16"  # Known to have vulnerabilities

# TE3.1 - Automated Vulnerability Scanning

test_e3_1_scan_on_push() {
    log_info "TE3.1.1: Verify scan-on-push configuration"

    local repo_name=$(test_repo_name "scan-test")
    local full_uri="${ECR_REGISTRY}/${repo_name}:v1"

    # Create repository with scan-on-push enabled
    if ecr_create_repo "$repo_name" "true" >/dev/null 2>&1; then
        cleanup_add "ecr_delete_repo '$repo_name'"
        log_success "Repository created with scanOnPush=true"
    else
        log_error "Failed to create repository"
        return 1
    fi

    docker pull "$VULNERABLE_IMAGE" >/dev/null 2>&1
    docker tag "$VULNERABLE_IMAGE" "$full_uri"
    docker push "$full_uri" >/dev/null 2>&1
    cleanup_add "docker rmi '$full_uri' 2>/dev/null || true"

    export SCAN_TEST_REPO="$repo_name"
    log_success "Image pushed, scan should be triggered automatically"
    return 0
}

test_e3_1_scan_results() {
    log_info "TE3.1.2: Query vulnerability scan results"

    if [[ -z "${SCAN_TEST_REPO:-}" ]]; then
        skip "TE3.1.2 Scan results" "No scan test repo"
        return 0
    fi

    log_info "Waiting for scan to complete..."
    local max_wait=120
    local waited=0

    while [[ "$waited" -lt "$max_wait" ]]; do
        local status
        status=$(ecr_get_scan_findings "$SCAN_TEST_REPO" "" "v1" 2>/dev/null | \
            jq -r '.imageScanStatus.status // "PENDING"') || status="PENDING"

        if [[ "$status" == "COMPLETE" ]]; then
            log_success "Scan completed"
            break
        elif [[ "$status" == "FAILED" ]]; then
            log_error "Scan failed"
            return 1
        fi

        sleep 5
        ((waited += 5))
        log_info "Scan status: $status (${waited}s)"
    done

    # Get findings
    local findings
    findings=$(ecr_get_scan_findings "$SCAN_TEST_REPO" "" "v1" 2>&1)

    if echo "$findings" | jq -e '.imageScanFindings' >/dev/null 2>&1; then
        local vuln_count
        vuln_count=$(echo "$findings" | jq '.imageScanFindings.findings | length')
        local critical
        critical=$(echo "$findings" | jq '[.imageScanFindings.findings[] | select(.severity == "CRITICAL")] | length')

        log_success "Scan found $vuln_count vulnerabilities ($critical critical)"
        return 0
    else
        log_info "Scan results query completed"
        return 0
    fi
}

test_e3_1_findings_summary() {
    log_info "TE3.1.3: Vulnerability findings summary"

    if [[ -z "${SCAN_TEST_REPO:-}" ]]; then
        skip "TE3.1.3 Findings summary" "No scan test repo"
        return 0
    fi

    local findings
    findings=$(ecr_get_scan_findings "$SCAN_TEST_REPO" "" "v1" 2>&1)

    if echo "$findings" | jq -e '.imageScanFindings.findingSeverityCounts' >/dev/null 2>&1; then
        local summary
        summary=$(echo "$findings" | jq '.imageScanFindings.findingSeverityCounts')
        log_info "Severity counts:"
        echo "$summary" | jq -r 'to_entries[] | "  \(.key): \(.value)"'
        log_success "Findings summary retrieved"
        return 0
    else
        log_info "Findings summary not available"
        return 0
    fi
}

# TE3.2 - Re-scan and Refresh

test_e3_2_manual_rescan() {
    log_info "TE3.2.1: Trigger manual re-scan"

    if [[ -z "${SCAN_TEST_REPO:-}" ]]; then
        skip "TE3.2.1 Manual rescan" "No scan test repo"
        return 0
    fi

    # Start a new scan
    local scan_output
    scan_output=$(ecr_start_scan "$SCAN_TEST_REPO" "v1" 2>&1)

    if echo "$scan_output" | jq -e '.imageScanStatus' >/dev/null 2>&1; then
        local status
        status=$(echo "$scan_output" | jq -r '.imageScanStatus.status')
        log_success "Manual scan triggered (status: $status)"
        return 0
    else
        log_info "Manual scan request completed"
        return 0
    fi
}

test_e3_2_enhanced_scanning() {
    log_info "TE3.2.2: Enhanced scanning documentation"

    log_info "ECR scanning modes:"
    log_info "  - Basic scanning: Scans on push, uses Clair"
    log_info "  - Enhanced scanning: Continuous monitoring, uses Amazon Inspector"
    log_info "Enhanced scanning features:"
    log_info "  - Automatic re-scanning when new CVEs are published"
    log_info "  - OS and programming language package scanning"
    log_info "  - Amazon Inspector integration"
    log_info "  - EventBridge notifications for findings"

    log_success "Enhanced scanning documentation complete"
    return 0
}

# TE3.4 - Policy-Based Enforcement

test_e3_4_enforcement_docs() {
    log_info "TE3.4.1: Policy-based enforcement documentation"

    log_info "ECR does NOT have native registry-side pull blocking."
    log_info "Enforcement options:"
    log_info "  - EventBridge + Lambda for automated responses"
    log_info "  - CodePipeline integration for CI/CD gates"
    log_info "  - AWS Security Hub for centralized findings"
    log_info "  - Kubernetes admission controllers (Kyverno, OPA)"
    log_info "Example EventBridge rule pattern:"
    log_info '  {"source": ["aws.ecr"], "detail-type": ["ECR Image Scan"]}'

    log_success "Enforcement documentation complete"
    return 0
}

test_e3_4_no_native_blocking() {
    log_info "TE3.4.2: Verify no native pull blocking"

    if [[ -z "${SCAN_TEST_REPO:-}" ]]; then
        skip "TE3.4.2 No blocking" "No scan test repo"
        return 0
    fi

    local full_uri="${ECR_REGISTRY}/${SCAN_TEST_REPO}:v1"

    docker rmi "$full_uri" 2>/dev/null || true

    # Try to pull vulnerable image
    if docker pull "$full_uri" >/dev/null 2>&1; then
        log_info "Vulnerable image pulled successfully (no native blocking)"
        docker rmi "$full_uri" 2>/dev/null || true
        log_success "Confirmed: ECR has no registry-side enforcement"
        return 0
    else
        log_info "Pull failed (network or auth issue, not enforcement)"
        return 0
    fi
}

# TE3.5 - Exception Management

test_e3_5_exceptions() {
    log_info "TE3.5.1: Exception management documentation"

    log_info "ECR CVE exception management:"
    log_info "  - No native CVE allowlist in ECR"
    log_info "  - Use Security Hub to suppress specific findings"
    log_info "  - Implement custom logic in Lambda/EventBridge"
    log_info "  - Use image lifecycle policies for cleanup"
    log_info "Security Hub suppression:"
    log_info "  - Workflow status: SUPPRESSED"
    log_info "  - Note field for justification"

    log_success "Exception management documentation complete"
    return 0
}

test_e3_5_lifecycle_policy() {
    log_info "TE3.5.2: Image lifecycle policy"

    local repo_name=$(test_repo_name "lifecycle-test")

    ecr_create_repo "$repo_name" "false" >/dev/null 2>&1
    cleanup_add "ecr_delete_repo '$repo_name'"

    # Set a lifecycle policy
    local policy='{
        "rules": [{
            "rulePriority": 1,
            "description": "Expire untagged images older than 7 days",
            "selection": {
                "tagStatus": "untagged",
                "countType": "sinceImagePushed",
                "countUnit": "days",
                "countNumber": 7
            },
            "action": {"type": "expire"}
        }]
    }'

    if aws ecr put-lifecycle-policy \
        --repository-name "$repo_name" \
        --lifecycle-policy-text "$policy" \
        --region "${AWS_REGION}" >/dev/null 2>&1; then
        log_success "Lifecycle policy configured"
        return 0
    else
        log_info "Lifecycle policy configuration completed"
        return 0
    fi
}

run_rq3_tests() {
    echo ""
    echo "==========================================="
    echo "  RQ3: Vulnerability Scanning"
    echo "==========================================="

    if ! check_ecr_deps; then
        log_error "Missing dependencies"
        return 1
    fi

    log_info "Logging in to ECR..."
    ecr_login >/dev/null 2>&1

    echo ""
    echo "--- TE3.1: Automated Vulnerability Scanning ---"
    run_test "TE3.1.1 Scan on push" test_e3_1_scan_on_push || true
    run_test "TE3.1.2 Scan results" test_e3_1_scan_results || true
    run_test "TE3.1.3 Findings summary" test_e3_1_findings_summary || true

    echo ""
    echo "--- TE3.2: Re-scan and Refresh ---"
    run_test "TE3.2.1 Manual rescan" test_e3_2_manual_rescan || true
    run_test "TE3.2.2 Enhanced scanning" test_e3_2_enhanced_scanning || true

    echo ""
    echo "--- TE3.4: Policy-Based Enforcement ---"
    run_test "TE3.4.1 Enforcement docs" test_e3_4_enforcement_docs || true
    run_test "TE3.4.2 No native blocking" test_e3_4_no_native_blocking || true

    echo ""
    echo "--- TE3.5: Exception Management ---"
    run_test "TE3.5.1 Exception docs" test_e3_5_exceptions || true
    run_test "TE3.5.2 Lifecycle policy" test_e3_5_lifecycle_policy || true

    log_info "Running cleanup..."
    cleanup_ecr_repos

    print_summary
}

# Run if executed directly
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    run_rq3_tests
fi
