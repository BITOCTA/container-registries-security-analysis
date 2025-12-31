#!/bin/bash
# ECR Validation Tests - ECR-Specific Functions
# API helpers and utilities specific to AWS ECR

# Source base common functions
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../common.sh"

#=============================================================================
# ECR Configuration
#=============================================================================
export AWS_REGION="${AWS_REGION:?AWS_REGION environment variable required}"
export AWS_ACCOUNT_ID="${AWS_ACCOUNT_ID:?AWS_ACCOUNT_ID environment variable required}"
export UNIQUE_NAME="${UNIQUE_NAME:-ecr-validation-$(random_string 6)}"
export ECR_REGISTRY="${AWS_ACCOUNT_ID}.dkr.ecr.${AWS_REGION}.amazonaws.com"

#=============================================================================
# ECR Prerequisites Check
#=============================================================================

check_ecr_deps() {
    local missing=()
    command -v aws &>/dev/null || missing+=("aws")
    command -v docker &>/dev/null || missing+=("docker")
    command -v jq &>/dev/null || missing+=("jq")

    if [[ ${#missing[@]} -gt 0 ]]; then
        log_error "Missing dependencies: ${missing[*]}"
        return 1
    fi
    return 0
}

#=============================================================================
# ECR Authentication
#=============================================================================

ecr_login() {
    local token
    token=$(aws ecr get-login-password --region "${AWS_REGION}")
    echo "${token}" | docker login --username AWS --password-stdin "${ECR_REGISTRY}" 2>&1
}

ecr_logout() {
    docker logout "${ECR_REGISTRY}" 2>&1 || true
}

#=============================================================================
# ECR Repository Management
#=============================================================================

ecr_create_repo() {
    local repo_name="$1"
    local scan_on_push="${2:-true}"
    local immutable="${3:-false}"

    local args=(
        --repository-name "${repo_name}"
        --region "${AWS_REGION}"
    )

    if [[ "$scan_on_push" == "true" ]]; then
        args+=(--image-scanning-configuration scanOnPush=true)
    fi

    if [[ "$immutable" == "true" ]]; then
        args+=(--image-tag-mutability IMMUTABLE)
    fi

    aws ecr create-repository "${args[@]}" 2>&1
}

ecr_delete_repo() {
    local repo_name="$1"
    aws ecr delete-repository --repository-name "${repo_name}" \
        --region "${AWS_REGION}" --force 2>&1 || true
}

ecr_describe_repo() {
    local repo_name="$1"
    aws ecr describe-repositories --repository-names "${repo_name}" \
        --region "${AWS_REGION}" 2>&1
}

ecr_list_images() {
    local repo_name="$1"
    aws ecr list-images --repository-name "${repo_name}" \
        --region "${AWS_REGION}" 2>&1
}

#=============================================================================
# ECR Scanning
#=============================================================================

ecr_get_scan_findings() {
    local repo_name="$1"
    local image_digest="${2:-}"
    local image_tag="${3:-}"

    local args=(
        --repository-name "${repo_name}"
        --region "${AWS_REGION}"
    )

    if [[ -n "$image_digest" ]]; then
        args+=(--image-id imageDigest="${image_digest}")
    elif [[ -n "$image_tag" ]]; then
        args+=(--image-id imageTag="${image_tag}")
    fi

    aws ecr describe-image-scan-findings "${args[@]}" 2>&1
}

ecr_start_scan() {
    local repo_name="$1"
    local image_tag="$2"

    aws ecr start-image-scan \
        --repository-name "${repo_name}" \
        --image-id imageTag="${image_tag}" \
        --region "${AWS_REGION}" 2>&1
}

ecr_wait_for_scan() {
    local repo_name="$1"
    local image_tag="$2"
    local timeout="${3:-120}"

    log_info "Waiting for scan to complete (timeout: ${timeout}s)..."

    local elapsed=0
    while [[ "$elapsed" -lt "$timeout" ]]; do
        local status
        status=$(ecr_get_scan_findings "$repo_name" "" "$image_tag" 2>/dev/null | \
            jq -r '.imageScanStatus.status // "PENDING"')

        if [[ "$status" == "COMPLETE" ]]; then
            log_success "Scan completed"
            return 0
        elif [[ "$status" == "FAILED" ]]; then
            log_error "Scan failed"
            return 1
        fi

        sleep 5
        ((elapsed += 5))
    done

    log_warn "Scan timeout after ${timeout}s"
    return 1
}

#=============================================================================
# ECR Image Operations
#=============================================================================

ecr_push_image() {
    local repo_name="$1"
    local tag="${2:-latest}"
    local source_image="${3:-alpine:3.18}"

    local full_uri="${ECR_REGISTRY}/${repo_name}:${tag}"

    docker pull "$source_image" >/dev/null 2>&1 || true
    docker tag "$source_image" "$full_uri"
    docker push "$full_uri" 2>&1
}

ecr_get_image_digest() {
    local repo_name="$1"
    local tag="${2:-latest}"

    aws ecr describe-images \
        --repository-name "${repo_name}" \
        --image-ids imageTag="${tag}" \
        --region "${AWS_REGION}" \
        --query 'imageDetails[0].imageDigest' \
        --output text 2>/dev/null
}

#=============================================================================
# ECR IAM/Policy Helpers
#=============================================================================

ecr_set_repo_policy() {
    local repo_name="$1"
    local policy_text="$2"

    aws ecr set-repository-policy \
        --repository-name "${repo_name}" \
        --policy-text "$policy_text" \
        --region "${AWS_REGION}" 2>&1
}

ecr_get_repo_policy() {
    local repo_name="$1"

    aws ecr get-repository-policy \
        --repository-name "${repo_name}" \
        --region "${AWS_REGION}" 2>&1
}

#=============================================================================
# CloudTrail/Audit Helpers
#=============================================================================

ecr_get_cloudtrail_events() {
    local event_name="${1:-}"
    local start_time="${2:-}"
    local lookup_attrs=""

    if [[ -n "$event_name" ]]; then
        lookup_attrs="AttributeKey=EventName,AttributeValue=${event_name}"
    fi

    if [[ -n "$start_time" ]]; then
        aws cloudtrail lookup-events \
            --region "${AWS_REGION}" \
            --start-time "$start_time" \
            ${lookup_attrs:+--lookup-attributes "$lookup_attrs"} 2>&1
    else
        aws cloudtrail lookup-events \
            --region "${AWS_REGION}" \
            ${lookup_attrs:+--lookup-attributes "$lookup_attrs"} 2>&1
    fi
}

#=============================================================================
# Test Image Name Helper
#=============================================================================

test_repo_name() {
    local suffix="$1"
    echo "${UNIQUE_NAME}-${suffix}"
}

#=============================================================================
# ECR Cleanup
#=============================================================================

cleanup_ecr_repos() {
    log_info "Cleaning up ECR repositories matching: ${UNIQUE_NAME}-*"

    local repos
    repos=$(aws ecr describe-repositories --region "${AWS_REGION}" \
        --query "repositories[?starts_with(repositoryName, '${UNIQUE_NAME}')].repositoryName" \
        --output text 2>/dev/null) || true

    for repo in $repos; do
        log_info "Deleting repository: $repo"
        ecr_delete_repo "$repo" >/dev/null 2>&1 || true
    done
}
