#!/bin/bash
# Docker Hub Validation Tests - Common Functions
# Shared configuration, API helpers, and test utilities for Docker Hub

set -euo pipefail

# Get the directory where this script is located
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Source base common.sh for shared utilities (logging, assertions, test helpers)
source "${SCRIPT_DIR}/../common.sh"

#=============================================================================
# Docker Hub Configuration
#=============================================================================
export DOCKERHUB_USER="${DOCKERHUB_USER:?DOCKERHUB_USER environment variable required}"
export DOCKERHUB_TOKEN="${DOCKERHUB_TOKEN:?DOCKERHUB_TOKEN environment variable required}"
export DOCKERHUB_NAMESPACE="${DOCKERHUB_NAMESPACE:-$DOCKERHUB_USER}"

# API endpoints
export DOCKERHUB_HUB_API="https://hub.docker.com/v2"
export DOCKERHUB_REGISTRY="https://registry.hub.docker.com"
export DOCKERHUB_AUTH="https://auth.docker.io"

# Test configuration
export TEST_REPO="${DOCKERHUB_NAMESPACE}/validation-test"
export REGISTRY="docker.io"

# Rate limit handling
export RATE_LIMIT_DELAY="${RATE_LIMIT_DELAY:-1}"
export MAX_RETRIES="${MAX_RETRIES:-3}"

# JWT token cache
_DOCKERHUB_JWT=""
_DOCKERHUB_JWT_EXPIRY=0

#=============================================================================
# Docker Hub Hub API Helpers
#=============================================================================

# Get JWT token from Docker Hub (cached)
dockerhub_get_jwt() {
    local now
    now=$(date +%s)

    # Return cached token if still valid (tokens last ~5 minutes)
    if [[ -n "$_DOCKERHUB_JWT" && "$_DOCKERHUB_JWT_EXPIRY" -gt "$now" ]]; then
        echo "$_DOCKERHUB_JWT"
        return 0
    fi

    local response
    response=$(curl -sf -X POST "${DOCKERHUB_HUB_API}/users/login" \
        -H "Content-Type: application/json" \
        -d "{\"username\":\"${DOCKERHUB_USER}\",\"password\":\"${DOCKERHUB_TOKEN}\"}" 2>/dev/null)

    if [[ -z "$response" ]]; then
        log_error "Failed to authenticate with Docker Hub"
        return 1
    fi

    _DOCKERHUB_JWT=$(echo "$response" | jq -r '.token // empty')
    if [[ -z "$_DOCKERHUB_JWT" ]]; then
        log_error "No token in Docker Hub response"
        return 1
    fi

    # Cache for 4 minutes (tokens expire in 5)
    _DOCKERHUB_JWT_EXPIRY=$((now + 240))
    echo "$_DOCKERHUB_JWT"
}

# GET request to Hub API
dockerhub_get() {
    local endpoint="$1"
    local token
    token=$(dockerhub_get_jwt) || return 1

    curl -sf -H "Authorization: JWT ${token}" "${DOCKERHUB_HUB_API}${endpoint}"
}

# POST request to Hub API
dockerhub_post() {
    local endpoint="$1"
    local data="${2:-}"
    local token
    token=$(dockerhub_get_jwt) || return 1

    if [[ -n "$data" ]]; then
        curl -sf -X POST -H "Authorization: JWT ${token}" \
            -H "Content-Type: application/json" \
            -d "$data" "${DOCKERHUB_HUB_API}${endpoint}"
    else
        curl -sf -X POST -H "Authorization: JWT ${token}" "${DOCKERHUB_HUB_API}${endpoint}"
    fi
}

# PATCH request to Hub API
dockerhub_patch() {
    local endpoint="$1"
    local data="$2"
    local token
    token=$(dockerhub_get_jwt) || return 1

    curl -sf -X PATCH -H "Authorization: JWT ${token}" \
        -H "Content-Type: application/json" \
        -d "$data" "${DOCKERHUB_HUB_API}${endpoint}"
}

# DELETE request to Hub API
dockerhub_delete() {
    local endpoint="$1"
    local token
    token=$(dockerhub_get_jwt) || return 1

    curl -sf -X DELETE -H "Authorization: JWT ${token}" "${DOCKERHUB_HUB_API}${endpoint}"
}

# Get HTTP status code only
dockerhub_status() {
    local method="${1:-GET}"
    local endpoint="$2"
    local data="${3:-}"
    local token
    token=$(dockerhub_get_jwt) || echo ""

    if [[ "$method" == "GET" ]]; then
        curl -sf -H "Authorization: JWT ${token}" \
            -o /dev/null -w "%{http_code}" "${DOCKERHUB_HUB_API}${endpoint}" 2>/dev/null || echo "000"
    elif [[ "$method" == "DELETE" ]]; then
        curl -sf -H "Authorization: JWT ${token}" \
            -X DELETE -o /dev/null -w "%{http_code}" "${DOCKERHUB_HUB_API}${endpoint}" 2>/dev/null || echo "000"
    else
        curl -sf -H "Authorization: JWT ${token}" \
            -X "$method" -H "Content-Type: application/json" -d "$data" \
            -o /dev/null -w "%{http_code}" "${DOCKERHUB_HUB_API}${endpoint}" 2>/dev/null || echo "000"
    fi
}

#=============================================================================
# Docker Hub Registry API Helpers (OCI Distribution)
#=============================================================================

# Get Bearer token for registry operations
dockerhub_registry_token() {
    local scope="$1"  # e.g., "repository:user/repo:pull,push"

    local response
    response=$(curl -sf -u "${DOCKERHUB_USER}:${DOCKERHUB_TOKEN}" \
        "${DOCKERHUB_AUTH}/token?service=registry.docker.io&scope=${scope}" 2>/dev/null)

    if [[ -z "$response" ]]; then
        log_error "Failed to get registry token"
        return 1
    fi

    echo "$response" | jq -r '.token // empty'
}

# GET from registry API
dockerhub_registry_get() {
    local repo="$1"
    local path="$2"
    local scope="repository:${repo}:pull"
    local token
    token=$(dockerhub_registry_token "$scope") || return 1

    curl -sf -H "Authorization: Bearer ${token}" \
        -H "Accept: application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.v2+json,application/vnd.oci.image.index.v1+json" \
        "${DOCKERHUB_REGISTRY}/v2/${repo}${path}"
}

# OCI Referrers API
dockerhub_referrers() {
    local repo="$1"
    local digest="$2"
    local scope="repository:${repo}:pull"
    local token
    token=$(dockerhub_registry_token "$scope") || return 1

    curl -sf -H "Authorization: Bearer ${token}" \
        -H "Accept: application/vnd.oci.image.index.v1+json" \
        "${DOCKERHUB_REGISTRY}/v2/${repo}/referrers/${digest}"
}

# Get manifest by reference (tag or digest)
dockerhub_get_manifest() {
    local repo="$1"
    local reference="$2"
    dockerhub_registry_get "$repo" "/manifests/${reference}"
}

# Get blob by digest
dockerhub_get_blob() {
    local repo="$1"
    local digest="$2"
    dockerhub_registry_get "$repo" "/blobs/${digest}"
}

#=============================================================================
# Rate Limit Handling
#=============================================================================

# Wrapper for rate-limited operations
with_rate_limit() {
    local cmd="$1"
    local retry=0

    while [[ $retry -lt $MAX_RETRIES ]]; do
        sleep "$RATE_LIMIT_DELAY"
        if eval "$cmd"; then
            return 0
        fi
        ((retry++))
        log_info "Retrying ($retry/$MAX_RETRIES)..."
        sleep $((RATE_LIMIT_DELAY * retry * 2))
    done
    return 1
}

#=============================================================================
# Docker Hub Specific Docker Helpers
#=============================================================================

# Login to Docker Hub
dockerhub_docker_login() {
    echo "$DOCKERHUB_TOKEN" | docker login -u "$DOCKERHUB_USER" --password-stdin 2>&1
}

# Logout from Docker Hub
dockerhub_docker_logout() {
    docker logout 2>&1 || true
}

# Push to Docker Hub
dockerhub_docker_push() {
    local image="$1"
    docker push "$image" 2>&1
}

# Pull from Docker Hub
dockerhub_docker_pull() {
    local image="$1"
    docker pull "$image" 2>&1
}

# Tag for Docker Hub
dockerhub_docker_tag() {
    local src="$1"
    local dst="$2"
    docker tag "$src" "$dst" 2>&1
}

#=============================================================================
# Repository Helpers
#=============================================================================

# Create a test repository (by pushing a minimal image)
create_test_repo() {
    local repo="$1"
    local tag="${2:-latest}"

    # Pull a small base image
    docker pull alpine:3.18 >/dev/null 2>&1 || true

    # Tag and push
    docker tag alpine:3.18 "${repo}:${tag}"
    dockerhub_docker_login >/dev/null 2>&1
    dockerhub_docker_push "${repo}:${tag}" >/dev/null 2>&1
}

# Delete a tag from Docker Hub
delete_tag() {
    local namespace="$1"
    local repo="$2"
    local tag="$3"

    dockerhub_delete "/repositories/${namespace}/${repo}/tags/${tag}/"
}

# Delete entire repository
delete_repo() {
    local namespace="$1"
    local repo="$2"

    dockerhub_delete "/repositories/${namespace}/${repo}/"
}

# Get repository info
get_repo_info() {
    local namespace="$1"
    local repo="$2"

    dockerhub_get "/repositories/${namespace}/${repo}/"
}

# List tags
list_tags() {
    local namespace="$1"
    local repo="$2"

    dockerhub_get "/repositories/${namespace}/${repo}/tags/"
}

#=============================================================================
# Image Digest Helpers
#=============================================================================

# Get digest of pushed image
get_pushed_digest() {
    local image="$1"
    docker inspect --format='{{index .RepoDigests 0}}' "$image" 2>/dev/null | cut -d'@' -f2
}

# Get digest from registry
get_registry_digest() {
    local repo="$1"
    local tag="$2"

    local manifest
    manifest=$(dockerhub_get_manifest "$repo" "$tag")

    # For multi-arch images, get the digest of the index
    local media_type
    media_type=$(echo "$manifest" | jq -r '.mediaType // empty')

    if [[ "$media_type" == "application/vnd.oci.image.index.v1+json" ]]; then
        # Return the digest of the index itself (need to calculate)
        echo "$manifest" | sha256sum | cut -d' ' -f1 | sed 's/^/sha256:/'
    else
        # Single arch image - calculate manifest digest
        echo "$manifest" | sha256sum | cut -d' ' -f1 | sed 's/^/sha256:/'
    fi
}

#=============================================================================
# Tool Availability Checks
#=============================================================================

check_cosign() {
    if command -v cosign >/dev/null 2>&1; then
        return 0
    else
        log_info "cosign not installed, signature tests will be skipped"
        return 1
    fi
}

check_notation() {
    if command -v notation >/dev/null 2>&1; then
        return 0
    else
        log_info "notation not installed, notation tests will be skipped"
        return 1
    fi
}

check_oras() {
    if command -v oras >/dev/null 2>&1; then
        return 0
    else
        log_info "oras not installed, discovery tests will be skipped"
        return 1
    fi
}

check_scout() {
    if docker scout version >/dev/null 2>&1; then
        return 0
    else
        log_info "docker scout not available, scout tests will be skipped"
        return 1
    fi
}

check_buildx() {
    if docker buildx version >/dev/null 2>&1; then
        return 0
    else
        log_info "docker buildx not available, buildx tests will be skipped"
        return 1
    fi
}

# Check if buildx supports attestations (requires containerd image store)
check_buildx_attestations() {
    if ! check_buildx; then
        return 1
    fi

    # Try a quick build with attestation to see if it works
    # This is the most reliable method
    local test_dir
    test_dir=$(mktemp -d)
    echo "FROM scratch" > "${test_dir}/Dockerfile"

    local build_output
    build_output=$(docker buildx build --provenance=true --output=type=image,push=false "${test_dir}" 2>&1)
    local build_exit=$?

    rm -rf "$test_dir"
    docker rmi test-attestation-check:latest 2>/dev/null || true

    if echo "$build_output" | grep -qi "attestation.*not supported"; then
        log_info "Buildx attestations not supported (docker driver, no containerd image store)"
        return 1
    fi

    if [[ $build_exit -ne 0 ]]; then
        log_info "Buildx attestations test build failed"
        return 1
    fi

    return 0
}

#=============================================================================
# Prerequisites Check
#=============================================================================

check_prerequisites() {
    local missing=0

    # Required tools
    for cmd in docker curl jq; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            log_error "Required tool not found: $cmd"
            ((missing++))
        fi
    done

    # Check Docker Hub credentials
    if [[ -z "${DOCKERHUB_USER:-}" ]]; then
        log_error "DOCKERHUB_USER not set"
        ((missing++))
    fi
    if [[ -z "${DOCKERHUB_TOKEN:-}" ]]; then
        log_error "DOCKERHUB_TOKEN not set"
        ((missing++))
    fi

    # Optional tools (just log info)
    check_cosign || true
    check_notation || true
    check_oras || true
    check_scout || true
    check_buildx || true

    if [[ $missing -gt 0 ]]; then
        return 1
    fi
    return 0
}

#=============================================================================
# Test Setup and Teardown
#=============================================================================

# Unique test run ID
export TEST_RUN_ID="${TEST_RUN_ID:-$(date +%s)}"

# Generate unique test image name
test_image_name() {
    local suffix="${1:-test}"
    echo "${DOCKERHUB_NAMESPACE}/validation-${suffix}-${TEST_RUN_ID}"
}

# Cleanup test artifacts
cleanup_test_images() {
    local pattern="validation-*-${TEST_RUN_ID}"
    log_info "Cleaning up test images matching: ${DOCKERHUB_NAMESPACE}/${pattern}"

    # Remove local images
    docker images --format '{{.Repository}}:{{.Tag}}' | grep -E "^${DOCKERHUB_NAMESPACE}/validation-.*-${TEST_RUN_ID}" | while read -r img; do
        docker rmi "$img" 2>/dev/null || true
    done

    # Note: Remote cleanup requires API calls which have rate limits
    # We'll leave remote cleanup to manual or scheduled processes
}
