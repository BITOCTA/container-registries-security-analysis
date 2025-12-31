#!/bin/bash
# Harbor Validation Tests - Harbor-Specific Functions
# API helpers and utilities specific to Harbor registry

# Source base common functions
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../common.sh"

#=============================================================================
# Harbor Configuration
#=============================================================================
export HARBOR_URL="${HARBOR_URL:-http://localhost}"
export HARBOR_USER="${HARBOR_USER:-admin}"
export HARBOR_PASS="${HARBOR_PASS:-Harbor12345}"
export PROJECT="${PROJECT:-test-validation}"
export REGISTRY="${REGISTRY:-localhost:80}"

#=============================================================================
# Harbor API Helpers
#=============================================================================

# Base API call with authentication
harbor_api() {
    curl -sk -u "${HARBOR_USER}:${HARBOR_PASS}" "$@"
}

# GET request
harbor_get() {
    local endpoint="$1"
    harbor_api "${HARBOR_URL}/api/v2.0${endpoint}"
}

# POST request with JSON body
harbor_post() {
    local endpoint="$1"
    local data="${2:-}"
    if [[ -n "$data" ]]; then
        harbor_api -X POST -H "Content-Type: application/json" -d "$data" "${HARBOR_URL}/api/v2.0${endpoint}"
    else
        harbor_api -X POST "${HARBOR_URL}/api/v2.0${endpoint}"
    fi
}

# PUT request with JSON body
harbor_put() {
    local endpoint="$1"
    local data="$2"
    harbor_api -X PUT -H "Content-Type: application/json" -d "$data" "${HARBOR_URL}/api/v2.0${endpoint}"
}

# PATCH request with JSON body
harbor_patch() {
    local endpoint="$1"
    local data="$2"
    harbor_api -X PATCH -H "Content-Type: application/json" -d "$data" "${HARBOR_URL}/api/v2.0${endpoint}"
}

# DELETE request
harbor_delete() {
    local endpoint="$1"
    harbor_api -X DELETE "${HARBOR_URL}/api/v2.0${endpoint}"
}

# Get HTTP status code only
harbor_status() {
    local method="${1:-GET}"
    local endpoint="$2"
    local data="${3:-}"

    if [[ "$method" == "GET" ]]; then
        curl -sk -u "${HARBOR_USER}:${HARBOR_PASS}" -o /dev/null -w "%{http_code}" "${HARBOR_URL}/api/v2.0${endpoint}"
    elif [[ "$method" == "DELETE" ]]; then
        curl -sk -u "${HARBOR_USER}:${HARBOR_PASS}" -X DELETE -o /dev/null -w "%{http_code}" "${HARBOR_URL}/api/v2.0${endpoint}"
    else
        curl -sk -u "${HARBOR_USER}:${HARBOR_PASS}" -X "$method" -H "Content-Type: application/json" -d "$data" -o /dev/null -w "%{http_code}" "${HARBOR_URL}/api/v2.0${endpoint}"
    fi
}

# OCI Distribution API (for referrers, etc.)
oci_get() {
    local path="$1"
    curl -sk -u "${HARBOR_USER}:${HARBOR_PASS}" "${HARBOR_URL}/v2${path}"
}

#=============================================================================
# Harbor Docker Helpers
#=============================================================================

docker_login() {
    local user="${1:-$HARBOR_USER}"
    local pass="${2:-$HARBOR_PASS}"
    echo "$pass" | docker login "$REGISTRY" -u "$user" --password-stdin 2>&1
}

docker_logout() {
    docker logout "$REGISTRY" 2>&1 || true
}

#=============================================================================
# Harbor Wait Helpers
#=============================================================================

# Wait for Harbor to be healthy
wait_for_harbor() {
    local timeout="${1:-120}"
    log_info "Waiting for Harbor to be healthy (timeout: ${timeout}s)..."

    wait_for "harbor_get /health | jq -e '.status == \"healthy\"'" "$timeout" 5
}

# Wait for scan to complete
wait_for_scan() {
    local project="$1"
    local repo="$2"
    local reference="$3"
    local timeout="${4:-120}"

    log_info "Waiting for scan to complete..."
    wait_for "harbor_get '/projects/${project}/repositories/${repo}/artifacts/${reference}?with_scan_overview=true' | jq -e '.scan_overview | .[] | .scan_status == \"Success\"'" "$timeout" 5
}

#=============================================================================
# Project Helpers
#=============================================================================

create_project() {
    local name="$1"
    local public="${2:-false}"

    harbor_post "/projects" "{\"project_name\": \"$name\", \"public\": $public}"
}

delete_project() {
    local name="$1"
    harbor_delete "/projects/$name"
}

get_project_id() {
    local name="$1"
    harbor_get "/projects?name=$name" | jq -r '.[0].project_id'
}

#=============================================================================
# Robot Account Helpers
#=============================================================================

create_robot() {
    local name="$1"
    local project="$2"
    local permissions="$3"  # JSON array of permissions
    local duration="${4:-30}"  # days, -1 for never expire

    local payload=$(cat <<EOF
{
    "name": "$name",
    "duration": $duration,
    "level": "project",
    "permissions": $permissions
}
EOF
)
    # Use system-level robot endpoint (project-level endpoint removed in Harbor 2.x)
    harbor_post "/robots" "$payload"
}

delete_robot() {
    local robot_id="$1"
    harbor_delete "/robots/${robot_id}"
}

#=============================================================================
# Scan Helpers
#=============================================================================

trigger_scan() {
    local project="$1"
    local repo="$2"
    local reference="$3"

    harbor_post "/projects/${project}/repositories/${repo}/artifacts/${reference}/scan"
}

get_vulnerabilities() {
    local project="$1"
    local repo="$2"
    local reference="$3"

    harbor_get "/projects/${project}/repositories/${repo}/artifacts/${reference}/additions/vulnerabilities"
}
