#!/bin/bash
# Registry Validation Tests - Common Functions
# Shared utilities for all registry test suites (Harbor, Docker Hub, ECR)

set -euo pipefail

#=============================================================================
# Test Counters (exported for subshells)
#=============================================================================
export PASSED=${PASSED:-0}
export FAILED=${FAILED:-0}
export SKIPPED=${SKIPPED:-0}

#=============================================================================
# Colors for output
#=============================================================================
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

#=============================================================================
# Logging
#=============================================================================
log_info() { echo -e "${BLUE}[INFO]${NC} $1"; }
log_success() { echo -e "${GREEN}[OK]${NC} $1"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }

#=============================================================================
# Assertions
#=============================================================================

assert_eq() {
    local actual="$1"
    local expected="$2"
    local msg="${3:-Values should be equal}"
    if [[ "$actual" == "$expected" ]]; then
        return 0
    else
        echo "Expected: '$expected', Got: '$actual'" >&2
        return 1
    fi
}

assert_neq() {
    local actual="$1"
    local unexpected="$2"
    local msg="${3:-Values should not be equal}"
    if [[ "$actual" != "$unexpected" ]]; then
        return 0
    else
        echo "Expected not: '$unexpected', Got: '$actual'" >&2
        return 1
    fi
}

assert_contains() {
    local haystack="$1"
    local needle="$2"
    local msg="${3:-Should contain substring}"
    if [[ "$haystack" == *"$needle"* ]]; then
        return 0
    else
        echo "Expected to contain: '$needle'" >&2
        return 1
    fi
}

assert_http_status() {
    local actual="$1"
    local expected="$2"
    local msg="${3:-HTTP status should match}"
    if [[ "$actual" == "$expected" ]]; then
        return 0
    else
        echo "Expected HTTP $expected, Got: $actual" >&2
        return 1
    fi
}

assert_http_success() {
    local status="$1"
    if [[ "$status" =~ ^2[0-9][0-9]$ ]]; then
        return 0
    else
        echo "Expected HTTP 2xx, Got: $status" >&2
        return 1
    fi
}

assert_http_error() {
    local status="$1"
    local expected="${2:-4}"  # Default to 4xx
    if [[ "$status" =~ ^${expected}[0-9][0-9]$ ]]; then
        return 0
    else
        echo "Expected HTTP ${expected}xx, Got: $status" >&2
        return 1
    fi
}

assert_exit_code() {
    local actual="$1"
    local expected="$2"
    if [[ "$actual" -eq "$expected" ]]; then
        return 0
    else
        echo "Expected exit code $expected, Got: $actual" >&2
        return 1
    fi
}

assert_json_field() {
    local json="$1"
    local field="$2"
    local expected="$3"
    local actual
    actual=$(echo "$json" | jq -r "$field")
    if [[ "$actual" == "$expected" ]]; then
        return 0
    else
        echo "JSON field $field: Expected '$expected', Got: '$actual'" >&2
        return 1
    fi
}

assert_json_exists() {
    local json="$1"
    local field="$2"
    local value
    value=$(echo "$json" | jq -r "$field")
    if [[ "$value" != "null" && -n "$value" ]]; then
        return 0
    else
        echo "JSON field $field does not exist or is null" >&2
        return 1
    fi
}

#=============================================================================
# Test Helpers
#=============================================================================

# Pass a test
pass() {
    local test_name="$1"
    local duration="${2:-}"
    if [[ -n "$duration" ]]; then
        echo -e "${GREEN}✓ PASS${NC}: $test_name (${duration})"
    else
        echo -e "${GREEN}✓ PASS${NC}: $test_name"
    fi
    ((PASSED++)) || true
    export PASSED
}

# Fail a test
fail() {
    local test_name="$1"
    local reason="${2:-}"
    local duration="${3:-}"
    local suffix=""
    [[ -n "$duration" ]] && suffix=" (${duration})"
    if [[ -n "$reason" ]]; then
        echo -e "${RED}✗ FAIL${NC}: $test_name - $reason${suffix}"
    else
        echo -e "${RED}✗ FAIL${NC}: $test_name${suffix}"
    fi
    ((FAILED++)) || true
    export FAILED
}

# Skip a test
skip() {
    local test_name="$1"
    local reason="${2:-}"
    if [[ -n "$reason" ]]; then
        echo -e "${YELLOW}○ SKIP${NC}: $test_name - $reason"
    else
        echo -e "${YELLOW}○ SKIP${NC}: $test_name"
    fi
    ((SKIPPED++)) || true
    export SKIPPED
}

# Run a test function and capture result with timing
# Note: Always returns 0 to prevent set -e from exiting the script
# Test results are tracked via PASSED/FAILED counters
run_test() {
    local test_name="$1"
    local test_func="$2"

    echo -e "\n${BLUE}Running:${NC} $test_name"

    local start_time end_time duration
    start_time=$(date +%s.%N 2>/dev/null || date +%s)

    if $test_func; then
        end_time=$(date +%s.%N 2>/dev/null || date +%s)
        duration=$(awk "BEGIN {printf \"%.1fs\", $end_time - $start_time}")
        pass "$test_name" "$duration"
    else
        end_time=$(date +%s.%N 2>/dev/null || date +%s)
        duration=$(awk "BEGIN {printf \"%.1fs\", $end_time - $start_time}")
        fail "$test_name" "" "$duration"
    fi
    # Always return 0 to continue running tests even with set -e
    return 0
}

# Print test summary
print_summary() {
    echo ""
    echo "==========================================="
    echo "              TEST SUMMARY"
    echo "==========================================="
    echo -e "  ${GREEN}Passed${NC}:  $PASSED"
    echo -e "  ${RED}Failed${NC}:  $FAILED"
    echo -e "  ${YELLOW}Skipped${NC}: $SKIPPED"
    echo "==========================================="

    if [[ "$FAILED" -gt 0 ]]; then
        return 1
    fi
    return 0
}

#=============================================================================
# Cleanup Tracking
#=============================================================================

CLEANUP_CMDS=()

cleanup_add() {
    CLEANUP_CMDS+=("$1")
}

cleanup_run() {
    log_info "Running cleanup..."
    for cmd in "${CLEANUP_CMDS[@]:-}"; do
        eval "$cmd" 2>/dev/null || true
    done
    CLEANUP_CMDS=()
}

# Trap for cleanup on exit
trap cleanup_run EXIT

#=============================================================================
# Docker Helpers (registry-agnostic)
#=============================================================================

docker_tag() {
    local src="$1"
    local dst="$2"
    docker tag "$src" "$dst" 2>&1
}

docker_push() {
    local image="$1"
    docker push "$image" 2>&1
}

docker_pull() {
    local image="$1"
    docker pull "$image" 2>&1
}

#=============================================================================
# Utility Functions
#=============================================================================

# Wait for condition with timeout
wait_for() {
    local condition="$1"
    local timeout="${2:-60}"
    local interval="${3:-2}"
    local elapsed=0

    while ! eval "$condition" 2>/dev/null; do
        if [[ "$elapsed" -ge "$timeout" ]]; then
            echo "Timeout waiting for: $condition" >&2
            return 1
        fi
        sleep "$interval"
        ((elapsed += interval))
    done
    return 0
}

# Generate random string
random_string() {
    local length="${1:-8}"
    LC_ALL=C tr -dc 'a-z0-9' < /dev/urandom 2>/dev/null | head -c "$length" || true
}

# Get image digest from local image
get_digest() {
    local image="$1"
    docker inspect --format='{{index .RepoDigests 0}}' "$image" 2>/dev/null | cut -d'@' -f2
}

# URL encode string
urlencode() {
    local string="$1"
    python3 -c "import urllib.parse; print(urllib.parse.quote('$string', safe=''))"
}

#=============================================================================
# Tool Availability Checks
#=============================================================================

check_cosign() {
    command -v cosign &>/dev/null
}

check_notation() {
    command -v notation &>/dev/null
}

check_oras() {
    command -v oras &>/dev/null
}
