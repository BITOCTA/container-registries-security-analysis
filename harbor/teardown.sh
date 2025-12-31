#!/bin/bash
# Harbor Validation Tests - Teardown Script
# Stops Harbor and cleans up test artifacts

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/harbor_common.sh"

#=============================================================================
# Configuration
#=============================================================================
HARBOR_DIR="${SCRIPT_DIR}/harbor"
HARBOR_DATA_DIR="${SCRIPT_DIR}/harbor-data"
KEEP_DATA="${KEEP_DATA:-false}"
DEX_CONTAINER_NAME="dex-oidc"

#=============================================================================
# Stop Dex OIDC Provider
#=============================================================================
stop_dex() {
    log_info "Stopping Dex OIDC provider..."

    if docker ps -a --format '{{.Names}}' | grep -q "^${DEX_CONTAINER_NAME}$"; then
        docker rm -f "${DEX_CONTAINER_NAME}" 2>/dev/null || true
        log_success "Dex stopped and removed"
    else
        log_info "Dex container not found, skipping"
    fi
}

#=============================================================================
# Stop Harbor
#=============================================================================
stop_harbor() {
    log_info "Stopping Harbor..."

    if [[ -d "${HARBOR_DIR}" ]]; then
        cd "${HARBOR_DIR}"
        docker compose down -v 2>/dev/null || true
        cd "${SCRIPT_DIR}"
        log_success "Harbor stopped"
    else
        log_info "Harbor directory not found, skipping"
    fi
}

#=============================================================================
# Clean Up Test Artifacts
#=============================================================================
cleanup_test_artifacts() {
    log_info "Cleaning up test artifacts..."

    # Remove locally tagged test images
    docker images --format "{{.Repository}}:{{.Tag}}" | grep -E "^localhost/" | while read -r image; do
        docker rmi "$image" 2>/dev/null || true
    done

    # Logout from registry
    docker_logout

    log_success "Test artifacts cleaned"
}

#=============================================================================
# Remove Harbor Data
#=============================================================================
remove_harbor_data() {
    if [[ "$KEEP_DATA" == "true" ]]; then
        log_info "Keeping Harbor data (KEEP_DATA=true)"
        return 0
    fi

    log_info "Removing Harbor data..."

    # Remove data directory
    if [[ -d "${HARBOR_DATA_DIR}" ]]; then
        sudo rm -rf "${HARBOR_DATA_DIR}" 2>/dev/null || rm -rf "${HARBOR_DATA_DIR}" 2>/dev/null || true
        log_success "Harbor data removed"
    fi
}

#=============================================================================
# Remove Harbor Installation
#=============================================================================
remove_harbor_installation() {
    if [[ "$KEEP_DATA" == "true" ]]; then
        log_info "Keeping Harbor installation (KEEP_DATA=true)"
        return 0
    fi

    log_info "Removing Harbor installation..."

    # Remove Harbor directory
    if [[ -d "${HARBOR_DIR}" ]]; then
        rm -rf "${HARBOR_DIR}"
        log_success "Harbor installation removed"
    fi

    # Remove installer tarball
    local installer="${SCRIPT_DIR}/harbor-offline-installer-v*.tgz"
    rm -f $installer 2>/dev/null || true
}

#=============================================================================
# Clean Docker Resources
#=============================================================================
clean_docker_resources() {
    log_info "Cleaning Docker resources..."

    # Remove Harbor-related volumes
    docker volume ls -q | grep -E "^harbor" | while read -r vol; do
        docker volume rm "$vol" 2>/dev/null || true
    done

    # Remove Harbor-related networks
    docker network ls -q --filter "name=harbor" | while read -r net; do
        docker network rm "$net" 2>/dev/null || true
    done

    log_success "Docker resources cleaned"
}

#=============================================================================
# Print Summary
#=============================================================================
print_teardown_summary() {
    echo ""
    echo "==========================================="
    echo "       HARBOR TEARDOWN COMPLETE"
    echo "==========================================="
    echo ""
    if [[ "$KEEP_DATA" == "true" ]]; then
        echo "  Harbor data preserved in: ${HARBOR_DATA_DIR}"
        echo "  Restart with: cd harbor && docker compose up -d"
    else
        echo "  All Harbor resources have been removed"
    fi
    echo ""
}

#=============================================================================
# Main
#=============================================================================
main() {
    log_info "Starting Harbor teardown..."

    # Parse arguments
    while [[ $# -gt 0 ]]; do
        case $1 in
            --keep-data)
                KEEP_DATA="true"
                shift
                ;;
            *)
                log_warn "Unknown option: $1"
                shift
                ;;
        esac
    done

    stop_dex
    stop_harbor
    cleanup_test_artifacts
    clean_docker_resources
    remove_harbor_data
    remove_harbor_installation
    print_teardown_summary

    log_success "Teardown complete!"
}

# Run main if script is executed directly
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
