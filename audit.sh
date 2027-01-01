#!/bin/bash

umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" || exit 1

source "$SCRIPT_DIR/lib/config.sh" || exit 1
source "$SCRIPT_DIR/lib/core.sh" || exit 1

source "$SCRIPT_DIR/collectors/system.sh" || exit 1
source "$SCRIPT_DIR/collectors/hardware.sh" || exit 1
source "$SCRIPT_DIR/collectors/accounts.sh" || exit 1
source "$SCRIPT_DIR/collectors/security.sh" || exit 1
source "$SCRIPT_DIR/collectors/software.sh" || exit 1
source "$SCRIPT_DIR/collectors/processes.sh" || exit 1
source "$SCRIPT_DIR/collectors/network.sh" || exit 1
source "$SCRIPT_DIR/collectors/logging.sh" || exit 1
source "$SCRIPT_DIR/collectors/filesystem.sh" || exit 1
source "$SCRIPT_DIR/collectors/configuration.sh" || exit 1
source "$SCRIPT_DIR/collectors/backup.sh" || exit 1
source "$SCRIPT_DIR/collectors/vulnerability.sh" || exit 1

main(){
    
    initialize_audit || fatal_error "Audit initialization failed."
    audit_system
    audit_hardware
    audit_accounts
    audit_security
    audit_software
    audit_processes
    audit_network
    audit_logging
    audit_filesystem
    audit_configuration
    audit_backup
    audit_vulnerability

    print_audit_summary | tee -a "$OUTPUT_FILE" ||
        fatal_error "Unable to write audit summary."

    printf '\nReport saved: %s\n' "$OUTPUT_FILE"

    if (( FAILED_CHECKS + TIMEOUT_CHECKS + SKIPPED_CHECKS > 0 )); then
        return 2
    fi

    return 0

#echo -e "\e[32m"
#echo -e "\n\nInformation collection complete. Output saved to $OUTPUT_FILE"

}

main "$@"