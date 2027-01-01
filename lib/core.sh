OUTPUT_FILE=$(mktemp --suffix=.log \
    "linux_system_info_$(date +%Y%m%d%H%M%S)_XXXXXX") || {
    echo "Error: Unable to create secure audit log." >&2
    exit 1
}


initialize_audit(){

if [[ "$EUID" -eq 0 ]]; then
    AUDIT_MODE="privileged"
else
    AUDIT_MODE="limited"
fi

printf 'Audit Mode: %s\nEffective UID: %s\n' \
    "$AUDIT_MODE" "$EUID" | tee -a "$OUTPUT_FILE"

if [[ "$AUDIT_MODE" == "limited" ]]; then
    echo "[WARNING] Running without root privileges."
    echo "[WARNING] Some security checks will be skipped."
fi

echo -e "\e[32m"
cat << "EOF"
********************************************************************
*                                                                  *
*    ██╗     ██╗███╗   ██╗ █████╗ ██╗   ██╗██████╗ ██╗████████╗    *
*    ██║     ██║████╗  ██║██╔══██╗██║   ██║██╔══██╗██║╚══██╔══╝    *
*    ██║     ██║██╔██╗ ██║███████║██║   ██║██║  ██║██║   ██║       *
*    ██║     ██║██║╚██╗██║██╔══██║██║   ██║██║  ██║██║   ██║       *
*    ███████╗██║██║ ╚████║██║  ██║╚██████╔╝██████╔╝██║   ██║       *
*    ╚══════╝╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝   ╚═╝       *
*                                                                  *
********************************************************************
EOF
echo -e "\e[0m"

}


log_and_echo() {
    echo -e "\n===== $1 =====" | tee -a "$OUTPUT_FILE"
}

execute_with_timeout() {
    if declare -F -- "$1" >/dev/null; then
        (
            export -f "$1" || exit 1

            command timeout --kill-after=5s \
                "${COMMAND_TIMEOUT}s" \
                bash -c '"$@"' linaudit "$@"
        )
    else
        command timeout --kill-after=5s \
            "${COMMAND_TIMEOUT}s" "$@"
    fi
}



run_and_log() {
    if [[ $# -lt 2 ]]; then
        fatal_error "Missing command or audit title."
    fi


    local title="$1"
    local status=0

    shift

    printf '\n--- %s ---\n' "$title" >> "$OUTPUT_FILE" || fatal_error "Unable to write audit heading."

    execute_with_timeout "$@" \
        </dev/null >> "$OUTPUT_FILE" 2>&1 || status=$?

    case "$status" in
        0)
            record_check_result "SUCCESS" "$status"
            ;;
        124)
            record_check_result "TIMEOUT" "$status"
            ;;
        137)
            record_check_result "TERMINATED" "$status"
            ;;
        *)
            record_check_result "FAILED" "$status"
            ;;
    esac

    return 0
}

run_root_and_log() {
    if [[ $# -lt 2 ]]; then
        fatal_error "Missing privileged command or title."
    fi

    if [[ "$EUID" -ne 0 ]]; then
        printf '\n--- %s ---\n' "$1" >> "$OUTPUT_FILE" ||
            fatal_error "Unable to write audit heading."

        printf 'Root privileges required.\n' >> "$OUTPUT_FILE" ||
            fatal_error "Unable to write audit log."

        record_check_result "SKIPPED" "N/A"

        return 0
    fi

    run_and_log "$@"
}

initialize_error_handling() {
    TOTAL_CHECKS=0
    SUCCESSFUL_CHECKS=0
    FAILED_CHECKS=0
    TIMEOUT_CHECKS=0
    SKIPPED_CHECKS=0
}

fatal_error() {
    printf '[FATAL] %s\n' "$*" >&2
    exit 1
}

record_check_result() {
    local status="$1"
    local exit_code="$2"

    TOTAL_CHECKS=$((TOTAL_CHECKS + 1))

    case "$status" in
        SUCCESS)
            SUCCESSFUL_CHECKS=$((SUCCESSFUL_CHECKS + 1))
            ;;
        FAILED|TERMINATED)
            FAILED_CHECKS=$((FAILED_CHECKS + 1))
            ;;
        TIMEOUT)
            TIMEOUT_CHECKS=$((TIMEOUT_CHECKS + 1))
            ;;
        SKIPPED)
            SKIPPED_CHECKS=$((SKIPPED_CHECKS + 1))
            ;;
        *)
            fatal_error "Unknown check status: $status"
            ;;
    esac

    printf '[STATUS] %s | Exit Code: %s\n' \
        "$status" "$exit_code" >> "$OUTPUT_FILE" ||
        fatal_error "Unable to write audit results."
}

print_audit_summary() {
    printf '\n===== Audit Summary =====\n'
    printf 'Total Checks: %s\n' "$TOTAL_CHECKS"
    printf 'Successful:   %s\n' "$SUCCESSFUL_CHECKS"
    printf 'Failed:       %s\n' "$FAILED_CHECKS"
    printf 'Timeouts:     %s\n' "$TIMEOUT_CHECKS"
    printf 'Skipped:      %s\n' "$SKIPPED_CHECKS"
}