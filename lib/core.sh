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
    local exit_code=0
    local started_at elapsed status reason

    shift

    printf '\n--- %s ---\n' "$title" >> "$OUTPUT_FILE" || fatal_error "Unable to write audit heading."

    started_at=$SECONDS

    execute_with_timeout "$@" \
        </dev/null >> "$OUTPUT_FILE" 2>&1 || status=$?

    elapsed="$((SECONDS - started_at))s"    

    case "$exit_code" in
        0)
            status="SUCCESS"
            reason="Command completed"
            ;;
        124)
            status="TIMEOUT"
            reason="Timeout indicator or command returned 124"
            ;;
        125)
            status="FAILED"
            reason="Timeout runner error or command returned 125"
            ;;
        126)
            status="FAILED"
            reason="Command could not be invoked or returned 126"
            ;;
        127)
            status="FAILED"
            reason="Command not found or returned 127"
            ;;
        137)
            status="TERMINATED"
            reason="SIGKILL indicator or command returned 137"
            ;;
        *)
            status="FAILED"
            reason="Command returned a non-zero status"
            ;;
    esac

    record_check_result \
        "$status" "$exit_code" "$elapsed" "$reason"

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

        record_check_result "SKIPPED" "N/A" "N/A" \
    "Root privileges required"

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
    local duration="${3:-N/A}"
    local reason="${4:-Not specified}"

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

    printf '[STATUS] %s | Exit Code: %s | Duration: %s | Reason: %s\n' \
    "$status" "$exit_code" "$duration" "$reason" >> "$OUTPUT_FILE" ||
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