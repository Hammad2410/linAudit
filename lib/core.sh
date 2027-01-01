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
        printf 'Error: Missing command or title\n' >&2
        return 2
    fi

    local title="$1"
    local status=0

    shift

    printf '\n--- %s ---\n' "$title" >> "$OUTPUT_FILE" || return 1

    execute_with_timeout "$@" \
        </dev/null >> "$OUTPUT_FILE" 2>&1 || status=$?

    case "$status" in
        0)
            printf '[STATUS] SUCCESS\n' >> "$OUTPUT_FILE"
            ;;
        124)
            printf '[STATUS] TIMEOUT (%s seconds)\n' \
                "$COMMAND_TIMEOUT" >> "$OUTPUT_FILE"
            ;;
        137)
            printf '[STATUS] TERMINATED (exit code 137)\n' \
                >> "$OUTPUT_FILE"
            ;;
        *)
            printf '[STATUS] FAILED (exit code %s)\n' \
                "$status" >> "$OUTPUT_FILE"
            ;;
    esac

    return "$status"
}

run_root_and_log() {
    if [[ $# -lt 2 ]]; then
        printf 'Error: Missing command or title\n' >&2
        return 2
    fi

    if [[ "$EUID" -ne 0 ]]; then
        run_and_log "$1" printf '%s\n' \
            "[SKIPPED] Root privileges required."
        return
    fi

    run_and_log "$@"
}