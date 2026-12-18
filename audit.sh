#!/bin/bash

umask 077

COMMAND_TIMEOUT="${LINAUDIT_TIMEOUT:-30}"

OUTPUT_FILE=$(mktemp --suffix=.log \
    "linux_system_info_$(date +%Y%m%d%H%M%S)_XXXXXX") || {
    echo "Error: Unable to create secure audit log." >&2
    exit 1
}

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

echo -e "\e[33m"
log_and_echo "Section 1 - System Information"
echo -e "\e[0m"

run_and_log "OS Distribution" cat /etc/*-release | grep PRETTY_NAME | cut -d '\"' -f2
run_and_log "Kernel" uname -r
run_and_log "Hostname" hostname -f
run_and_log "Uptime" uptime -p
run_and_log "Architecture" uname -m

echo -e "\e[33m"
log_and_echo "Section 2 - Hardware Information"
echo -e "\e[0m"

run_and_log "CPU Info" lscpu
run_and_log "Memory Info" free -h
run_and_log "Disk Information" df -h; lsblk
run_and_log "Network Interfaces" ip addr show

echo -e "\e[33m"
log_and_echo "Section 3 - User & Account Information"
echo -e "\e[0m"

run_and_log "Users" cat /etc/passwd | awk -F: '{print \$1}'
run_and_log "Password Policies" chage -l $(whoami)
run_and_log "Privileged Accounts" getent group sudo wheel
run_and_log "Currently Logged-in Users" who

echo -e "\e[33m"
log_and_echo "Section 4 - Security Configurations"
echo -e "\e[0m"

run_root_and_log "iptables Firewall Rules" iptables -L -n
run_root_and_log "Firewalld Configuration" firewall-cmd --list-all
run_and_log "SELinux Status" sestatus || echo 'SELinux not installed'
run_and_log "Listening Ports" ss -tuln

collect_ssh_settings() {
    awk '
        tolower($1) ~ /^(permitrootlogin|passwordauthentication|pubkeyauthentication|permitemptypasswords|kbdinteractiveauthentication|maxauthtries|x11forwarding|allowtcpforwarding|usepam)$/ {
            print $1, $2
        }
    ' /etc/ssh/sshd_config
}

run_and_log "SSH Security Settings" collect_ssh_settings

echo -e "\e[33m"
log_and_echo "Section 5 - Installed Software"
echo -e "\e[0m"
run_and_log "Packages" dpkg -l || rpm -qa

echo -e "\e[33m"
log_and_echo "Section 6 - Process & Service Information"
echo -e "\e[0m"

run_and_log "Running Processes" ps -eo pid,ppid,user,comm,pcpu,pmem,stat
run_and_log "Cron Permissions" ls -ld /etc/cron.*
run_and_log "Cron File Metadata" ls -l /etc/cron.*
run_and_log "System Timers" systemctl list-timers --all --no-pager
run_and_log "Active Services" systemctl list-units --type=service --state=running --no-pager

echo -e "\e[33m"
log_and_echo "Section 7 - Network Information"
echo -e "\e[0m"

run_and_log "Routing Table" ip route
run_and_log "DNS Configuration" cat /etc/resolv.conf
run_and_log "ARP Table" ip neigh

echo -e "\e[33m"
log_and_echo "Section 8 - Logging & Monitoring"
echo -e "\e[0m"

run_and_log "Log Rotation" cat /etc/logrotate.conf; ls /etc/logrotate.d/

echo -e "\e[33m"
log_and_echo "Section 9 - File System Information"
echo -e "\e[0m"

run_and_log "SUID/SGID Files" find / -perm /6000 -type f 2>/dev/null
run_and_log "World-Writable Files" find / -xdev -type d -perm -0002 2>/dev/null

echo -e "\e[33m"
log_and_echo "Section 10 - Critical Configuration Files"
echo -e "\e[0m"
for file in /etc/passwd /etc/shadow /etc/hosts /etc/fstab /etc/sudoers; do
    run_and_log "$file permissions" ls -l $file
done

echo -e "\e[33m"
log_and_echo "Section 11 - Backup and Recovery"
echo -e "\e[0m"

run_and_log "Backup Schedule Metadata";  ls -l /etc/crontab

echo -e "\e[33m"
log_and_echo "Section 12 - Vulnerability Assessment"
echo -e "\e[0m"
run_and_log "Kernel version for CVE checks" uname -a

echo -e "\e[32m"
echo -e "\n\nInformation collection complete. Output saved to $OUTPUT_FILE"
