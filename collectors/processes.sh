audit_processes(){

echo -e "\e[33m"
log_and_echo "Section 6 - Process & Service Information"
echo -e "\e[0m"

run_and_log "Running Processes" ps -eo pid,ppid,user,comm,pcpu,pmem,stat
run_and_log "Cron Permissions" ls -ld /etc/cron.*
run_and_log "Cron File Metadata" ls -l /etc/cron.*
run_and_log "System Timers" systemctl list-timers --all --no-pager
run_and_log "Active Services" systemctl list-units --type=service --state=running --no-pager

}