audit_system(){

echo -e "\e[33m"
log_and_echo "Section 1 - System Information"
echo -e "\e[0m"

run_and_log "OS Distribution" cat /etc/*-release | grep PRETTY_NAME | cut -d '\"' -f2
run_and_log "Kernel" uname -r
run_and_log "Hostname" hostname -f
run_and_log "Uptime" uptime -p
run_and_log "Architecture" uname -m

}