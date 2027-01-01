audit_hardware(){

echo -e "\e[33m"
log_and_echo "Section 2 - Hardware Information"
echo -e "\e[0m"

run_and_log "CPU Info" lscpu
run_and_log "Memory Info" free -h
run_and_log "Disk Information" df -h; lsblk
run_and_log "Network Interfaces" ip addr show

}