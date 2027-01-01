audit_backup(){

echo -e "\e[33m"
log_and_echo "Section 11 - Backup and Recovery"
echo -e "\e[0m"

run_and_log "Backup Schedule Metadata";  ls -l /etc/crontab

}