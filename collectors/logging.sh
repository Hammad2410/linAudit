audit_logging(){

echo -e "\e[33m"
log_and_echo "Section 8 - Logging & Monitoring"
echo -e "\e[0m"

run_and_log "Log Rotation" cat /etc/logrotate.conf; ls /etc/logrotate.d/

}