audit_network(){

echo -e "\e[33m"
log_and_echo "Section 7 - Network Information"
echo -e "\e[0m"

run_and_log "Routing Table" ip route
run_and_log "DNS Configuration" cat /etc/resolv.conf
run_and_log "ARP Table" ip neigh

}