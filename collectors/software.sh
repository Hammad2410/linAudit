audit_software(){

echo -e "\e[33m"
log_and_echo "Section 5 - Installed Software"
echo -e "\e[0m"
run_and_log "Packages" dpkg -l || rpm -qa

}