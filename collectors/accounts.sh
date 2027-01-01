audit_accounts(){

echo -e "\e[33m"
log_and_echo "Section 3 - User & Account Information"
echo -e "\e[0m"

run_and_log "Users" cat /etc/passwd | awk -F: '{print \$1}'
run_and_log "Password Policies" chage -l $(whoami)
run_and_log "Privileged Accounts" getent group sudo wheel
run_and_log "Currently Logged-in Users" who

}