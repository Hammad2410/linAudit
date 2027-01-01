audit_security(){

echo -e "\e[33m"
log_and_echo "Section 4 - Security Configurations"
echo -e "\e[0m"

run_root_and_log "iptables Firewall Rules" iptables -L -n
run_root_and_log "Firewalld Configuration" firewall-cmd --list-all
run_and_log "SELinux Status" sestatus || echo 'SELinux not installed'
run_and_log "Listening Ports" ss -tuln
run_and_log "SSH Security Settings" collect_ssh_settings

}


collect_ssh_settings() {
    awk '
        tolower($1) ~ /^(permitrootlogin|passwordauthentication|pubkeyauthentication|permitemptypasswords|kbdinteractiveauthentication|maxauthtries|x11forwarding|allowtcpforwarding|usepam)$/ {
            print $1, $2
        }
    ' /etc/ssh/sshd_config
}