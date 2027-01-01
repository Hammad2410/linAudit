 audit_filesystem(){

echo -e "\e[33m"
log_and_echo "Section 9 - File System Information"
echo -e "\e[0m"

run_and_log "SUID/SGID Files" find / -perm /6000 -type f 2>/dev/null
run_and_log "World-Writable Files" find / -xdev -type d -perm -0002 2>/dev/null

}