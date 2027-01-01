audit_configuration(){

echo -e "\e[33m"
log_and_echo "Section 10 - Critical Configuration Files"
echo -e "\e[0m"
for file in /etc/passwd /etc/shadow /etc/hosts /etc/fstab /etc/sudoers; do
    run_and_log "$file permissions" ls -l $file
done

}