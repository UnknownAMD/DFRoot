#!/system/bin/sh
# DWRoot post-late-load root hook: executed as uid=0 in the KernelSU domain
# (u:r:ksu:s0) by bootstrap, so pm/service manager is directly accessible.
touch /dev/rootsh_ran
LOG=/dev/rootsh.log
echo "=== root.sh $(date) uid=$(id) ===" > $LOG
for apk in /data/local/tmp/dwroot/*.apk; do
    [ -f "$apk" ] || continue
    echo "installing $apk" >> $LOG
    pm install -r "$apk" >> $LOG 2>&1
    echo "install exit=$?" >> $LOG
done
echo "=== done ===" >> $LOG
