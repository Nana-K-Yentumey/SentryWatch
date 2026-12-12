#!/bin/sh
# Start the victim's services: sshd and vsftpd in the background, the web app
# in the foreground so the container stops when it does.
set -eu

: "${LAB_USER_PASSWORD:?LAB_USER_PASSWORD must be set}"
echo "labuser:${LAB_USER_PASSWORD}" | chpasswd

/usr/sbin/sshd
/usr/sbin/vsftpd /etc/vsftpd.conf &
exec python3 /lab/webapp.py
