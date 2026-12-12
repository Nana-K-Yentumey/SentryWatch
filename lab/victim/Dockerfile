# Lab victim: SSH, FTP and a small web app on one host.
FROM ubuntu:24.04

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        openssh-server python3-flask vsftpd \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /bin/bash labuser \
    && mkdir -p /run/sshd /var/run/vsftpd/empty \
    && ssh-keygen -A

COPY sshd-lab.conf /etc/ssh/sshd_config.d/lab.conf
COPY vsftpd.conf /etc/vsftpd.conf
COPY webapp.py entrypoint.sh /lab/

EXPOSE 21 22 8080
ENTRYPOINT ["/bin/sh", "/lab/entrypoint.sh"]
