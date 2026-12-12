# Client tools for the lab: attack tools, normal admin tools and tcpdump.
# One image serves the attacker, benign-client, spare-host and sensor roles.
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl hydra iputils-ping netcat-openbsd nmap \
        openssh-client procps sqlmap sshpass tcpdump \
    && rm -rf /var/lib/apt/lists/*

COPY passwords.txt /lab/passwords.txt
