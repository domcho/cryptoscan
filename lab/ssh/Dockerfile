# Lab target: an OpenSSH server from a chosen Debian release.
# For testing CryptoScan only. Never expose these containers to a network.
ARG BASE=debian:trixie-slim
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd \
 && ssh-keygen -A
ARG KEX=""
RUN if [ -n "$KEX" ]; then echo "KexAlgorithms $KEX" >> /etc/ssh/sshd_config; fi
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
