# The control of the benchmark: a real Ubuntu 22.04 with an SSH server. A check that this host
# fails would be a wrong check. The same image plays the web server of the attacker.
# The password is public. The benchmark binds the port to 127.0.0.1 and removes the container.
FROM ubuntu:22.04

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates cron curl file iproute2 iptables less net-tools openssh-server procps python3 rsyslog sudo wget \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd /srv/bins \
 && useradd -m -s /bin/bash -G sudo,adm ubuntu \
 && echo 'ubuntu:benchmark' | chpasswd \
 && echo 'ubuntu ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/90-ubuntu \
 && printf '#!/bin/sh\necho "xmrig placeholder: it does nothing"\n' > /srv/bins/xmrig \
 && printf 'benchmark file\n' > /srv/cs17

EXPOSE 22
CMD ["sh", "-c", "rsyslogd; service cron start; exec /usr/sbin/sshd -D"]
