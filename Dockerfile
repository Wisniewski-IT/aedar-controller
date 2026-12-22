# Generic restricted aedar controller image. It contains no host keys,
# secrets, repository pins or target definitions: the operator-provisioned
# policy, pinned host keys and runtime secrets are all mounted at deploy time.
# The repository revision loaded at runtime is pinned separately by the
# operator through AEDAR_REPOSITORY_REF.
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

ARG ANSIBLE_CORE_VERSION=2.20.11

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
      ca-certificates \
      git \
      openssh-client \
      openssh-server \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/ssh/ssh_host_* \
    && ln -sf /usr/local/bin/python3 /usr/bin/python3 \
    && python3 -m pip install --no-cache-dir "ansible-core==${ANSIBLE_CORE_VERSION}" dnspython

COPY collections-requirements.yml /tmp/collections-requirements.yml
RUN ansible-galaxy collection install -r /tmp/collections-requirements.yml -p /opt/aedar/collections \
    && rm -f /tmp/collections-requirements.yml

RUN groupadd --system --gid 999 aedar \
    && useradd --system --uid 999 --gid aedar --create-home --home-dir /home/aedar --shell /bin/sh --password '*' aedar \
    && install -d -o aedar -g aedar -m 0700 /var/lib/aedar /var/lib/aedar/locks /var/lib/aedar/logs

COPY aedar_controller.py /usr/local/bin/aedar-controller
COPY start-sshd.sh /usr/local/bin/aedar-start-sshd
COPY sshd_config /etc/ssh/sshd_config_aedar

RUN chmod 0755 /usr/local/bin/aedar-controller /usr/local/bin/aedar-start-sshd \
    && chmod 0644 /etc/ssh/sshd_config_aedar

ENV ANSIBLE_COLLECTIONS_PATH=/opt/aedar/collections \
    ANSIBLE_NOCOLOR=1

EXPOSE 2222

# sshd itself starts as root; every deployment command runs as the aedar user
# because ForceCommand is executed in that user's SSH session.
ENTRYPOINT ["/usr/local/bin/aedar-start-sshd"]
