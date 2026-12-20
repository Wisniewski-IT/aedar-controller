#!/bin/sh
set -eu

umask 077

host_key_secret=/run/secrets/aedar_sshd_host_ed25519_key
authorized_keys_secret=/run/secrets/aedar_authorized_keys
runtime_dir=/run/aedar-sshd

if [ ! -f "$host_key_secret" ]; then
  echo 'missing aedar_sshd_host_ed25519_key secret' >&2
  exit 1
fi
if [ ! -f "$authorized_keys_secret" ]; then
  echo 'missing aedar_authorized_keys secret/config' >&2
  exit 1
fi

mkdir -p "$runtime_dir" /run/sshd /home/aedar/.ssh /var/lib/aedar/locks /var/lib/aedar/logs
chown aedar:aedar /var/lib/aedar /var/lib/aedar/locks /var/lib/aedar/logs
chmod 0700 /var/lib/aedar /var/lib/aedar/locks /var/lib/aedar/logs
cp "$host_key_secret" "$runtime_dir/ssh_host_ed25519_key"
chmod 0600 "$runtime_dir/ssh_host_ed25519_key"
cp "$authorized_keys_secret" /home/aedar/.ssh/authorized_keys
chown -R aedar:aedar /home/aedar/.ssh
chmod 0700 /home/aedar/.ssh
chmod 0600 /home/aedar/.ssh/authorized_keys

cp /etc/ssh/sshd_config_aedar "$runtime_dir/sshd_config"
revision=${AEDAR_REPOSITORY_REF:-}
case "$revision" in
  *[!0-9a-f]*) echo 'AEDAR_REPOSITORY_REF must be a lowercase full commit SHA' >&2; exit 1 ;;
esac
if [ "${#revision}" -ne 40 ]; then
  echo 'AEDAR_REPOSITORY_REF must be a lowercase full commit SHA' >&2
  exit 1
fi
printf '\nSetEnv AEDAR_REPOSITORY_REF=%s\n' "$revision" >> "$runtime_dir/sshd_config"
chmod 0600 "$runtime_dir/sshd_config"

policy_file=${AEDAR_POLICY:-/etc/aedar/policy.yml}
known_hosts_file=${AEDAR_KNOWN_HOSTS:-/etc/aedar/known_hosts}
if [ ! -f "$policy_file" ]; then
  echo 'missing aedar policy file (AEDAR_POLICY)' >&2
  exit 1
fi
if [ ! -f "$known_hosts_file" ]; then
  echo 'missing aedar pinned known_hosts file (AEDAR_KNOWN_HOSTS)' >&2
  exit 1
fi
if ! /usr/local/bin/aedar-controller --check-config; then
  echo 'aedar controller configuration invalid; refusing to start sshd' >&2
  exit 1
fi

exec /usr/sbin/sshd -D -e -f "$runtime_dir/sshd_config"
