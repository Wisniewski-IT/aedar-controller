# aedar controller

Generic restricted Ansible controller image. It is not a general Ansible
execution service: sshd exposes exactly one locked deployment entry point, and
everything deployment-specific is operator-provisioned configuration mounted
at deploy time. The image itself contains **no host keys, no secrets, no
repository pins and no target definitions**, so the same image can serve any
target the operator's policy allows. The first deployment is the manually
triggered `dev.einring.de` canary update.

## Security boundary

The controller accepts only this SSH command:

```text
deploy --target <policy-target> --image <approved-repository>:<tag>@sha256:<64 lowercase hex>
```

Allowed targets, their playbooks, inventories, approved image repositories and
static extra vars are fixed in the operator-provisioned policy file. The Git
repository URL is fixed there as well. Callers cannot choose a repository,
revision, inventory, playbook, extra vars, or shell command. The command is
parsed as an argument list after `shlex` splitting; it is never
shell-interpolated by the entry point. Reviewed playbook code remains a second
pinning layer: roles validate their own inputs again before acting.

Stdout is one JSON object with one of these statuses:

- `updated`
- `rejected`
- `update_failed_recovered`
- `update_failed_recovery_failed`

`target` is included once the invocation validated against the policy;
`reason`/`stage` give a coarse machine-readable cause without raw Ansible
output. The process exits `0` for transport-level command completion even when
the deployment status is negative, so callers must parse stdout rather than
rely on the SSH exit code. Raw Ansible output is written only to the
controller-local log with restrictive permissions. If the SSH connection drops
before stdout arrives, the outcome is unknown; callers must not retry
automatically or report success.

## Build

Build from the repository root with the small `controller/` build context:

```bash
docker build -t aedar-controller:test controller
```

The image contains pinned Ansible/core collection tooling, Git, OpenSSH and
the restricted entry point. It does not contain the Ansible repository, the
policy, host key pins, vault password, private keys, or the host Docker
socket.

The image is built and published from this repository (`controller/`), then
deployed digest-pinned like any other application image.

## Policy file

The deployment must mount a YAML policy file (default path
`/etc/aedar/policy.yml`, override with `AEDAR_POLICY`). Example for the
EinRing canary:

```yaml
repository_url: "git@github.com:Wisniewski-IT/aedar.git"
targets:
  dev.einring.de:
    playbook: "einring.yml"
    inventory: "inventory.yml"
    image_repository: "ghcr.io/manfredwisniewski/einring"
    image_vars:
      repository: "einring_canary_image_repository"
      tag: "einring_canary_image_tag"
      digest: "einring_canary_image_digest"
    result_file_var: "einring_canary_result_file"
    extra_vars:
      einring_canary_update: true
      einring_canary_expected_instance_id: "eindev"
      wit_generate_secrets: false
```

Schema rules:

- `repository_url` (required): the only Git remote the controller will clone,
  fetched at the pinned commit per run.
- `targets` (required, non-empty): map of allowed inventory host names. Only
  lowercase hostname characters; each entry requires:
  - `playbook` / `inventory`: simple file names relative to the repository
    root — no paths.
  - `image_repository`: the only accepted image repository for this target;
    the caller's reference must match it exactly and carry an immutable
    `sha256` digest.
  - `image_vars` (optional): names of the extra vars receiving the validated
    image repository/tag/digest. Defaults are the standard contract names
    `aedar_image_repository`, `aedar_image_tag`, `aedar_image_digest`.
  - `result_file_var` (optional): extra var receiving the result-file path the
    playbook must write. Defaults to `aedar_result_file`.
  - `extra_vars` (optional): static extra vars merged into every run. They
    must not reuse the dynamic image/result variable names.
  - `ssh_proxy_jump` (optional): `user@host[:port]` of an SSH jump host the
    target connection is routed through via `ProxyCommand`. The jump leg
    reuses the same managed-host key and pinned `known_hosts`; the jump host
    must authorize that key for forwarding to the target. Use for targets
    whose source IP must appear as a fixed, pre-approved address (e.g. a
    CrowdSec-whitelisted bastion) instead of the controller's own egress.
- Unknown keys, wrong types, path traversal, uppercase/malformed values or a
  missing/unreadable file make the controller fail closed: sshd refuses to
  start, and invocations are rejected with `policy_missing`/`policy_invalid`.

The contract between controller and playbook: the playbook run for a target
must write a small JSON object `{"status": ..., "stage": ...}` to the path in
the result-file variable, with a status from the status list above. An
optional `reason` string (a short machine-oriented cause such as the failed
task name — never raw Ansible output) is forwarded to the caller when
present; the controller normalizes whitespace and caps it at 200 characters.

## Runtime inputs

The container needs these runtime secrets/config values (never baked into the
image and never passed through callers):

| Mount | Purpose |
| --- | --- |
| `/run/secrets/aedar_sshd_host_ed25519_key` | private SSH host key for the controller endpoint |
| `/run/secrets/aedar_authorized_keys` | restricted trigger public key(s), one line per caller |
| `/run/secrets/aedar_repo_key` | read-only Git deploy key for the Ansible repository |
| `/run/secrets/aedar_target_key` | dedicated managed-host SSH key used by Ansible |
| `/run/secrets/aedar_vault_pass` | Ansible vault unlock credential |
| `/etc/aedar/policy.yml` | operator policy described above (not a secret, mount read-only) |
| `/etc/aedar/known_hosts` | pinned SSH host keys for the Git host and all managed hosts (not a secret, mount read-only) |

The sshd host key and authorized-keys file are read once by the root-owned
container entrypoint. The repository key, managed-host key, and vault password
must be readable by the non-root `aedar` user because deployments run in that
user's SSH session. Standard Docker secret mode `0444` is sufficient; do not
loosen them beyond the runtime container.

All paths are environment-overridable: `AEDAR_REPO_KEY`, `AEDAR_TARGET_KEY`,
`AEDAR_VAULT_PASS`, `AEDAR_POLICY`, `AEDAR_KNOWN_HOSTS`, `AEDAR_STATE_DIR`.

Required operator environment:

```text
AEDAR_REPOSITORY_REF=<40-hex lowercase commit id of the approved aedar revision>
```

The entry point materialises that exact commit for every run from a
persistent per-`(repository_url, repository_ref)` cache under the state dir:
the first run clones shallowly, later runs fetch/reset the same pinned commit
and refresh submodules, so concurrent invocations cannot turn into a
remote-side clone storm. Branch names and mutable refs are rejected. The
cache holds one tree per `(repository_url, repository_ref)` pair; entries
whose pin left the policy are pruned on each run, stale clone staging
directories are removed under the cache lock, invocation logs older than
30 days are deleted, and a run is rejected with `disk_space_low` when the
state filesystem has under 2 GiB free — before any clone starts. Submodules
are cloned shallow (`--depth 1`) so the working set stays bounded on the
controller's small disk. The
pinned revision must also contain the target's `playbook` and `inventory`
files at the repository root — the same files the `--list-hosts`
host-selection preflight needs. When either is missing (e.g. a
`repository_ref` that predates them), the invocation is rejected with
`target_files_missing` before host selection runs, instead of the
unexplained `host_selection_failed`. The
container entrypoint validates the revision and runs the controller's
configuration check before starting sshd; it exits if anything is missing or
malformed. `/var/lib/aedar` holds locks, the repository cache and redacted
invocation logs; mount a dedicated writable volume there if they must
survive container replacement. The image pins the unprivileged `aedar` user to
uid/gid `999`; the container entrypoint keeps the top-level state directories
owned by that identity and at mode `0700`.

## Host key pinning

`known_hosts.example` shows the format. Deployments must generate their own
pin file covering the Git host (e.g. `github.com`) and every managed host the
playbook targets, store the pins in host/group vars, and have the deployment
task render the file. Both the Git clone and the Ansible SSH connections use
`StrictHostKeyChecking=yes` against this file — runtime keyscanning is never
performed. Example:

```text
github.com ssh-ed25519 AAAA...
aedar4.wit.gmbh ssh-ed25519 AAAA...
```

Generate a dedicated managed-host key outside the image and install only its
public half for the target SSH user on the managed host. After the controller
source address is verified, scope the authorized-keys line to that address;
Ansible needs command execution but no forwarding or interactive shell:

```text
from="152.53.227.183",restrict ssh-ed25519 AAAA... aedar-dev-einring
```

Generate the endpoint host key outside the image, provision the private half
as the secret above, and pin the public half in every caller's SSH
configuration:

```bash
ssh-keygen -t ed25519 -f aedar_sshd_host_ed25519_key -N ''
```

A suitable authorized-keys line can use OpenSSH restrictions; sshd also
enforces `ForceCommand`, no forwarding, no agent forwarding, no interactive
shell access, and public-key-only authentication:

```text
restrict ssh-ed25519 AAAA... kestra-aedar-trigger
```

## Network publication

Do not publish the container port until the caller routes have been chosen and
verified. Internal-only options: attach the container to a shared internal
Docker network with its callers, or publish 2222 bound to a selected interface
address firewalled to the caller sources; never bind it to all interfaces.
Example shape only:

```yaml
ports:
  - "<selected-interface-ip>:2222:2222"
```
