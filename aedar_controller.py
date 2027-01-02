#!/usr/bin/env python3
"""Restricted aedar deployment entry point.

The only supported invocation is:

    deploy --target <policy-target> --image <repository>:<tag>@sha256:<digest>

The image is generic: every deployment-specific pin (Git repository URL,
allowed targets, playbooks, inventories, approved image repositories, static
extra vars) comes from an operator-provisioned YAML policy file, never from
the caller and never baked into the image. When invoked through sshd's
ForceCommand, the invocation is read from SSH_ORIGINAL_COMMAND and parsed
with shlex. It is never executed through a shell by this program.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence

import yaml

RESULT_STATUSES = {
    "updated",
    "rejected",
    "update_failed_recovered",
    "update_failed_recovery_failed",
}
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
TARGET_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")
SIMPLE_FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
IMAGE_REPOSITORY_RE = re.compile(r"^[a-z0-9]+([._/-][a-z0-9]+)+$")
VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
REPOSITORY_URL_RE = re.compile(r"^[A-Za-z0-9@./:_-]+$")
PROXY_JUMP_RE = re.compile(
    r"^([A-Za-z0-9._-]+)@([A-Za-z0-9.-]+)(?::([0-9]{1,5}))?$"
)
TAG_PATTERN = r"([A-Za-z0-9_][A-Za-z0-9_.-]{0,127})"
DIGEST_PATTERN = r"sha256:([0-9a-f]{64})"
DEFAULT_IMAGE_VARS = {
    "repository": "aedar_image_repository",
    "tag": "aedar_image_tag",
    "digest": "aedar_image_digest",
}
DEFAULT_RESULT_FILE_VAR = "aedar_result_file"
# one cold clone+submodule populate needs well under 1 GiB; below this much
# free space the run is rejected up front instead of dying mid-clone with
# ENOSPC (2027-01-02 piler-wuttke repository_load_failed)
MIN_FREE_BYTES = 2 * 1024**3
LOG_MAX_AGE_SECONDS = 30 * 24 * 60 * 60
POLICY_KEYS = {"repository_url", "targets"}
TARGET_KEYS = {
    "playbook",
    "inventory",
    "image_repository",
    "image_vars",
    "result_file_var",
    "extra_vars",
    "repository_url",
    "repository_ref",
    "ssh_proxy_jump",
}


class UsageError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class TargetPolicy:
    name: str
    playbook: str
    inventory: str
    image_repository: str
    image_vars: Mapping[str, str]
    result_file_var: str
    extra_vars: Mapping[str, object]
    repository_url: str | None
    repository_ref: str | None
    ssh_proxy_jump: str | None


@dataclass(frozen=True)
class Policy:
    repository_url: str
    targets: Mapping[str, TargetPolicy]


@dataclass(frozen=True)
class Config:
    repository_ref: str
    repo_key: Path
    target_key: Path
    github_key: Path
    vault_pass: Path
    state_dir: Path
    known_hosts: Path
    policy_path: Path


@dataclass(frozen=True)
class Invocation:
    target: TargetPolicy
    image: str
    image_tag: str
    image_digest: str


def load_config(env: Mapping[str, str]) -> Config:
    return Config(
        repository_ref=env.get("AEDAR_REPOSITORY_REF", ""),
        repo_key=Path(env.get("AEDAR_REPO_KEY", "/run/secrets/aedar_repo_key")),
        target_key=Path(env.get("AEDAR_TARGET_KEY", "/run/secrets/aedar_target_key")),
        github_key=Path(env.get("AEDAR_GITHUB_KEY", "/run/secrets/aedar_github_key")),
        vault_pass=Path(env.get("AEDAR_VAULT_PASS", "/run/secrets/aedar_vault_pass")),
        state_dir=Path(env.get("AEDAR_STATE_DIR", "/var/lib/aedar")),
        known_hosts=Path(env.get("AEDAR_KNOWN_HOSTS", "/etc/aedar/known_hosts")),
        policy_path=Path(env.get("AEDAR_POLICY", "/etc/aedar/policy.yml")),
    )


def require_string(value: object, what: str) -> str:
    if not isinstance(value, str) or not value:
        raise UsageError("policy_invalid")
    return value


def require_pattern(value: object, pattern: re.Pattern[str], what: str) -> str:
    text = require_string(value, what)
    if not pattern.fullmatch(text):
        raise UsageError("policy_invalid")
    return text


def parse_target_policy(name: str, data: object) -> TargetPolicy:
    if not isinstance(data, dict) or not set(data) <= TARGET_KEYS:
        raise UsageError("policy_invalid")
    playbook = require_pattern(data.get("playbook"), SIMPLE_FILE_RE, "playbook")
    inventory = require_pattern(data.get("inventory"), SIMPLE_FILE_RE, "inventory")
    image_repository = require_pattern(
        data.get("image_repository"), IMAGE_REPOSITORY_RE, "image_repository"
    )
    raw_image_vars = data.get("image_vars", {})
    if not isinstance(raw_image_vars, dict) or not set(raw_image_vars) <= set(DEFAULT_IMAGE_VARS):
        raise UsageError("policy_invalid")
    image_vars = dict(DEFAULT_IMAGE_VARS)
    for key, value in raw_image_vars.items():
        image_vars[key] = require_pattern(value, VAR_NAME_RE, "image_vars")
    result_file_var = require_pattern(
        data.get("result_file_var", DEFAULT_RESULT_FILE_VAR), VAR_NAME_RE, "result_file_var"
    )
    extra_vars = data.get("extra_vars", {})
    if not isinstance(extra_vars, dict):
        raise UsageError("policy_invalid")
    dynamic_names = set(image_vars.values()) | {result_file_var}
    for key in extra_vars:
        if not VAR_NAME_RE.fullmatch(str(key)) or str(key) in dynamic_names:
            raise UsageError("policy_invalid")
    # per-target repository override — multi-client controllers serve one
    # aedar-<client> repository per target group; url and ref travel as a
    # pair: a url without a pinned ref (or a ref without its url) is
    # ambiguous about which revision is approved
    repository_url = data.get("repository_url")
    if repository_url is not None:
        repository_url = require_pattern(repository_url, REPOSITORY_URL_RE, "repository_url")
    repository_ref = data.get("repository_ref")
    if repository_ref is not None:
        repository_ref = require_pattern(repository_ref, COMMIT_RE, "repository_ref")
    if (repository_url is None) != (repository_ref is None):
        raise UsageError("policy_invalid")
    ssh_proxy_jump = data.get("ssh_proxy_jump")
    if ssh_proxy_jump is not None:
        ssh_proxy_jump = require_pattern(
            ssh_proxy_jump, PROXY_JUMP_RE, "ssh_proxy_jump"
        )
        port = PROXY_JUMP_RE.fullmatch(ssh_proxy_jump).group(3)
        if port is not None and not 1 <= int(port) <= 65535:
            raise UsageError("policy_invalid")
    return TargetPolicy(
        name=name,
        playbook=playbook,
        inventory=inventory,
        image_repository=image_repository,
        image_vars=image_vars,
        result_file_var=result_file_var,
        extra_vars=dict(extra_vars),
        repository_url=repository_url,
        repository_ref=repository_ref,
        ssh_proxy_jump=ssh_proxy_jump,
    )


def load_policy(path: Path) -> Policy:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise UsageError("policy_missing") from exc
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise UsageError("policy_invalid") from exc
    if not isinstance(data, dict) or not set(data) <= POLICY_KEYS:
        raise UsageError("policy_invalid")
    repository_url = require_pattern(data.get("repository_url"), REPOSITORY_URL_RE, "repository_url")
    raw_targets = data.get("targets")
    if not isinstance(raw_targets, dict) or not raw_targets:
        raise UsageError("policy_invalid")
    targets: dict[str, TargetPolicy] = {}
    for name, target_data in raw_targets.items():
        if not isinstance(name, str) or not TARGET_RE.fullmatch(name) or ".." in name:
            raise UsageError("policy_invalid")
        targets[name] = parse_target_policy(name, target_data)
    return Policy(repository_url=repository_url, targets=targets)


def parse_words(words: Sequence[str]) -> tuple[str, str]:
    if len(words) != 4:
        raise UsageError("invalid_invocation")
    values: dict[str, str] = {}
    index = 0
    while index < len(words):
        key = words[index]
        if key not in {"--target", "--image"}:
            raise UsageError("invalid_invocation")
        if key in values or index + 1 >= len(words):
            raise UsageError("invalid_invocation")
        values[key] = words[index + 1]
        index += 2
    if set(values) != {"--target", "--image"}:
        raise UsageError("invalid_invocation")
    return values["--target"], values["--image"]


def parse_invocation(argv: Sequence[str], original_command: str | None) -> tuple[str, str]:
    if original_command is not None:
        try:
            words = shlex.split(original_command)
        except ValueError as exc:
            raise UsageError("invalid_invocation") from exc
        if not words or words[0] != "deploy":
            raise UsageError("invalid_invocation")
        return parse_words(words[1:])
    return parse_words(argv)


def validate_invocation(target: str, image: str, policy: Policy) -> Invocation:
    target_policy = policy.targets.get(target)
    if target_policy is None:
        raise UsageError("target_not_allowed")
    image_re = re.compile(
        "^" + re.escape(target_policy.image_repository) + ":"
        + TAG_PATTERN + "@" + DIGEST_PATTERN + "$"
    )
    match = image_re.fullmatch(image)
    if not match:
        raise UsageError("image_not_allowed")
    return Invocation(
        target=target_policy,
        image=image,
        image_tag=match.group(1),
        image_digest=f"sha256:{match.group(2)}",
    )


def response(
    status: str,
    target: str | None = None,
    reason: str | None = None,
    stage: str | None = None,
) -> dict[str, str]:
    result = {"status": status}
    if target is not None:
        result["target"] = target
    if reason:
        result["reason"] = reason
    if stage:
        result["stage"] = stage
    return result


def acquire_lock(state_dir: Path, target: str) -> int | None:
    lock_dir = state_dir / "locks"
    lock_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = lock_dir / f"{target}.lock"
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    return fd


def run_logged(
    argv: Sequence[str],
    *,
    cwd: Path | None,
    env: Mapping[str, str],
    log_path: Path,
) -> subprocess.CompletedProcess[bytes]:
    log_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with log_path.open("ab") as log:
        log.write(("+ " + " ".join(shlex.quote(part) for part in argv) + "\n").encode())
        try:
            result = subprocess.run(
                list(argv),
                cwd=str(cwd) if cwd else None,
                env=dict(env),
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                check=False,
            )
        except OSError:
            result = subprocess.CompletedProcess(list(argv), 127)
        log.write(f"[exit {result.returncode}]\n".encode())
    return result


def copy_private_key(source: Path, destination: Path) -> None:
    shutil.copyfile(source, destination)
    os.chmod(destination, 0o600)


def require_inputs(config: Config) -> None:
    if not COMMIT_RE.fullmatch(config.repository_ref):
        raise UsageError("revision_not_configured")
    for path in (config.repo_key, config.target_key, config.github_key, config.vault_pass):
        if not path.is_file():
            raise UsageError("missing_runtime_secret")
        if not os.access(path, os.R_OK):
            raise UsageError("unreadable_runtime_secret")
    if not config.known_hosts.is_file():
        raise UsageError("host_key_pins_missing")


def repository_cache_key(clone_url: str, clone_ref: str) -> str:
    return hashlib.sha256(f"{clone_url}\n{clone_ref}".encode("utf-8")).hexdigest()


def policy_cache_keys(policy: Policy, default_ref: str) -> set[str]:
    """Cache keys of every (repository_url, repository_ref) pair in the policy."""
    keys = set()
    for target in policy.targets.values():
        clone_url = target.repository_url or policy.repository_url
        clone_ref = target.repository_ref or default_ref
        keys.add(repository_cache_key(clone_url, clone_ref))
    return keys


def prune_repository_cache(
    state_dir: Path,
    valid_keys: set[str],
    log_path: Path,
) -> None:
    """Remove cached clones whose pin is no longer in the policy.

    Each (url, ref) pair owns a full clone+submodule tree (~200 MB); a pin
    bump orphans the old tree forever, so the cache grows without bound on
    the controller's small disk. A directory is removed only when its name
    is a cache key absent from the policy, it is older than ten minutes, and
    its per-directory flock can be taken — a concurrent populate or refresh
    of a live pin keeps its tree.
    """
    cache_root = state_dir / "repo-cache"
    try:
        entries = list(cache_root.iterdir())
    except OSError:
        return
    cutoff = time.time() - 600
    for entry in entries:
        if (
            not entry.is_dir()
            or not re.fullmatch(r"[0-9a-f]{64}", entry.name)
            or entry.name in valid_keys
        ):
            continue
        try:
            if entry.stat().st_mtime > cutoff:
                continue
            lock_path = entry / "lock"
            lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(lock_fd)
                continue
            try:
                shutil.rmtree(entry)
            finally:
                os.close(lock_fd)
            with log_path.open("ab") as log:
                log.write(f"pruned stale repo-cache {entry.name}\n".encode())
        except OSError:
            continue


def prune_logs(log_dir: Path, current: Path) -> None:
    """Delete invocation logs older than LOG_MAX_AGE_SECONDS.

    Logs are small but unbounded; the state dir shares the root filesystem
    with the repository cache, so retention keeps the disk guard meaningful.
    """
    cutoff = time.time() - LOG_MAX_AGE_SECONDS
    try:
        entries = list(log_dir.glob("*.log"))
    except OSError:
        return
    for entry in entries:
        if entry == current:
            continue
        try:
            if entry.stat().st_mtime < cutoff:
                entry.unlink()
        except OSError:
            continue


def populate_repository(
    repo_dir: Path,
    clone_url: str,
    clone_ref: str,
    git_env: Mapping[str, str],
    log_path: Path,
) -> None:
    commands = [
        ["git", "init", "--quiet", str(repo_dir)],
        ["git", "-C", str(repo_dir), "remote", "add", "origin", clone_url],
        ["git", "-C", str(repo_dir), "fetch", "--quiet", "--depth", "1", "origin", clone_ref],
        ["git", "-C", str(repo_dir), "checkout", "--quiet", "--detach", "FETCH_HEAD"],
    ]
    for command in commands:
        if run_logged(command, cwd=None, env=git_env, log_path=log_path).returncode != 0:
            raise UsageError("repository_load_failed")


def refresh_repository(
    repo_dir: Path,
    clone_ref: str,
    git_env: Mapping[str, str],
    log_path: Path,
) -> None:
    commands = [
        ["git", "-C", str(repo_dir), "fetch", "--quiet", "--depth", "1", "origin", clone_ref],
        ["git", "-C", str(repo_dir), "reset", "--quiet", "--hard", "FETCH_HEAD"],
        ["git", "-C", str(repo_dir), "clean", "-fdq"],
    ]
    for command in commands:
        if run_logged(command, cwd=None, env=git_env, log_path=log_path).returncode != 0:
            raise UsageError("repository_load_failed")


def clone_repository(
    config: Config,
    policy: Policy,
    target: TargetPolicy,
    workdir: Path,
    env: Mapping[str, str],
    log_path: Path,
) -> Path:
    clone_url = target.repository_url or policy.repository_url
    clone_ref = target.repository_ref or config.repository_ref
    # per-host key selection: submodule remotes span several hosts
    # (git.w1t.org policy repo, github.com role submodules) — one key per
    # host, the repo key as the default for anything else
    ssh_config = workdir / "ssh_config"
    # application-level keepalives: a NAT/firewall-dropped flow stays
    # ESTABLISHED with no unacked data and would otherwise hang until
    # tcp_keepalive_time (7200s); missed replies kill it in ~90s so the
    # submodule retry can proceed
    ssh_config.write_text(
        "Host github.com\n"
        f"  IdentityFile {config.github_key}\n"
        "  IdentitiesOnly yes\n"
        "Host *\n"
        f"  IdentityFile {config.repo_key}\n"
        "  IdentitiesOnly yes\n"
        "  ServerAliveInterval 30\n"
        "  ServerAliveCountMax 6\n",
        encoding="utf-8",
    )
    os.chmod(ssh_config, 0o600)
    git_env = dict(env)
    git_env["GIT_TERMINAL_PROMPT"] = "0"
    git_env["GIT_SSH_COMMAND"] = (
        f"ssh -F {shlex.quote(str(ssh_config))}"
        f" -o UserKnownHostsFile={shlex.quote(str(config.known_hosts))}"
        " -o StrictHostKeyChecking=yes"
    )
    # the clone is cached per (repository_url, repository_ref): every run used
    # to re-clone the repo plus all submodules, and concurrent invocations
    # turned that into a remote-side clone storm that could outlast the
    # caller's transport timeout. the cache lives under the persistent state
    # dir; a flock serialises populate/refresh so concurrent runs never see a
    # half-updated tree, and the pinned ref keeps the content immutable
    cache_dir = (
        config.state_dir / "repo-cache" / repository_cache_key(clone_url, clone_ref)
    )
    cache_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock_path = cache_dir / "lock"
    lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        # drop staging dirs left behind by a populate that died mid-clone
        # (SIGKILL, ENOSPC); the cache lock guarantees no live populate owns them
        for stale in cache_dir.glob("repo-*"):
            if stale.is_dir():
                shutil.rmtree(stale, ignore_errors=True)
        repo_dir = cache_dir / "repo"
        if (repo_dir / ".git").exists():
            refresh_repository(repo_dir, clone_ref, git_env, log_path)
        else:
            if repo_dir.is_dir():
                shutil.rmtree(repo_dir)
            elif repo_dir.exists():
                repo_dir.unlink()
            staging = Path(tempfile.mkdtemp(prefix="repo-", dir=str(cache_dir)))
            try:
                populate_repository(staging, clone_url, clone_ref, git_env, log_path)
                os.rename(staging, repo_dir)
            except BaseException:
                shutil.rmtree(staging, ignore_errors=True)
                raise
            repo_dir = cache_dir / "repo"
        verify_command = ["git", "-C", str(repo_dir), "rev-parse", "HEAD"]
        try:
            verified = subprocess.run(
                verify_command,
                env=dict(git_env),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
        except OSError as exc:
            raise UsageError("repository_load_failed") from exc
        with log_path.open("ab") as log:
            log.write(("+ " + " ".join(shlex.quote(part) for part in verify_command) + "\n").encode())
            log.write(verified.stdout)
            log.write(verified.stderr)
            log.write(f"[exit {verified.returncode}]\n".encode())
        if (
            verified.returncode != 0
            or verified.stdout.decode("ascii", errors="replace").strip() != clone_ref
        ):
            raise UsageError("repository_load_failed")
        # shared-rules mandatory: materialise submodules recursively — an empty
        # submodule is an uninitialised gitlink, never empty content. --depth 1
        # keeps every submodule shallow: full histories multiplied the cache
        # footprint until the controller disk filled (2027-01-02 ENOSPC).
        submodule_command = [
            "git", "-C", str(repo_dir),
            "submodule", "update", "--init", "--recursive", "--depth", "1",
        ]
        if run_logged(submodule_command, cwd=None, env=git_env, log_path=log_path).returncode != 0:
            raise UsageError("repository_load_failed")
        return repo_dir
    finally:
        os.close(lock_fd)


def parse_host_selection(output: str, target: str) -> bool:
    lines = output.splitlines()
    host_headers = [index for index, line in enumerate(lines) if "hosts (" in line]
    if len(host_headers) != 1 or "hosts (1):" not in lines[host_headers[0]]:
        return False
    hosts: list[str] = []
    for line in lines[host_headers[0] + 1 :]:
        if not line.strip():
            continue
        if not line.startswith(" "):
            break
        hosts.append(line.strip())
    return hosts == [target]


def verify_target_files(repo_dir: Path, target: TargetPolicy) -> None:
    """Reject when the pinned revision lacks the target's entry files.

    A ``repository_ref`` that predates the playbook or inventory makes the
    ``--list-hosts`` preflight exit non-zero and surfaces only as
    ``host_selection_failed``; checking the files directly names the cause.
    Both names are ``SIMPLE_FILE_RE`` basenames, so they can only address
    the repository root.
    """
    for name in (target.playbook, target.inventory):
        if not (repo_dir / name).is_file():
            raise UsageError("target_files_missing")


def verify_host_selection(
    repo_dir: Path,
    invocation: Invocation,
    env: Mapping[str, str],
    log_path: Path,
) -> None:
    command = [
        "ansible-playbook",
        "-i",
        invocation.target.inventory,
        invocation.target.playbook,
        "--limit",
        invocation.target.name,
        "--list-hosts",
    ]
    result = run_logged(command, cwd=repo_dir, env=env, log_path=log_path)
    if result.returncode != 0:
        raise UsageError("host_selection_failed")
    try:
        output = log_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise UsageError("host_selection_failed") from exc
    if not parse_host_selection(output, invocation.target.name):
        raise UsageError("unexpected_host_selection")


def read_result_file(path: Path) -> dict[str, str] | None:
    try:
        if path.stat().st_size > 16384:
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("status") not in RESULT_STATUSES:
        return None
    result = {"status": str(data["status"])}
    if isinstance(data.get("stage"), str):
        result["stage"] = data["stage"]
    reason = data.get("reason")
    if isinstance(reason, str):
        # playbook-reported reason is a short task name; collapse whitespace
        # and cap the length so the caller contract stays one clean line
        reason = " ".join(reason.split())[:200]
        if reason:
            result["reason"] = reason
    return result


def proxy_jump_option(jump: str, key_path: Path, known_hosts: Path) -> str:
    """Return a quoted ``-o ProxyCommand=...`` fragment for ssh_common_args.

    ssh propagates command-line ``-o`` options to the *target* leg only; the
    nested ssh that ProxyCommand spawns for the jump leg reads its own
    options, so the jump leg re-declares the pinned host-key check and
    reuses the same restricted target key (authorized on the jump host).
    """
    user, _, host_port = jump.partition("@")
    host, sep, port = host_port.rpartition(":")
    if not sep:
        host, port = host_port, ""
    inner = [
        "ssh",
        "-i", str(key_path),
        "-o", "IdentitiesOnly=yes",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=10",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=6",
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={known_hosts}",
    ]
    if port:
        inner += ["-p", port]
    inner += ["-W", "%h:%p", f"{user}@{host}"]
    return ' -o "ProxyCommand=' + " ".join(inner) + '"'


def build_extra_vars(invocation: Invocation, result_path: Path) -> dict[str, object]:
    target = invocation.target
    extra_vars: dict[str, object] = dict(target.extra_vars)
    extra_vars[target.image_vars["repository"]] = target.image_repository
    extra_vars[target.image_vars["tag"]] = invocation.image_tag
    extra_vars[target.image_vars["digest"]] = invocation.image_digest
    extra_vars[target.result_file_var] = str(result_path)
    return extra_vars


def execute(argv: Sequence[str], env: Mapping[str, str]) -> dict[str, str]:
    original_command = env.get("SSH_ORIGINAL_COMMAND")
    try:
        target_name, image = parse_invocation(argv, original_command)
    except UsageError as exc:
        return response("rejected", reason=exc.reason)

    try:
        config = load_config(env)
        policy = load_policy(config.policy_path)
    except UsageError as exc:
        return response("rejected", reason=exc.reason)

    try:
        invocation = validate_invocation(target_name, image, policy)
    except UsageError as exc:
        return response("rejected", reason=exc.reason)

    target_name = invocation.target.name
    try:
        require_inputs(config)
    except UsageError as exc:
        return response("rejected", target=target_name, reason=exc.reason)

    lock_fd: int | None = None
    try:
        lock_fd = acquire_lock(config.state_dir, target_name)
        if lock_fd is None:
            return response("rejected", target=target_name, reason="lock_contended")

        log_dir = config.state_dir / "logs"
        log_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        log_path = log_dir / f"{int(time.time())}-{os.getpid()}.log"

        with tempfile.TemporaryDirectory(prefix="aedar-run-") as temp_name:
            temp_dir = Path(temp_name)
            secrets_dir = temp_dir / "secrets"
            secrets_dir.mkdir(mode=0o700)
            repo_key = secrets_dir / "repo_key"
            target_key = secrets_dir / "target_key"
            github_key = secrets_dir / "github_key"
            copy_private_key(config.repo_key, repo_key)
            copy_private_key(config.target_key, target_key)
            copy_private_key(config.github_key, github_key)

            run_env = dict(env)
            run_env["ANSIBLE_COLLECTIONS_PATH"] = "/opt/aedar/collections"
            run_env["ANSIBLE_NOCOLOR"] = "1"
            run_env["ANSIBLE_HOST_KEY_CHECKING"] = "True"

            prune_repository_cache(
                config.state_dir,
                policy_cache_keys(policy, config.repository_ref),
                log_path,
            )
            prune_logs(log_dir, log_path)
            if shutil.disk_usage(config.state_dir).free < MIN_FREE_BYTES:
                return response(
                    "rejected", target=target_name, reason="disk_space_low"
                )
            repo_dir = clone_repository(
                Config(
                    repository_ref=config.repository_ref,
                    repo_key=repo_key,
                    target_key=target_key,
                    github_key=github_key,
                    vault_pass=config.vault_pass,
                    state_dir=config.state_dir,
                    known_hosts=config.known_hosts,
                    policy_path=config.policy_path,
                ),
                policy,
                invocation.target,
                temp_dir,
                run_env,
                log_path,
            )
            verify_target_files(repo_dir, invocation.target)
            host_log_path = log_dir / f"{int(time.time())}-{os.getpid()}-list-hosts.log"
            verify_host_selection(repo_dir, invocation, run_env, host_log_path)

            result_path = temp_dir / "result.json"
            extra_vars = build_extra_vars(invocation, result_path)
            ssh_common_args = (
                "-o UserKnownHostsFile=" + str(config.known_hosts)
                + " -o StrictHostKeyChecking=yes"
                + " -o IdentitiesOnly=yes"
            )
            if invocation.target.ssh_proxy_jump:
                ssh_common_args += proxy_jump_option(
                    invocation.target.ssh_proxy_jump, target_key, config.known_hosts
                )
            command = [
                "ansible-playbook",
                "-i",
                invocation.target.inventory,
                invocation.target.playbook,
                "--limit",
                target_name,
                "--private-key",
                str(target_key),
                "--vault-password-file",
                str(config.vault_pass),
                "--ssh-common-args",
                ssh_common_args,
                "--extra-vars",
                json.dumps(extra_vars, separators=(",", ":")),
            ]
            completed = run_logged(command, cwd=repo_dir, env=run_env, log_path=log_path)
            result = read_result_file(result_path)
            if result is None:
                return response(
                    "update_failed_recovery_failed",
                    target=target_name,
                    reason="result_missing",
                    stage="inconclusive",
                )
            if result["status"] == "rejected" and result.get("stage") == "started":
                return response(
                    "update_failed_recovery_failed",
                    target=target_name,
                    reason="interrupted_before_final_state",
                    stage="inconclusive",
                )
            if result["status"] == "updated" and completed.returncode != 0:
                return response(
                    "update_failed_recovery_failed",
                    target=target_name,
                    stage="result_inconsistent",
                )
            return response(
                result["status"],
                target=target_name,
                reason=result.get("reason"),
                stage=result.get("stage", "deployment"),
            )
    except UsageError as exc:
        return response("rejected", target=target_name, reason=exc.reason)
    except Exception:
        try:
            error_dir = Path(env.get("AEDAR_STATE_DIR", "/var/lib/aedar")) / "logs"
            error_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            error_log = error_dir / "controller-errors.log"
            with error_log.open("a", encoding="utf-8") as log:
                log.write(f"--- {int(time.time())} pid={os.getpid()} ---\n")
                log.write(traceback.format_exc())
            os.chmod(error_log, 0o600)
        except Exception:
            pass
        return response("rejected", target=target_name, reason="internal_error")
    finally:
        if lock_fd is not None:
            os.close(lock_fd)


def check_config(env: Mapping[str, str]) -> int:
    try:
        config = load_config(env)
        load_policy(config.policy_path)
        require_inputs(config)
    except UsageError as exc:
        sys.stderr.write(f"aedar controller configuration invalid: {exc.reason}\n")
        return 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    os.umask(0o077)
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--check-config"] and "SSH_ORIGINAL_COMMAND" not in os.environ:
        return check_config(os.environ)
    result = execute(args, os.environ)
    sys.stdout.write(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
