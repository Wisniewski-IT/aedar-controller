from __future__ import annotations

import fcntl
import json
import os
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "controller"))

import aedar_controller


VALID_IMAGE = (
    "ghcr.io/manfredwisniewski/einring:sha-test@"
    "sha256:" + "b" * 64
)
VALID_LIST_HOSTS = """playbook: einring.yml

  play #1 (einring.w1t.org,dev.einring.de,wuttkeapp.wuttke-klimatechnik.de,aufmass.wuttke-klimatechnik.de): EinRing payload sites	TAGS: []
    pattern: ['einring.w1t.org', 'dev.einring.de', 'wuttkeapp.wuttke-klimatechnik.de', 'aufmass.wuttke-klimatechnik.de']
    hosts (1):
      dev.einring.de
"""
VALID_POLICY = """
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
"""


class ControllerEntrypointTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        root = Path(self.tempdir.name)
        self.state = root / "state"
        self.repo_key = root / "repo_key"
        self.target_key = root / "target_key"
        self.github_key = root / "github_key"
        self.vault_pass = root / "vault_pass"
        self.known_hosts = root / "known_hosts"
        self.policy = root / "policy.yml"
        for path in (self.repo_key, self.target_key, self.github_key, self.vault_pass):
            path.write_text("dummy\n")
        self.known_hosts.write_text("github.com ssh-ed25519 AAAA\n")
        self.policy.write_text(VALID_POLICY)
        self.env = {
            "AEDAR_REPOSITORY_REF": "a" * 40,
            "AEDAR_REPO_KEY": str(self.repo_key),
            "AEDAR_TARGET_KEY": str(self.target_key),
            "AEDAR_GITHUB_KEY": str(self.github_key),
            "AEDAR_VAULT_PASS": str(self.vault_pass),
            "AEDAR_STATE_DIR": str(self.state),
            "AEDAR_KNOWN_HOSTS": str(self.known_hosts),
            "AEDAR_POLICY": str(self.policy),
        }
        self.argv = ["--target", "dev.einring.de", "--image", VALID_IMAGE]
        # the pinned-clone file check needs a materialised repo_dir that the
        # stubbed run_logged never produces; dedicated tests exercise it for real
        self.target_files_patcher = mock.patch.object(
            aedar_controller, "verify_target_files"
        )
        self.target_files_patcher.start()

    def tearDown(self) -> None:
        self.target_files_patcher.stop()
        self.tempdir.cleanup()

    def materialise_repo(self, clone_url: str, clone_ref: str) -> None:
        """Pre-seed the warm controller clone cache with the target entry files."""
        repo_dir = (
            self.state / "repo-cache"
            / aedar_controller.repository_cache_key(clone_url, clone_ref)
            / "repo"
        )
        (repo_dir / ".git").mkdir(parents=True, exist_ok=True)
        (repo_dir / "einring.yml").write_text("---\n")
        (repo_dir / "inventory.yml").write_text("---\n")

    def patch_git_rev_parse(self):
        def fake_subprocess_run(argv, **kwargs):
            if argv[:2] == ["git", "-C"] and argv[3:] == ["rev-parse", "HEAD"]:
                return types.SimpleNamespace(
                    returncode=0,
                    stdout=(self.env["AEDAR_REPOSITORY_REF"] + "\n").encode(),
                    stderr=b"",
                )
            raise AssertionError(f"unexpected direct subprocess: {argv}")

        return mock.patch.object(
            aedar_controller.subprocess,
            "run",
            side_effect=fake_subprocess_run,
        )

    def test_wrong_target_is_rejected(self) -> None:
        result = aedar_controller.execute(
            ["--target", "einring.de", "--image", VALID_IMAGE],
            self.env,
        )
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "target_not_allowed")

    def test_mutable_or_unapproved_image_is_rejected(self) -> None:
        for image in (
            "ghcr.io/manfredwisniewski/einring:latest",
            "ghcr.io/manfredwisniewski/other:sha-test@sha256:" + "b" * 64,
            "ghcr.io/manfredwisniewski/einring:sha-test@sha256:" + "b" * 63,
        ):
            with self.subTest(image=image):
                result = aedar_controller.execute(
                    ["--target", "dev.einring.de", "--image", image],
                    self.env,
                )
                self.assertEqual(result["status"], "rejected")
                self.assertEqual(result["reason"], "image_not_allowed")

    def test_mutable_revision_is_rejected(self) -> None:
        env = dict(self.env)
        env["AEDAR_REPOSITORY_REF"] = "main"
        result = aedar_controller.execute(self.argv, env)
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "revision_not_configured")

    def test_missing_policy_is_rejected(self) -> None:
        self.policy.unlink()
        result = aedar_controller.execute(self.argv, self.env)
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "policy_missing")

    def test_invalid_policy_is_rejected(self) -> None:
        for broken in (
            "not: [valid",
            "repository_url: 1\ntargets: {}\n",
            VALID_POLICY.replace("einring.yml", "../einring.yml"),
            VALID_POLICY.replace(
                "image_repository: \"ghcr.io/manfredwisniewski/einring\"",
                "image_repository: \"UPPER CASE\"",
            ),
            VALID_POLICY.replace(
                "einring_canary_update: true",
                "einring_canary_image_tag: true",
            ),
        ):
            with self.subTest(policy=broken[:60]):
                self.policy.write_text(broken)
                result = aedar_controller.execute(self.argv, self.env)
                self.assertEqual(result["status"], "rejected")
                self.assertEqual(result["reason"], "policy_invalid")

    def test_missing_known_hosts_is_rejected(self) -> None:
        self.known_hosts.unlink()
        result = aedar_controller.execute(self.argv, self.env)
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "host_key_pins_missing")

    def test_check_config_accepts_valid_setup(self) -> None:
        self.assertEqual(aedar_controller.check_config(self.env), 0)

    def test_check_config_rejects_invalid_setup(self) -> None:
        self.policy.unlink()
        self.assertEqual(aedar_controller.check_config(self.env), 1)

    def test_unexpected_host_selection_is_rejected(self) -> None:
        def fake_run(argv, *, cwd, env, log_path):
            if "--list-hosts" in argv:
                with open(log_path, "ab") as log:
                    log.write(VALID_LIST_HOSTS.replace("hosts (1):", "hosts (2):").encode())
                    log.write(b"      einring.w1t.org\n")
            return types.SimpleNamespace(returncode=0)

        with (
            mock.patch.object(aedar_controller, "run_logged", side_effect=fake_run),
            self.patch_git_rev_parse(),
        ):
            result = aedar_controller.execute(self.argv, self.env)
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "unexpected_host_selection")

    def test_missing_target_files_are_rejected(self) -> None:
        clone_url = "git@github.com:Wisniewski-IT/aedar.git"
        clone_ref = self.env["AEDAR_REPOSITORY_REF"]
        repo_dir = (
            self.state / "repo-cache"
            / aedar_controller.repository_cache_key(clone_url, clone_ref)
            / "repo"
        )
        self.materialise_repo(clone_url, clone_ref)

        def fake_run(argv, *, cwd, env, log_path):
            return types.SimpleNamespace(returncode=0)

        self.target_files_patcher.stop()
        try:
            for missing in ("einring.yml", "inventory.yml"):
                with self.subTest(missing=missing):
                    (repo_dir / missing).unlink()
                    with (
                        mock.patch.object(
                            aedar_controller, "run_logged", side_effect=fake_run
                        ),
                        self.patch_git_rev_parse(),
                    ):
                        result = aedar_controller.execute(self.argv, self.env)
                    self.assertEqual(result["status"], "rejected")
                    self.assertEqual(result["reason"], "target_files_missing")
                    self.materialise_repo(clone_url, clone_ref)
        finally:
            self.target_files_patcher.start()

    def test_present_target_files_pass_the_preflight(self) -> None:
        clone_url = "git@github.com:Wisniewski-IT/aedar.git"
        clone_ref = self.env["AEDAR_REPOSITORY_REF"]
        self.materialise_repo(clone_url, clone_ref)

        def fake_run(argv, *, cwd, env, log_path):
            if "--list-hosts" in argv:
                with open(log_path, "ab") as log:
                    log.write(VALID_LIST_HOSTS.encode())
                return types.SimpleNamespace(returncode=0)
            if "--extra-vars" in argv:
                extra_vars = json.loads(argv[argv.index("--extra-vars") + 1])
                Path(extra_vars["einring_canary_result_file"]).write_text(
                    json.dumps({"status": "updated", "stage": "deployment"})
                )
            return types.SimpleNamespace(returncode=0)

        self.target_files_patcher.stop()
        try:
            with (
                mock.patch.object(
                    aedar_controller, "run_logged", side_effect=fake_run
                ),
                self.patch_git_rev_parse(),
            ):
                result = aedar_controller.execute(self.argv, self.env)
        finally:
            self.target_files_patcher.start()
        self.assertEqual(result["status"], "updated")

    def test_missing_github_key_is_rejected(self) -> None:
        self.github_key.unlink()
        result = aedar_controller.execute(self.argv, self.env)
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "missing_runtime_secret")

    def test_clone_materialises_submodules_with_per_host_keys(self) -> None:
        commands = []
        git_envs = []

        def fake_run(argv, *, cwd, env, log_path):
            commands.append(argv)
            git_envs.append(env)
            if "--list-hosts" in argv:
                with open(log_path, "ab") as log:
                    log.write(VALID_LIST_HOSTS.encode())
            if "--extra-vars" in argv:
                extra_vars = json.loads(argv[argv.index("--extra-vars") + 1])
                Path(extra_vars["einring_canary_result_file"]).write_text(
                    json.dumps({"status": "noop"})
                )
            return types.SimpleNamespace(returncode=0)

        with (
            mock.patch.object(aedar_controller, "run_logged", side_effect=fake_run),
            self.patch_git_rev_parse(),
        ):
            aedar_controller.execute(self.argv, self.env)

        submodule_calls = [c for c in commands if "submodule" in c]
        self.assertEqual(len(submodule_calls), 1)
        self.assertIn("--recursive", submodule_calls[0])
        self.assertIn("--init", submodule_calls[0])
        self.assertIn("--depth", submodule_calls[0])
        ssh_command = git_envs[0]["GIT_SSH_COMMAND"]
        self.assertIn("UserKnownHostsFile=", ssh_command)
        self.assertIn("StrictHostKeyChecking=yes", ssh_command)
        # per-host ssh config path is referenced, not a single -i key
        self.assertIn(" -F ", ssh_command)
        self.assertNotIn(" -i ", ssh_command)

    def test_target_repository_override_accepted(self) -> None:
        override_lines = (
            "playbook: \"einring.yml\"\n"
            "    repository_url: \"ssh://git@git.w1t.org:2222/wit/aedar-wit.git\"\n"
            "    repository_ref: \"" + "c" * 40 + "\""
        )
        self.policy.write_text(VALID_POLICY.replace(
            "playbook: \"einring.yml\"", override_lines,
        ))
        commands = []

        def fake_run(argv, *, cwd, env, log_path):
            commands.append(argv)
            if "--list-hosts" in argv:
                with open(log_path, "ab") as log:
                    log.write(VALID_LIST_HOSTS.encode())
            if "--extra-vars" in argv:
                extra_vars = json.loads(argv[argv.index("--extra-vars") + 1])
                Path(extra_vars["einring_canary_result_file"]).write_text(
                    json.dumps({"status": "noop"})
                )
            return types.SimpleNamespace(returncode=0)

        def fake_subprocess_run(argv, **kwargs):
            if argv[:2] == ["git", "-C"] and argv[3:] == ["rev-parse", "HEAD"]:
                return types.SimpleNamespace(
                    returncode=0,
                    stdout=(("c" * 40) + "\n").encode(),
                    stderr=b"",
                )
            raise AssertionError(f"unexpected direct subprocess: {argv}")

        with (
            mock.patch.object(aedar_controller, "run_logged", side_effect=fake_run),
            mock.patch.object(aedar_controller.subprocess, "run", side_effect=fake_subprocess_run),
        ):
            result = aedar_controller.execute(self.argv, self.env)

        remote_add = [c for c in commands if "remote" in c]
        fetch = [c for c in commands if "fetch" in c]
        self.assertTrue(any("aedar-wit.git" in part for c in remote_add for part in c))
        self.assertTrue(any(("c" * 40) in c for c in fetch))
        self.assertNotEqual(result.get("reason"), "repository_load_failed")

    def test_unpaired_repository_override_is_rejected(self) -> None:
        self.policy.write_text(VALID_POLICY.replace(
            "playbook: \"einring.yml\"",
            "playbook: \"einring.yml\"\n    repository_url: \"ssh://git@git.w1t.org:2222/wit/aedar-wit.git\"",
        ))
        result = aedar_controller.execute(self.argv, self.env)
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "policy_invalid")

    def test_mutable_override_ref_is_rejected(self) -> None:
        self.policy.write_text(VALID_POLICY.replace(
            "playbook: \"einring.yml\"",
            "playbook: \"einring.yml\"\n"
            "    repository_url: \"ssh://git@git.w1t.org:2222/wit/aedar-wit.git\"\n"
            "    repository_ref: \"main\"",
        ))
        result = aedar_controller.execute(self.argv, self.env)
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "policy_invalid")

    def test_lock_contention_is_rejected(self) -> None:
        lock_dir = self.state / "locks"
        lock_dir.mkdir(parents=True)
        fd = os.open(lock_dir / "dev.einring.de.lock", os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            result = aedar_controller.execute(self.argv, self.env)
        finally:
            os.close(fd)
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "lock_contended")

    def run_stubbed(self, result_status: str, result_stage: str, ansible_rc: int, result_reason: str | None = None):
        captured = {}

        def fake_run(argv, *, cwd, env, log_path):
            if "--list-hosts" in argv:
                with open(log_path, "ab") as log:
                    log.write(VALID_LIST_HOSTS.encode())
                return types.SimpleNamespace(returncode=0)
            if "--extra-vars" in argv:
                extra_vars = json.loads(argv[argv.index("--extra-vars") + 1])
                captured["extra_vars"] = extra_vars
                payload = {"status": result_status, "stage": result_stage}
                if result_reason is not None:
                    payload["reason"] = result_reason
                Path(extra_vars["einring_canary_result_file"]).write_text(json.dumps(payload))
                return types.SimpleNamespace(returncode=ansible_rc)
            return types.SimpleNamespace(returncode=0)

        with (
            mock.patch.object(aedar_controller, "run_logged", side_effect=fake_run),
            self.patch_git_rev_parse(),
        ):
            result = aedar_controller.execute(self.argv, self.env)
        return result, captured

    def test_unavailable_backup_is_reported_as_rejected(self) -> None:
        result, _ = self.run_stubbed("rejected", "backup", 2)
        self.assertEqual(result, {"status": "rejected", "target": "dev.einring.de", "stage": "backup"})

    def test_extra_vars_merge_policy_and_image_parts(self) -> None:
        result, captured = self.run_stubbed("updated", "deployment", 0)
        self.assertEqual(result["status"], "updated")
        extra_vars = captured["extra_vars"]
        self.assertIs(extra_vars["einring_canary_update"], True)
        self.assertEqual(extra_vars["einring_canary_expected_instance_id"], "eindev")
        self.assertIs(extra_vars["wit_generate_secrets"], False)
        self.assertEqual(
            extra_vars["einring_canary_image_repository"],
            "ghcr.io/manfredwisniewski/einring",
        )
        self.assertEqual(extra_vars["einring_canary_image_tag"], "sha-test")
        self.assertEqual(extra_vars["einring_canary_image_digest"], "sha256:" + "b" * 64)

    def test_failed_readiness_with_recovery_is_reported(self) -> None:
        result, _ = self.run_stubbed("update_failed_recovered", "recovered", 0)
        self.assertEqual(result["status"], "update_failed_recovered")
        self.assertEqual(result["target"], "dev.einring.de")

    def test_failed_recovery_is_reported(self) -> None:
        result, _ = self.run_stubbed("update_failed_recovery_failed", "recovery", 0)
        self.assertEqual(result["status"], "update_failed_recovery_failed")
        self.assertEqual(result["target"], "dev.einring.de")

    def test_success_is_reported(self) -> None:
        result, _ = self.run_stubbed("updated", "deployment", 0)
        self.assertEqual(
            result,
            {"status": "updated", "target": "dev.einring.de", "stage": "deployment"},
        )

    def test_result_reason_is_propagated(self) -> None:
        result, _ = self.run_stubbed(
            "rejected", "preflight", 2, "Require a running container"
        )
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["stage"], "preflight")
        self.assertEqual(result["reason"], "Require a running container")

    def test_result_reason_is_normalized_and_capped(self) -> None:
        result, _ = self.run_stubbed(
            "rejected", "preflight", 2, "  failed\n\ttask " + "x" * 500 + "  "
        )
        self.assertEqual(result["reason"], "failed task " + "x" * 188)

    def test_empty_result_reason_is_omitted(self) -> None:
        result, _ = self.run_stubbed("rejected", "preflight", 2, "   ")
        self.assertNotIn("reason", result)

    def test_interrupted_run_is_reported_as_inconclusive_failure(self) -> None:
        def fake_run(argv, *, cwd, env, log_path):
            if "--list-hosts" in argv:
                with open(log_path, "ab") as log:
                    log.write(VALID_LIST_HOSTS.encode())
                return types.SimpleNamespace(returncode=0)
            if "--extra-vars" in argv:
                return types.SimpleNamespace(returncode=2)
            return types.SimpleNamespace(returncode=0)

        with (
            mock.patch.object(aedar_controller, "run_logged", side_effect=fake_run),
            self.patch_git_rev_parse(),
        ):
            result = aedar_controller.execute(self.argv, self.env)
        self.assertEqual(result["status"], "update_failed_recovery_failed")
        self.assertEqual(result["reason"], "result_missing")
        self.assertEqual(result["stage"], "inconclusive")

    def test_policy_driven_repository_url_is_used_for_clone(self) -> None:
        commands = []

        def fake_run(argv, *, cwd, env, log_path):
            commands.append(list(argv))
            if "--list-hosts" in argv:
                with open(log_path, "ab") as log:
                    log.write(VALID_LIST_HOSTS.encode())
            if "--extra-vars" in argv:
                extra_vars = json.loads(argv[argv.index("--extra-vars") + 1])
                Path(extra_vars["einring_canary_result_file"]).write_text(
                    json.dumps({"status": "updated", "stage": "deployment"})
                )
            return types.SimpleNamespace(returncode=0)

        with (
            mock.patch.object(aedar_controller, "run_logged", side_effect=fake_run),
            self.patch_git_rev_parse(),
        ):
            aedar_controller.execute(self.argv, self.env)
        remote_add = [c for c in commands if "remote" in c and "add" in c]
        self.assertEqual(len(remote_add), 1)
        self.assertIn("git@github.com:Wisniewski-IT/aedar.git", remote_add[0])

    def override_policy(self, ref: str) -> str:
        marker = '    image_repository: "ghcr.io/manfredwisniewski/einring"'
        addition = (
            marker
            + '\n    repository_url: "ssh://git@git.w1t.org:2222/wit/aedar-wit.git"'
            + '\n    repository_ref: "' + ref + '"'
        )
        return VALID_POLICY.replace(marker, addition)

    def test_target_repository_override_is_used_for_clone(self) -> None:
        override_ref = "b" * 40
        self.policy.write_text(self.override_policy(override_ref))
        commands = []

        def fake_run(argv, *, cwd, env, log_path):
            commands.append(list(argv))
            if "--list-hosts" in argv:
                with open(log_path, "ab") as log:
                    log.write(VALID_LIST_HOSTS.encode())
            if "--extra-vars" in argv:
                extra_vars = json.loads(argv[argv.index("--extra-vars") + 1])
                Path(extra_vars["einring_canary_result_file"]).write_text(
                    json.dumps({"status": "updated", "stage": "deployment"})
                )
            return types.SimpleNamespace(returncode=0)

        def fake_subprocess_run(argv, **kwargs):
            if argv[:2] == ["git", "-C"] and argv[3:] == ["rev-parse", "HEAD"]:
                return types.SimpleNamespace(
                    returncode=0,
                    stdout=(override_ref + "\n").encode(),
                    stderr=b"",
                )
            raise AssertionError(f"unexpected direct subprocess: {argv}")

        with (
            mock.patch.object(aedar_controller, "run_logged", side_effect=fake_run),
            mock.patch.object(aedar_controller.subprocess, "run", side_effect=fake_subprocess_run),
        ):
            result = aedar_controller.execute(self.argv, self.env)
        self.assertEqual(result["status"], "updated")
        remote_add = [c for c in commands if "remote" in c and "add" in c]
        self.assertEqual(len(remote_add), 1)
        self.assertIn("ssh://git@git.w1t.org:2222/wit/aedar-wit.git", remote_add[0])
        fetch = [c for c in commands if "fetch" in c]
        self.assertEqual(len(fetch), 1)
        self.assertIn(override_ref, fetch[0])
        self.assertNotIn(self.env["AEDAR_REPOSITORY_REF"], fetch[0])

    def test_partial_repository_override_is_rejected(self) -> None:
        marker = '    image_repository: "ghcr.io/manfredwisniewski/einring"'
        url_only = VALID_POLICY.replace(
            marker,
            marker + '\n    repository_url: "ssh://git@git.w1t.org:2222/wit/aedar-wit.git"',
        )
        ref_only = VALID_POLICY.replace(
            marker,
            marker + '\n    repository_ref: "' + "b" * 40 + '"',
        )
        bad_ref = VALID_POLICY.replace(
            marker,
            marker
            + '\n    repository_url: "ssh://git@git.w1t.org:2222/wit/aedar-wit.git"'
            + '\n    repository_ref: "not-a-commit"',
        )
        for broken in (url_only, ref_only, bad_ref):
            with self.subTest(policy=broken[:60]):
                self.policy.write_text(broken)
                result = aedar_controller.execute(self.argv, self.env)
                self.assertEqual(result["status"], "rejected")
                self.assertEqual(result["reason"], "policy_invalid")

    def test_target_without_override_uses_policy_repository(self) -> None:
        commands = []

        def fake_run(argv, *, cwd, env, log_path):
            commands.append(list(argv))
            if "--list-hosts" in argv:
                with open(log_path, "ab") as log:
                    log.write(VALID_LIST_HOSTS.encode())
            if "--extra-vars" in argv:
                extra_vars = json.loads(argv[argv.index("--extra-vars") + 1])
                Path(extra_vars["einring_canary_result_file"]).write_text(
                    json.dumps({"status": "updated", "stage": "deployment"})
                )
            return types.SimpleNamespace(returncode=0)

        with (
            mock.patch.object(aedar_controller, "run_logged", side_effect=fake_run),
            self.patch_git_rev_parse(),
        ):
            result = aedar_controller.execute(self.argv, self.env)
        self.assertEqual(result["status"], "updated")
        fetch = [c for c in commands if "fetch" in c]
        self.assertEqual(len(fetch), 1)
        self.assertIn(self.env["AEDAR_REPOSITORY_REF"], fetch[0])

    def test_warm_cache_skips_clone_and_materialises_submodules(self) -> None:
        clone_url = "git@github.com:Wisniewski-IT/aedar.git"
        clone_ref = self.env["AEDAR_REPOSITORY_REF"]
        self.materialise_repo(clone_url, clone_ref)
        commands = []

        def fake_run(argv, *, cwd, env, log_path):
            commands.append(list(argv))
            if "--list-hosts" in argv:
                with open(log_path, "ab") as log:
                    log.write(VALID_LIST_HOSTS.encode())
            if "--extra-vars" in argv:
                extra_vars = json.loads(argv[argv.index("--extra-vars") + 1])
                Path(extra_vars["einring_canary_result_file"]).write_text(
                    json.dumps({"status": "updated", "stage": "deployment"})
                )
            return types.SimpleNamespace(returncode=0)

        with (
            mock.patch.object(aedar_controller, "run_logged", side_effect=fake_run),
            self.patch_git_rev_parse(),
        ):
            result = aedar_controller.execute(self.argv, self.env)

        self.assertEqual(result["status"], "updated")
        self.assertFalse(any(c[:2] == ["git", "init"] for c in commands))
        self.assertFalse(any("remote" in c and "add" in c for c in commands))
        self.assertEqual(len([c for c in commands if "fetch" in c]), 1)
        self.assertEqual(len([c for c in commands if "reset" in c]), 1)
        self.assertEqual(len([c for c in commands if "clean" in c]), 1)
        submodule_calls = [c for c in commands if "submodule" in c]
        self.assertEqual(len(submodule_calls), 1)
        self.assertIn("--recursive", submodule_calls[0])

    def test_prune_repository_cache_drops_only_stale_policy_keys(self) -> None:
        policy = aedar_controller.load_policy(self.policy)
        valid = aedar_controller.policy_cache_keys(
            policy, self.env["AEDAR_REPOSITORY_REF"]
        )
        self.assertEqual(len(valid), 1)
        cache_root = self.state / "repo-cache"
        old = time.time() - 3600

        def make_entry(name: str, age: float) -> Path:
            entry = cache_root / name
            (entry / "repo").mkdir(parents=True)
            (entry / "repo" / "blob").write_text("x")
            (entry / "lock").write_text("")
            stamp = time.time() - age
            os.utime(entry, (stamp, stamp))
            return entry

        stale = make_entry("0" * 64, 3600)
        young = make_entry("1" * 64, 60)
        live = make_entry(next(iter(valid)), 3600)
        log = self.state / "prune.log"

        aedar_controller.prune_repository_cache(self.state, valid, log)

        self.assertFalse(stale.exists())
        self.assertTrue(young.exists())
        self.assertTrue(live.exists())
        self.assertIn("pruned stale repo-cache", log.read_text())

    def test_low_disk_space_is_rejected_before_clone(self) -> None:
        def fake_usage(path):
            return types.SimpleNamespace(free=1, total=10, used=9)

        with mock.patch.object(
            aedar_controller.shutil, "disk_usage", side_effect=fake_usage
        ):
            result = aedar_controller.execute(self.argv, self.env)
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "disk_space_low")

    def test_prune_logs_drops_only_old_entries(self) -> None:
        log_dir = self.state / "logs"
        log_dir.mkdir(parents=True)
        old = log_dir / "old.log"
        old.write_text("x")
        stamp = time.time() - aedar_controller.LOG_MAX_AGE_SECONDS - 60
        os.utime(old, (stamp, stamp))
        new = log_dir / "new.log"
        new.write_text("x")
        current = log_dir / "current.log"
        current.write_text("x")
        stamp = time.time() - aedar_controller.LOG_MAX_AGE_SECONDS - 60
        os.utime(current, (stamp, stamp))

        aedar_controller.prune_logs(log_dir, current)

        self.assertFalse(old.exists())
        self.assertTrue(new.exists())
        self.assertTrue(current.exists())

    def test_stale_clone_staging_dirs_are_removed(self) -> None:
        clone_url = "git@github.com:Wisniewski-IT/aedar.git"
        clone_ref = self.env["AEDAR_REPOSITORY_REF"]
        cache_dir = (
            self.state / "repo-cache"
            / aedar_controller.repository_cache_key(clone_url, clone_ref)
        )
        staging = cache_dir / "repo-deadbeef"
        (staging / "roles").mkdir(parents=True)
        (staging / "roles" / "blob").write_text("x")

        def fake_run(argv, *, cwd, env, log_path):
            if "--list-hosts" in argv:
                with open(log_path, "ab") as log:
                    log.write(VALID_LIST_HOSTS.encode())
            if "--extra-vars" in argv:
                extra_vars = json.loads(argv[argv.index("--extra-vars") + 1])
                Path(extra_vars["einring_canary_result_file"]).write_text(
                    json.dumps({"status": "updated", "stage": "deployment"})
                )
            return types.SimpleNamespace(returncode=0)

        with (
            mock.patch.object(aedar_controller, "run_logged", side_effect=fake_run),
            self.patch_git_rev_parse(),
        ):
            result = aedar_controller.execute(self.argv, self.env)

        self.assertEqual(result["status"], "updated")
        self.assertFalse(staging.exists())

    def test_ssh_proxy_jump_is_accepted_and_rendered(self) -> None:
        marker = '    image_repository: "ghcr.io/manfredwisniewski/einring"'
        self.policy.write_text(VALID_POLICY.replace(
            marker, marker + '\n    ssh_proxy_jump: "root@192.0.2.10:2222"',
        ))
        commands = []

        def fake_run(argv, *, cwd, env, log_path):
            commands.append(list(argv))
            if "--list-hosts" in argv:
                with open(log_path, "ab") as log:
                    log.write(VALID_LIST_HOSTS.encode())
            if "--extra-vars" in argv:
                extra_vars = json.loads(argv[argv.index("--extra-vars") + 1])
                Path(extra_vars["einring_canary_result_file"]).write_text(
                    json.dumps({"status": "updated", "stage": "deployment"})
                )
            return types.SimpleNamespace(returncode=0)

        with (
            mock.patch.object(aedar_controller, "run_logged", side_effect=fake_run),
            self.patch_git_rev_parse(),
        ):
            result = aedar_controller.execute(self.argv, self.env)

        self.assertEqual(result["status"], "updated")
        playbook_call = [
            c for c in commands
            if "--extra-vars" in c and "--list-hosts" not in c
        ][0]
        ssh_args = playbook_call[playbook_call.index("--ssh-common-args") + 1]
        self.assertIn("ProxyCommand=ssh", ssh_args)
        self.assertIn("-p 2222", ssh_args)
        self.assertIn("-W %h:%p root@192.0.2.10", ssh_args)
        self.assertIn("StrictHostKeyChecking=yes", ssh_args)
        self.assertIn("UserKnownHostsFile=", ssh_args)

    def test_ssh_proxy_jump_defaults_to_port_22(self) -> None:
        option = aedar_controller.proxy_jump_option(
            "deploy@192.0.2.10", Path("/k"), Path("/kh"),
        )
        self.assertIn("-W %h:%p deploy@192.0.2.10", option)
        self.assertNotIn(" -p ", option)

    def test_invalid_ssh_proxy_jump_is_rejected(self) -> None:
        marker = '    image_repository: "ghcr.io/manfredwisniewski/einring"'
        for broken_jump in (
            "root@192.0.2.10;rm -rf /",
            "root@192.0.2.10 extra",
            "192.0.2.10",
            "root@192.0.2.10:99999",
            "root@192.0.2.10:0",
            "-oProxyCommand=evil",
        ):
            with self.subTest(jump=broken_jump):
                self.policy.write_text(VALID_POLICY.replace(
                    marker,
                    marker + f'\n    ssh_proxy_jump: "{broken_jump}"',
                ))
                result = aedar_controller.execute(self.argv, self.env)
                self.assertEqual(result["status"], "rejected")
                self.assertEqual(result["reason"], "policy_invalid")


if __name__ == "__main__":
    unittest.main()
