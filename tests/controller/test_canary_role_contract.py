from __future__ import annotations

import unittest
from pathlib import Path

import yaml

TASKS = Path(__file__).resolve().parents[2] / "roles" / "wit.einring_canary" / "tasks" / "main.yml"


def walk_tasks(tasks):
    for task in tasks:
        yield task
        for key in ("block", "rescue", "always"):
            yield from walk_tasks(task.get(key, []))


class CanaryRoleContractTest(unittest.TestCase):
    def test_recovery_redeploys_with_force_after_container_removal(self) -> None:
        tasks = yaml.safe_load(TASKS.read_text(encoding="utf-8"))
        recovery_task = next(
            task
            for task in walk_tasks(tasks)
            if task.get("name") == "Redeploy previous immutable einring image through wit.einring"
        )
        self.assertEqual(recovery_task["vars"]["einring_install"], "force")
        self.assertEqual(recovery_task["vars"]["einring_image_pull"], "missing")
        self.assertIs(recovery_task["vars"]["einring_registry_auth"], False)


if __name__ == "__main__":
    unittest.main()
