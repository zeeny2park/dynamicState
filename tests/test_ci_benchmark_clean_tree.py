"""P0-1: Deterministic regression tests for the CI clean-tree benchmark gate.

Reproduces the Run #136 dirty-tree failure (where benchmarks/investigation_quality/run_benchmark.py --smoke
overwrote tracked BENCHMARK_REPORT.md and benchmark_results.json in-place) and verifies that:
1. ci/workflows/test.yml routes Phase 20 smoke output outside the repository (/tmp/...).
2. A genuine modification to a tracked file causes the clean-tree gate to fail (exit 2).
3. A clean checkout passes the clean-tree gate (exit 0).
"""

import os
import subprocess
import tempfile
import unittest
import yaml


class TestCIBenchmarkCleanTreeGate(unittest.TestCase):
    def setUp(self):
        self.repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        self.ci_yml = os.path.join(self.repo_root, "ci", "workflows", "test.yml")

    def test_01_phase20_smoke_step_writes_outside_repository(self):
        """Step 'Run Phase 20 Benchmark Demonstration Script' must pass --output /tmp/... so it never
        modifies tracked benchmarks/investigation_quality/{BENCHMARK_REPORT.md,benchmark_results.json}."""
        with open(self.ci_yml, "r", encoding="utf-8") as f:
            doc = yaml.safe_load(f)
        steps = doc["jobs"]["test"]["steps"]
        smoke_steps = [s for s in steps if "benchmarks/investigation_quality/run_benchmark.py --smoke" in (s.get("run") or "")]
        self.assertEqual(len(smoke_steps), 1, "Expected exactly one Phase 20 smoke step in test.yml")
        cmd = smoke_steps[0]["run"]
        self.assertIn("--output /tmp/", cmd, f"Phase 20 smoke step must write under /tmp/ to keep repo clean; got: {cmd!r}")

    def test_02_clean_tree_gate_rejects_modified_tracked_file_and_accepts_clean_repo(self):
        """Reproduce the Run #136 dirty-tree gate logic in an isolated git repo:
        - Clean repo -> gate passes (rc=0)
        - Untracked file created during benchmark -> gate fails (rc=2)
        - Modified tracked file (like BENCHMARK_REPORT.md) -> gate fails (rc=2)."""
        gate_script = (
            'set -euo pipefail\n'
            'REPO="$1"\n'
            'OUT="$2"\n'
            'ACTION="$3"\n'
            'cd "$REPO"\n'
            'mkdir -p "$OUT"\n'
            'git status --porcelain > "$OUT/before.txt"\n'
            'set +e\n'
            'eval "$ACTION"\n'
            'BENCH_RC=$?\n'
            'set -e\n'
            'git status --porcelain > "$OUT/after.txt"\n'
            'if [ -s "$OUT/before.txt" ] || [ -s "$OUT/after.txt" ] || ! diff -u "$OUT/before.txt" "$OUT/after.txt" >/dev/null; then\n'
            '  exit 2\n'
            'fi\n'
            'exit "$BENCH_RC"\n'
        )
        with tempfile.TemporaryDirectory(prefix="ds_clean_gate_") as td:
            repo = os.path.join(td, "repo")
            out = os.path.join(td, "out")
            os.makedirs(repo)
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
            rep_file = os.path.join(repo, "BENCHMARK_REPORT.md")
            with open(rep_file, "w") as f:
                f.write("baseline\n")
            subprocess.run(["git", "add", "BENCHMARK_REPORT.md"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

            # 1. Clean checkout + action writing only to /tmp -> rc=0
            r_clean = subprocess.run(["bash", "-c", gate_script, "_", repo, out, f"echo ok > {out}/results.json"])
            self.assertEqual(r_clean.returncode, 0, "Clean checkout must pass clean-tree gate")

            # 2. Action creates untracked file inside repo -> rc=2
            r_untracked = subprocess.run(["bash", "-c", gate_script, "_", repo, out, "echo dirty > stray.txt"])
            self.assertEqual(r_untracked.returncode, 2, "Untracked file created during benchmark must fail gate")
            os.unlink(os.path.join(repo, "stray.txt"))

            # 3. Tracked file already modified before benchmark (Run #136 scenario) -> rc=2
            with open(rep_file, "w") as f:
                f.write("overwritten by smoke\n")
            r_dirty = subprocess.run(["bash", "-c", gate_script, "_", repo, out, "true"])
            self.assertEqual(r_dirty.returncode, 2, "Pre-existing dirty tracked file must fail gate")


if __name__ == "__main__":
    unittest.main()
