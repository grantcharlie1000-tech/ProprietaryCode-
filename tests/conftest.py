import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    """Isolated AgentVault environment: vault home, fake user home with agent dirs, fast KDF."""
    home = tmp_path / "vault"
    user = tmp_path / "userhome"
    for d in (".claude", ".codex", ".cursor"):
        (user / d).mkdir(parents=True)
    e = {
        "AGENTVAULT_HOME": str(home),
        "AGENTVAULT_USER_HOME": str(user),
        "AGENTVAULT_DISABLE_KEYRING": "1",
        "AGENTVAULT_SCRYPT_N": "1024",
        "AGENTVAULT_NONINTERACTIVE": "1",
        "AGENTVAULT_FORCE_MODULE_CMD": "1",
    }
    for k, v in e.items():
        monkeypatch.setenv(k, v)
    for k in ("AGENTVAULT_AGENT", "AGENTVAULT_TOKEN", "AGENTVAULT_PASSPHRASE"):
        monkeypatch.delenv(k, raising=False)
    return {"home": home, "user": user, "tmp": tmp_path}


class CLI:
    """Runs the real CLI in a separate process (as an agent or user would)."""

    def __init__(self, cwd: Path):
        self.cwd = cwd

    def __call__(self, *args, cwd=None, input=None, check=True, extra_env=None):
        e = {**os.environ, "PYTHONPATH": str(SRC), **(extra_env or {})}
        r = subprocess.run([sys.executable, "-m", "agentvault", *map(str, args)], cwd=str(cwd or self.cwd),
                           capture_output=True, text=True, encoding="utf-8", errors="replace", input=input if input is not None else "", env=e,
                           timeout=300)
        if check and r.returncode != 0:
            raise AssertionError(f"agentvault {' '.join(map(str, args))} failed ({r.returncode}):\n{r.stdout}\n{r.stderr}")
        return r

    def json(self, *args, **kw):
        return json.loads(self("--json", *args, **kw).stdout)


SAMPLE_FILES = {
    "calc/__init__.py": '"""Tiny calculator package used as a protection target."""\nfrom .core import add, mean, stats\n',
    "calc/core.py": textwrap.dedent('''\
        """Core arithmetic.

        Convention: all public functions validate input and raise ValueError.
        """
        import math


        def add(a, b):
            # add two numbers
            result = a + b
            return result


        def mean(values):
            """Arithmetic mean."""
            if not values:
                raise ValueError("empty")
            total = 0
            for item in values:
                total += item
            return total / len(values)


        def stats(values):
            avg = mean(values)
            squared = [(v - avg) ** 2 for v in values]
            variance = sum(squared) / len(values)
            spread = math.sqrt(variance)
            try:
                ratio = spread / avg
            except ZeroDivisionError as err:
                ratio = float("nan")
            return {"mean": avg, "stdev": spread, "cv": ratio}


        def heavy(n):
            acc = 0
            for i in range(n):
                acc += i * i % 7
            return acc
        '''),
    "calc/cli.py": textwrap.dedent('''\
        import sys
        from .core import stats


        def main(argv=None):
            numbers = [float(x) for x in (argv or sys.argv[1:])]
            print(stats(numbers))


        if __name__ == "__main__":
            main()
        '''),
    "web/util.js": textwrap.dedent('''\
        // Utility helpers
        /* multi-line
           comment */
        const pattern = /\\/\\/not-a-comment/g;
        function shout(s) {
          return s.toUpperCase() + "!"; // trailing
        }
        const url = "http://example.com/a//b";
        module.exports = { shout, pattern, url };
        '''),
    "tests/test_calc.py": textwrap.dedent('''\
        import math
        import pytest
        from calc import add, mean, stats
        from calc.core import heavy


        def test_add():
            assert add(2, 3) == 5


        def test_mean():
            assert mean([1, 2, 3]) == 2
            with pytest.raises(ValueError):
                mean([])


        def test_stats():
            s = stats([2, 4, 4, 4, 5, 5, 7, 9])
            assert s["mean"] == 5 and s["stdev"] == 2


        def test_heavy():
            assert heavy(1000) == sum(i * i % 7 for i in range(1000))
        '''),
    "bench.py": "from calc.core import heavy\nheavy(200000)\n",
    "README.md": "# sample\n",
}


def make_project(path: Path, git: bool = True) -> Path:
    for rel, content in SAMPLE_FILES.items():
        p = path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    if git:
        subprocess.run(["git", "init", "-q", "-b", "main", str(path)], check=True)
        subprocess.run(["git", "-C", str(path), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(path), "-c", "user.email=t@example.com", "-c", "user.name=t", "commit",
                        "-qm", "init"], check=True)
    return path


@pytest.fixture()
def project(env):
    return make_project(env["tmp"] / "sample")


@pytest.fixture()
def cli(project):
    return CLI(project)


@pytest.fixture()
def installed(env, cli, project):
    r = cli("install")
    rk = next(line.strip() for line in r.stdout.splitlines() if line.strip().count("-") == 7)
    cli("init")
    return {"recovery_key": rk, **env, "project": project}
