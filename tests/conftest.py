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
    """Isolated AgentVault environment (private vault + fake user home for agent configs)."""
    home = tmp_path / "vault"
    user = tmp_path / "userhome"
    for d in (".claude", ".codex", ".cursor", ".agents"):
        (user / d).mkdir(parents=True)
    monkeypatch.setenv("AGENTVAULT_HOME", str(home))
    monkeypatch.setenv("AGENTVAULT_USER_HOME", str(user))
    return {"home": home, "user": user, "tmp": tmp_path}


class CLI:
    """Runs the real `agentvault` CLI in a separate subprocess."""

    def __init__(self, cwd: Path):
        self.cwd = cwd

    def __call__(self, *args, cwd=None, check=True, extra_env=None):
        e = {**os.environ, "PYTHONPATH": str(SRC), **(extra_env or {})}
        r = subprocess.run(
            [sys.executable, "-m", "agentvault", *map(str, args)],
            cwd=str(cwd or self.cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=e,
            timeout=300,
        )
        if check and r.returncode != 0:
            raise AssertionError(
                f"agentvault {' '.join(map(str, args))} failed ({r.returncode}):\n{r.stdout}\n{r.stderr}"
            )
        return r

    def json(self, *args, **kw):
        return json.loads(self("--json", *args, **kw).stdout)


SAMPLE_FILES = {
    "billing/__init__.py": (
        '"""Billing engine package."""\n'
        "from .engine import add, invoice_total, mean, stats\n"
    ),
    "billing/internal_rates.py": textwrap.dedent("""\
        \"\"\"Purely internal tax and discount tables (should be relocated into labyrinth).\"\"\"

        # Standard tiered discount thresholds
        _BASE_RATE = 0.08


        def tier_discount(subtotal):
            # VIP customers above 500 get 15% off
            discount = 0.0
            if subtotal >= 500:
                discount = 0.15
            elif subtotal >= 100:
                discount = 0.05
            bonus = 0.02 if subtotal >= 1000 else 0.0
            total_rate = discount + bonus
            return total_rate


        def apply_tax(amount, rate=_BASE_RATE):
            taxed = amount * (1.0 + rate)
            return round(taxed, 2)
    """),
    "billing/engine.py": textwrap.dedent("""\
        \"\"\"Core billing arithmetic and invoice calculation.

        Convention: all public functions validate empty inputs with ValueError.
        \"\"\"
        import math
        from .internal_rates import apply_tax, tier_discount


        def _clamp_non_negative(value):
            # Internal guard against negative totals
            if value < 0:
                return 0.0
            return float(value)


        def add(a, b):
            # add two numbers
            result = a + b
            return result


        def mean(values):
            \"\"\"Arithmetic mean.\"\"\"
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


        def invoice_total(prices, tax_rate=0.08):
            # Compute final customer invoice with tiered discount and tax
            if not prices:
                raise ValueError("no items")
            subtotal = sum(prices)
            disc_rate = tier_discount(subtotal)
            discounted = _clamp_non_negative(subtotal * (1.0 - disc_rate))
            final_amount = apply_tax(discounted, tax_rate)
            return final_amount


        def heavy(n):
            acc = 0
            for i in range(n):
                acc += (i * i) % 7
            return acc
    """),
    "web/util.js": textwrap.dedent("""\
        // Utility helpers for pricing UI
        /* multi-line
           explanatory comment */
        const pattern = /\\/\\/not-a-comment/g;
        function computeTotal(price, qty) {
          const base = price * qty;
          const fee = 15; // flat handling fee
          return base + fee;
        }
        function shout(text) {
          const upper = text.toUpperCase();
          return upper + "!"; // trailing comment
        }
        const url = "http://example.com/a//b";
        module.exports = { computeTotal, shout, pattern, url };
    """),
    "tests/test_billing.py": textwrap.dedent("""\
        import pytest
        from billing import add, invoice_total, mean, stats
        from billing.engine import heavy


        def test_add():
            assert add(2, 3) == 5


        def test_mean():
            assert mean([1, 2, 3]) == 2
            with pytest.raises(ValueError):
                mean([])


        def test_stats():
            s = stats([2, 4, 4, 4, 5, 5, 7, 9])
            assert s["mean"] == 5 and s["stdev"] == 2


        def test_invoice_total():
            # subtotal 600 -> 15% discount -> 510 -> 8% tax -> 550.80
            assert invoice_total([200, 400]) == 550.8
            assert invoice_total([50]) == 54.0
            with pytest.raises(ValueError):
                invoice_total([])


        def test_heavy():
            assert heavy(2000) == sum((i * i) % 7 for i in range(2000))
    """),
    "bench.py": "from billing.engine import heavy\nheavy(250000)\n",
    "README.md": "# sample billing\n",
}


def make_project(path: Path, git: bool = True) -> Path:
    for rel, content in SAMPLE_FILES.items():
        p = path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    if git:
        subprocess.run(["git", "init", "-q", "-b", "main", str(path)], check=True)
        subprocess.run(["git", "-C", str(path), "add", "-A"], check=True)
        subprocess.run(
            ["git", "-C", str(path), "-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "init"],
            check=True,
        )
    return path


@pytest.fixture()
def project(env):
    return make_project(env["tmp"] / "sample")


@pytest.fixture()
def cli(project):
    return CLI(project)
