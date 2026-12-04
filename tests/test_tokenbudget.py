from __future__ import annotations

from shx.tokenbudget import apply


def test_tail_truncation_keeps_the_end():
    text = "\n".join(f"line-{i}" for i in range(500))
    out, meta = apply(text, 200, "tail")
    assert meta.truncated is True
    assert "line-499" in out
    assert "line-0" not in out
    assert "shx:" in out


def test_dedup_collapses_repeated_lines():
    out, _ = apply("same\nsame\nsame\ndifferent\n", 4096, "raw")
    assert "same   (x3)" in out
    assert "different" in out


def test_grep_only_returns_matches():
    text = "root:x:0:0\nuser:x:1000:1000\nadmin:x:1001:1001\n"
    out, meta = apply(text, 4096, "grep", r"root|admin")
    assert "root:x:0:0" in out
    assert "admin:x:1001" in out
    assert "user:x:1000" not in out
    assert meta.mode == "grep"


def test_summary_keeps_interesting_lines():
    text = "\n".join(
        ["boring"] * 50 + ["password: hunter2", "SUID /usr/bin/pkexec", "boring"]
    )
    out, _ = apply(text, 4096, "summary")
    assert "password" in out
    assert "pkexec" in out


def test_budget_is_respected_for_ascii():
    out, meta = apply("x" * 100_000, 512, "head")
    assert len(out.encode()) <= 1024  # content + footer
    assert meta.truncated is True
