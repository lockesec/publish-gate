"""Gaps found by reading the scanner against its own contract: the output contract a release
hook reads, patterns that were spliced as text, binary skips that hid a secret, a marker
symlink in history, and a self-test whose seed could be caught by either of two detectors."""
import json
import os
import re
import subprocess

import pytest
from publish_gate import classes, cli, scan, selftest
from publish_gate.classes import Terms

NONE = Terms([], [])
TOKEN = "".join(["ghp", "_", "Ab9" * 12])


def run(argv, capsys):
    rc = cli.main(argv)
    cap = capsys.readouterr()
    return rc, cap.out, cap.err


def last_line(text):
    return text.rstrip("\n").splitlines()[-1]


def git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True,
                   env={"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
                        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
                        "PATH": "/usr/bin:/bin"})


# --- the output contract -------------------------------------------------------------------

def test_output_contract_last_line_and_exit_code(tmp_path, capsys):
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "a.txt").write_text("hello\n")
    rc, out, _ = run([str(clean), "--no-denylist"], capsys)
    assert rc == 0 and last_line(out).startswith("CLEAN")

    dirty = tmp_path / "dirty"
    dirty.mkdir()
    (dirty / "a.txt").write_text(f"{TOKEN}\n")
    rc, out, _ = run([str(dirty), "--no-denylist"], capsys)
    assert rc == 1 and last_line(out).startswith("FINDINGS")

    rc, out, err = run([str(tmp_path / "missing"), "--no-denylist"], capsys)
    assert rc == 2 and last_line(err).startswith("NOT EVALUABLE")


def test_skipped_binary_files_stay_counted_on_the_last_line(tmp_path, capsys):
    (tmp_path / "a.txt").write_text("hello\n")
    (tmp_path / "blob.bin").write_bytes(bytes(range(256)) * 4)
    rc, out, _ = run([str(tmp_path), "--no-denylist"], capsys)
    assert rc == 0 and last_line(out).startswith("CLEAN")
    assert "1 binary file(s) not scanned" in last_line(out)


def test_an_internal_failure_is_not_evaluable_not_findings(tmp_path, capsys, monkeypatch):
    (tmp_path / "a.txt").write_text("hello\n")

    def boom(*a, **k):
        raise RuntimeError("boom")
    monkeypatch.setattr(scan, "scan_tree", boom)
    rc, out, err = run([str(tmp_path), "--no-denylist"], capsys)
    assert rc == 2 and last_line(err).startswith("NOT EVALUABLE")


# --- 1: a user pattern is never spliced into another ---------------------------------------

def test_an_internal_id_with_inline_flags_works(tmp_path, capsys):
    (tmp_path / "a.txt").write_text("fixes proj-123\n")
    rc, out, err = run([str(tmp_path), "--no-denylist", "--internal-id", r"(?i)PROJ-\d+"], capsys)
    assert rc == 1 and "internal-id" in out and "proj-123" in out
    assert last_line(out).startswith("FINDINGS")
    (tmp_path / "a.txt").write_text("nothing here\n")
    rc, out, _ = run([str(tmp_path), "--no-denylist", "--internal-id", r"(?i)PROJ-\d+"], capsys)
    assert rc == 0 and last_line(out).startswith("CLEAN")


def test_seed_terms_keep_the_user_pattern_and_the_seed(tmp_path):
    t = selftest.seed_terms(Terms([], [], re.compile(r"(?i)PROJ-\d+")))
    assert [m.group(0) for m in t.internal_id.finditer("PROJ-1 and proj-2")] == ["PROJ-1", "proj-2"]
    assert [m.group(0) for m in t.internal_id.finditer("see " + selftest.SEED_ID)] == [selftest.SEED_ID]


@pytest.mark.parametrize("bad", ["(", "[a-", "(?P<x"])
def test_an_invalid_internal_id_is_not_evaluable(tmp_path, capsys, bad):
    (tmp_path / "a.txt").write_text("x\n")
    rc, out, err = run([str(tmp_path), "--no-denylist", "--internal-id", bad], capsys)
    assert rc == 2 and last_line(err).startswith("NOT EVALUABLE") and "--internal-id" in err


# --- 2: NUL-bearing files ------------------------------------------------------------------

@pytest.mark.parametrize("enc", ["utf-32-le", "utf-32-be", "utf-16-le", "utf-16-be"])
def test_utf_wide_text_without_a_mark_is_scanned(tmp_path, enc):
    (tmp_path / "w.txt").write_bytes(f"note\n{TOKEN}\n".encode(enc))
    res = scan.scan_tree(tmp_path, NONE)
    assert {f.cls for f in res.findings} == {"secret"} and res.unscanned == 0


def test_a_nul_in_a_text_file_does_not_hide_a_secret(tmp_path):
    (tmp_path / "n.txt").write_bytes(b"header\x00\n" + TOKEN.encode() + b"\n")
    res = scan.scan_tree(tmp_path, NONE)
    assert "secret" in {f.cls for f in res.findings}
    assert res.unscanned == 1            # still not read as text, so still counted


def test_a_nul_split_secret_is_seen(tmp_path):
    (tmp_path / "n.bin").write_bytes(b"\x00\x01" + "\x00".join(TOKEN).encode() + b"\x00\x02")
    res = scan.scan_tree(tmp_path, NONE)
    assert "secret" in {f.cls for f in res.findings}


def test_truly_binary_stays_skipped_and_counted_without_findings(tmp_path):
    (tmp_path / "b.bin").write_bytes(bytes(range(256)) * 8)
    res = scan.scan_tree(tmp_path, NONE)
    assert res.unscanned == 1 and res.findings == []


@pytest.mark.parametrize("data", [b"\x00" * 600, "x".encode("utf-32-le") * 600],
                         ids=["all-nul", "utf-32"])
def test_over_max_bytes_is_not_evaluable_even_for_nul_files(tmp_path, data):
    (tmp_path / "big.dat").write_bytes(data)
    with pytest.raises(scan.NotEvaluable):
        scan.scan_tree(tmp_path, NONE, max_bytes=500)


# --- 5, 6: the synthetic marker in history -------------------------------------------------

def _history(tmp_path, build):
    git(tmp_path, "init", "-q")
    build()
    return scan.scan_history(tmp_path, NONE)


def test_a_marker_symlink_in_history_does_not_declare_synthetic(tmp_path):
    def build():
        d = tmp_path / "d"
        d.mkdir()
        (d / "real.db").write_bytes(b"x")
        os.symlink("synthetic: true", d / "SYNTHETIC-DATA")     # the link's target is the text
        git(tmp_path, "add", "-A")
        git(tmp_path, "commit", "-q", "-m", "one")
    res = _history(tmp_path, build)
    got = {f.cls for f in res.findings if (f.path or "").endswith("real.db")}
    assert got == {"agent-state"}


def test_a_state_file_is_rejudged_after_its_marker_is_removed(tmp_path):
    def build():
        d = tmp_path / "d"
        d.mkdir()
        (d / "real.db").write_bytes(b"x")
        (d / "SYNTHETIC-DATA").write_text("synthetic: true\n")
        git(tmp_path, "add", "-A")
        git(tmp_path, "commit", "-q", "-m", "one")
        git(tmp_path, "rm", "-q", "d/SYNTHETIC-DATA")
        git(tmp_path, "commit", "-q", "-m", "two")
    res = _history(tmp_path, build)
    got = {f.cls for f in res.findings if (f.path or "").endswith("real.db")}
    assert got == {"synthetic-data", "agent-state"}


def test_content_findings_are_not_duplicated_when_a_file_is_rejudged(tmp_path):
    def build():
        d = tmp_path / "d"
        d.mkdir()
        (d / "real.db").write_bytes(TOKEN.encode())
        (d / "SYNTHETIC-DATA").write_text("synthetic: true\n")
        git(tmp_path, "add", "-A")
        git(tmp_path, "commit", "-q", "-m", "one")
        git(tmp_path, "rm", "-q", "d/SYNTHETIC-DATA")
        git(tmp_path, "commit", "-q", "-m", "two")
    res = _history(tmp_path, build)
    assert sum(1 for f in res.findings if f.cls == "secret") == 1


# --- 7: each detector is proved by its own seed --------------------------------------------

def test_the_self_test_passes_on_the_real_detectors():
    assert selftest.run(NONE)["missed"] == []
    assert selftest.run(NONE, history=True)["missed"] == []


def test_the_secret_seeds_are_caught_by_one_detector_each():
    s = selftest.seeds()
    bare = next(v for k, v in s.items() if k == "secret")[1]
    named = next(v for k, v in s.items() if k == "secret-assigned")[1]
    assert not classes.ASSIGNED_SECRET.search(bare)
    assert not any(p.search(named) for p in classes.SECRET_PATTERNS)
    assert classes.ASSIGNED_SECRET.search(named) and any(p.search(bare) for p in classes.SECRET_PATTERNS)


def test_disabling_the_token_patterns_fails_the_self_test(monkeypatch):
    monkeypatch.setattr(classes, "SECRET_PATTERNS", [])
    with pytest.raises(scan.NotEvaluable, match="secret"):
        selftest.run(NONE)


def test_disabling_the_assigned_detector_fails_the_self_test(monkeypatch):
    monkeypatch.setattr(classes, "ASSIGNED_SECRET", re.compile(r"(?!x)x"))
    with pytest.raises(scan.NotEvaluable, match="secret"):
        selftest.run(NONE)


# --- 8: the self-test also exercises the git publish scope ---------------------------------

def test_the_self_test_scans_in_git_scope_and_in_walk_scope(monkeypatch):
    scopes = []
    real = scan.scan_tree

    def spy(*a, **k):
        res = real(*a, **k)
        scopes.append(res.scope)
        return res
    monkeypatch.setattr(scan, "scan_tree", spy)
    selftest.run(NONE)
    assert "git" in scopes and "walk" in scopes


def _edit(files, add=None, drop=None):
    """What the real listing returned, with one path added or dropped (None stays None: not git)."""
    if files is None:
        return None
    return [p for p in files if p != drop] + ([add] if add else [])


def test_a_broken_git_listing_fails_the_self_test(monkeypatch):
    monkeypatch.setattr(scan, "_git_files", lambda root: None)
    with pytest.raises(scan.NotEvaluable, match="git"):
        selftest.run(NONE)


def test_reading_an_ignored_file_fails_the_self_test(monkeypatch):
    real = scan._git_files
    monkeypatch.setattr(scan, "_git_files", lambda root: _edit(real(root), add=selftest.GIT_IGNORED[0]))
    with pytest.raises(scan.NotEvaluable, match="ignored"):
        selftest.run(NONE)


def test_skipping_an_untracked_file_fails_the_self_test(monkeypatch):
    real = scan._git_files
    monkeypatch.setattr(scan, "_git_files", lambda root: _edit(real(root), drop=selftest.GIT_UNTRACKED[0]))
    with pytest.raises(scan.NotEvaluable, match="untracked"):
        selftest.run(NONE)


# --- 9: history sizes are asked of git before any blob is read -----------------------------

def _repo_with(tmp_path, name, data):
    git(tmp_path, "init", "-q")
    (tmp_path / name).write_bytes(data)
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-q", "-m", "one")
    return subprocess.run(["git", "-C", str(tmp_path), "rev-parse", f"HEAD:{name}"],
                          capture_output=True, text=True, check=True).stdout.strip()


@pytest.mark.parametrize("data", [b"word " * 200, bytes(range(256)) * 4], ids=["text", "binary"])
def test_an_oversize_blob_in_history_is_refused_unread(tmp_path, monkeypatch, data):
    sha = _repo_with(tmp_path, "big.dat", data)
    reads = []
    real = scan._git

    def spy(root, *args):
        reads.append(args)
        return real(root, *args)
    monkeypatch.setattr(scan, "_git", spy)
    with pytest.raises(scan.NotEvaluable, match="max-bytes"):
        scan.scan_history(tmp_path, NONE, max_bytes=500)
    assert ("cat-file", "blob", sha) not in reads


def test_a_blob_under_the_limit_is_still_read_in_history(tmp_path):
    _repo_with(tmp_path, "small.txt", b"hello\n")
    res = scan.scan_history(tmp_path, NONE, max_bytes=500)
    assert res.scanned == 1
