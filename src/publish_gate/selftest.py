"""The negative control: before every scan, plant one known leak per class in a throwaway tree
and scan it with the same code. A class that is not seen makes the run NOT EVALUABLE: a gate
that cannot see its own seeds cannot fail, and a clean verdict from it would be decoration.

The seeds are assembled from fragments at run time, so this file holds no literal secret,
address or path for another scanner (or a push-protection service) to trip over.
"""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
from pathlib import Path

from . import scan
from .classes import Terms

SEED_BLOCK = "Zorblax" + " Holdings"      # synthetic names that exist only for the self-test
SEED_REVIEW = "quuxfrob"
SEED_ID = "ZZQ-" + "4242"


def _j(*p: str) -> str:
    return "".join(p)


def seeds() -> dict:
    """{seed name: (relative path, content)}: one planted leak per class (two for secrets)."""
    return {
        # two seeds, so each secret detector must see its own: a bare token has no name for the
        # assignment pattern to catch, and the assigned value has the shape of no token pattern
        "secret": ("seed/secret.txt", _j("ghp", "_", "Zq9" * 12, "\n")),
        "secret-assigned": ("seed/assigned.txt", _j("pass", "word: ", "Tq8mZ3", "vLw9Rk\n")),
        "private-ip": ("seed/ip.txt", _j("db at 10", ".20.30.40\n")),
        "home-path": ("seed/home.txt", _j("open /ho", "me/seeduser/notes\n")),
        "email": ("seed/email.txt", _j("mail seed.person", "@corp-seed.io\n")),
        "session-url": ("seed/url.txt", _j("https://claude", ".ai/code/session_", "SeedSeed01\n")),
        "denylist": ("seed/name.txt", f"built for {SEED_BLOCK}\n"),
        "review-term": ("seed/review.txt", f"the {SEED_REVIEW} module\n"),
        "internal-id": ("seed/id.txt", f"see {SEED_ID}\n"),
        "wikilink": ("seed/link.md", _j("see [", "[A Private Note]", "]\n")),
        "env-file": ("seed/.env", "X=1\n"),
        "agent-state": ("seed/MEMORY.md", "notes\n"),
        "synthetic-data": ("seed/demo/fixture.db", "invented\n"),
    }


def expected_class(name: str) -> str:
    """The class a seed must be reported as: its name, except the second secret seed."""
    return "secret" if name == "secret-assigned" else name


class _AnyOf:
    """Several compiled patterns used as one: each keeps its own flags, so no pattern text is
    ever spliced into another (``(?i)`` is only valid at the start of a pattern)."""

    def __init__(self, *patterns: "re.Pattern"):
        self.patterns = [p for p in patterns if p is not None]

    def finditer(self, text: str):
        for p in self.patterns:
            yield from p.finditer(text)


SUPPORT = {"seed/demo/" + scan.SYNTHETIC_MARKER: scan.SYNTHETIC_DECL + "\n"}


def seed_terms(terms: Terms) -> Terms:
    """The user's terms plus the synthetic seed terms (and the seed id pattern)."""
    combined = _AnyOf(terms.internal_id, re.compile(re.escape(SEED_ID)))
    return Terms(list(terms.block) + [SEED_BLOCK], list(terms.review) + [SEED_REVIEW], combined)


#: Git mode plants the same seeds in a repository and leaves two out of the index: one untracked
#: (git publishes it from a work tree) and one ignored (it must not be read).
GIT_UNTRACKED = ("seed/email.txt", "email")
GIT_IGNORED = ("seed/ip.txt", "private-ip")
_GIT_ENV = {"GIT_AUTHOR_NAME": "seed", "GIT_AUTHOR_EMAIL": "seed@example.com",
            "GIT_COMMITTER_NAME": "seed", "GIT_COMMITTER_EMAIL": "seed@example.com",
            "PATH": "/usr/bin:/bin:/usr/local/bin"}


def _git(root: Path, *args: str) -> None:
    r = subprocess.run(["git", "-C", str(root), *args], capture_output=True, env=_GIT_ENV)
    if r.returncode != 0:
        raise scan.NotEvaluable("the git self-test could not build its git repository "
                                f"({r.stderr.decode(errors='replace')[:120]})")


def _git_mode(t: Terms) -> None:
    """Scan a work tree the way a real one is scanned (tracked files plus untracked ones that
    are not ignored) and check what that scope reads."""
    with tempfile.TemporaryDirectory(prefix="publish-gate-selftest-git-") as d:
        root = Path(d)
        _plant(root)
        (root / ".gitignore").write_text(GIT_IGNORED[0] + "\n")
        _git(root, "init", "-q")
        _git(root, "add", "-A")
        _git(root, "rm", "-q", "--cached", GIT_UNTRACKED[0])
        # the user's own git configuration (a global ignore file) must not change the seeds
        saved = {k: os.environ.get(k) for k in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM")}
        os.environ.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
        try:
            res = scan.scan_tree(root, t)
        finally:
            for k, v in saved.items():
                os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
    if res.scope != "git":
        raise scan.NotEvaluable("self-test: the git work-tree scope was not used, so what git "
                                "would publish was never exercised")
    seen = {(f.path, f.cls) for f in res.findings}
    if GIT_IGNORED[0] in {f.path for f in res.findings}:
        raise scan.NotEvaluable("self-test: the git scope read an ignored file")
    if GIT_UNTRACKED not in seen:
        raise scan.NotEvaluable("self-test: the git scope did not read an untracked file")
    missed = sorted(n for n, (rel, _t) in seeds().items()
                    if rel != GIT_IGNORED[0] and (rel, expected_class(n)) not in seen)
    if missed:
        raise scan.NotEvaluable("self-test: the git scope did not see its own seeded leak(s) for "
                                f"{', '.join(missed)}")


def _plant(root: Path) -> None:
    for rel, text in list(seeds().values()) + list(SUPPORT.items()):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


def run(terms: Terms, history: bool = False, ranged: bool = False) -> dict:
    """{"classes": n, "missed": [...]}. Raises scan.NotEvaluable when a seed is missed.
    ``ranged`` seeds through the same path ``--range`` uses (what one commit changes)."""
    t = seed_terms(terms)
    with tempfile.TemporaryDirectory(prefix="publish-gate-selftest-") as d:
        root = Path(d)
        _plant(root)
        if history:
            env = {"GIT_AUTHOR_NAME": "seed", "GIT_AUTHOR_EMAIL": "seed@example.com",
                   "GIT_COMMITTER_NAME": "seed", "GIT_COMMITTER_EMAIL": "seed@example.com",
                   "PATH": "/usr/bin:/bin:/usr/local/bin"}
            for args in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "seed"],
                         ["rm", "-rq", "seed"], ["commit", "-q", "-m", "remove the seeds"]):
                r = subprocess.run(["git", "-C", str(root), *args], capture_output=True, env=env)
                if r.returncode != 0:
                    raise scan.NotEvaluable("the history self-test could not build its git "
                                            f"repository ({r.stderr.decode(errors='replace')[:120]})")
            # HEAD~1 is the commit that added the seeds; HEAD removed them
            res = (scan.scan_history(root, t, rev_range=["HEAD~1"]) if ranged
                   else scan.scan_history(root, t))
        else:
            res = scan.scan_tree(root, t)
            _git_mode(t)
    # a seed is seen when a finding of its class names ITS file, so one detector cannot vouch
    # for another's seed
    seen = {(f.path, f.cls) for f in res.findings}
    missed = sorted(name for name, (rel, _text) in seeds().items()
                    if (rel, expected_class(name)) not in seen)
    if missed:
        raise scan.NotEvaluable(f"self-test: the gate did not see its own seeded leak(s) for "
                                f"{', '.join(missed)}; a clean verdict would mean nothing")
    return {"classes": len({expected_class(n) for n in seeds()}), "missed": missed}
