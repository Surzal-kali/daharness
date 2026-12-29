#!/usr/bin/env python3
"""dahelp v1 — offline FTS5 local search across heterogeneous security repos."""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
from pathlib import Path
from typing import Iterator

import yaml  # PyYAML (python3-yaml on Debian/Kali, python-yaml on Arch)


def _default_db_path() -> Path:
    if env_db := os.environ.get("DAHELP_DB"):
        return Path(env_db).expanduser()
    xdg_data = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg_data).expanduser() if xdg_data else Path.home() / ".local" / "share"
    return base / "dahelp" / "dahelp.db"


DEFAULT_DB = _default_db_path()

SCHEMA = """
CREATE TABLE IF NOT EXISTS docs (
    source    TEXT NOT NULL,
    doc_path  TEXT NOT NULL,
    abs_path  TEXT NOT NULL,
    kind      TEXT NOT NULL,       -- playbook | payload | reference | runbook
    title     TEXT NOT NULL,
    tags      TEXT NOT NULL DEFAULT '',
    frameworks TEXT NOT NULL DEFAULT '',
    authority REAL NOT NULL DEFAULT 1.0,
    PRIMARY KEY (source, doc_path)
);

-- Persists across re-indexes.
CREATE TABLE IF NOT EXISTS curation (
    source   TEXT NOT NULL,
    doc_path TEXT NOT NULL,
    status   TEXT NOT NULL DEFAULT 'unreviewed',  -- unreviewed|star|adapted|hide
    note     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (source, doc_path)
);

CREATE VIRTUAL TABLE IF NOT EXISTS chunks USING fts5(
    chunk_id UNINDEXED,
    source UNINDEXED,
    doc_path UNINDEXED,
    kind UNINDEXED,
    title,
    breadcrumb,
    tags,
    frameworks,
    body,
    tokenize = "unicode61 tokenchars '-_./:'"
);
"""

# ── Helpers ──────────────────────────────────────────────────────────────────

FRONTMATTER_RE = re.compile(r"\A---\s*\n(.*?)\n---\s*\n", re.DOTALL)
HEADING_RE = re.compile(r"^(#{1,4})\s+(.+?)\s*$")
GITBOOK_TAG_RE = re.compile(r"{%.*?%}")
HTML_TAG_RE = re.compile(r"<[^>]+>")
TOC_LINE_RE = re.compile(r"^\s*[-*]\s+\[[^\]]+\]\(#[^)]+\)\s*$")


def clean_heading(text: str) -> str:
    """Strip inline HTML anchors (e.g. HackTricks <a id=...>) and extra whitespace."""
    return re.sub(r"\s+", " ", HTML_TAG_RE.sub("", text)).strip()


def is_toc_chunk(crumb: str, body: str) -> bool:
    """True when a Summary/ToC chunk is mostly bullet links to local #anchors."""
    leaf = crumb.rsplit(">", 1)[-1].strip().lower()
    if leaf not in {"summary", "table of contents", "contents", "index"}:
        return False
    lines = [ln for ln in body.splitlines() if ln.strip()]
    if not lines:
        return True
    toc_lines = sum(1 for ln in lines if TOC_LINE_RE.match(ln))
    return toc_lines / len(lines) >= 0.5


def parse_frontmatter(text: str) -> tuple[dict, str]:
    m = FRONTMATTER_RE.match(text)
    if not m:
        return {}, text
    try:
        meta = yaml.safe_load(m.group(1)) or {}
        if not isinstance(meta, dict):
            meta = {}
    except yaml.YAMLError:
        meta = {}
    return meta, text[m.end():]


def split_by_headings(md: str, base_crumb: str, max_level: int = 3) -> list[tuple[str, str]]:
    """Split Markdown on H1–H3 keeping breadcrumb context and never splitting code fences."""
    sections: list[tuple[str, str]] = []
    stack: list[tuple[int, str]] = []
    buf: list[str] = []
    in_fence = False

    def flush() -> None:
        body = "\n".join(buf).strip()
        if body:
            parts = [base_crumb] + [t for _, t in stack]
            crumb = " > ".join(p for p in parts if p)
            sections.append((crumb, body))
        buf.clear()

    for line in md.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            buf.append(line)
            continue
        if not in_fence:
            hm = HEADING_RE.match(line)
            if hm and len(hm.group(1)) <= max_level:
                flush()
                lvl, title = len(hm.group(1)), clean_heading(hm.group(2))
                while stack and stack[-1][0] >= lvl:
                    stack.pop()
                if title:
                    stack.append((lvl, title))
                continue
        buf.append(line)
    flush()
    return sections or [(base_crumb, md.strip())]


def as_csv(val: object) -> str:
    if isinstance(val, list):
        return " ".join(str(x) for x in val)
    return str(val) if val else ""


# ── Adapters (each yields doc tuples + chunk tuples) ─────────────────────────

def iter_skills_repo(source: str, root: Path, authority: float = 1.0) -> Iterator[tuple]:
    """Anthropic-Cybersecurity-Skills: index.json + full SKILL.md (kept whole)."""
    index_path = root / "index.json"
    if not index_path.exists():
        return
    data = json.loads(index_path.read_text(encoding="utf-8"))
    for entry in data.get("skills", []):
        rel = Path(entry["path"]) / "SKILL.md"
        abs_p = root / rel
        if not abs_p.exists():
            continue
        raw = abs_p.read_text(encoding="utf-8", errors="replace")
        meta, body = parse_frontmatter(raw)
        title = entry["name"].replace("-", " ")
        tags = as_csv(meta.get("tags")) + " " + str(meta.get("subdomain", ""))
        fws = " ".join(
            as_csv(meta.get(k))
            for k in ("mitre_attack", "nist_csf", "mitre_d3fend", "mitre_atlas", "nist_ai_rmf", "mitre_f3")
        )
        desc = str(meta.get("description") or entry.get("description") or "")
        crumb = f"{meta.get('subdomain', 'cybersecurity')} > {entry['name']}"
        yield (
            (source, str(rel), str(abs_p), "playbook", title, tags.strip(), fws.strip(), authority),
            [(crumb, f"{desc}\n\n{body}")],
        )


def iter_patt_repo(source: str, root: Path, authority: float = 1.1) -> Iterator[tuple]:
    """PayloadsAllTheThings: heading-split READMEs, skip raw .txt payload dumps."""
    for readme in sorted(root.rglob("*.md")):
        rel = readme.relative_to(root)
        if any(part.startswith(".") for part in rel.parts) or rel.name in {"CONTRIBUTING.md", "LICENSE.md"}:
            continue
        raw = readme.read_text(encoding="utf-8", errors="replace")
        _, body = parse_frontmatter(GITBOOK_TAG_RE.sub("", raw))
        base_crumb = " > ".join(rel.with_suffix("").parts)
        title = rel.parent.name if rel.name.lower() == "readme.md" else rel.stem
        sections = [
            (crumb, sec_body)
            for crumb, sec_body in split_by_headings(body, base_crumb, max_level=3)
            if not is_toc_chunk(crumb, sec_body)
        ] or [(base_crumb, body.strip())]

        # Pointer chunk for sibling Intruder/wordlist .txt files without indexing junk.
        txt_files = sorted(p.name for p in readme.parent.rglob("*.txt"))
        if txt_files and rel.name.lower() == "readme.md":
            sections.append((f"{base_crumb} > Wordlists/Files", "Payload files: " + ", ".join(txt_files[:80])))

        yield (
            (source, str(rel), str(readme), "payload", title, base_crumb, "", authority),
            sections,
        )


def iter_markdown_wiki(source: str, root: Path, kind: str = "reference", authority: float = 1.2) -> Iterator[tuple]:
    """Generic MkDocs / GitBook / knowledge folder (Hacker Recipes, HackTricks, daharness/knowledge)."""
    for md_path in sorted(root.rglob("*.md")):
        rel = md_path.relative_to(root)
        if any(part.startswith(".") for part in rel.parts):
            continue
        raw = md_path.read_text(encoding="utf-8", errors="replace")
        meta, body = parse_frontmatter(GITBOOK_TAG_RE.sub("", raw))
        base_crumb = " > ".join(rel.with_suffix("").parts)
        title = str(meta.get("title") or (rel.parent.name if rel.name.lower() in {"readme.md", "index.md"} else rel.stem))
        tags = as_csv(meta.get("tags"))
        sections = [
            (crumb, sec_body)
            for crumb, sec_body in split_by_headings(body, base_crumb, max_level=3)
            if not is_toc_chunk(crumb, sec_body)
        ] or [(base_crumb, body.strip())]
        yield (
            (source, str(rel), str(md_path), kind, title, tags, "", authority),
            sections,
        )


# ── Query parsing (safe FTS5 + inline facets) ────────────────────────────────

FACET_RE = re.compile(r"\b(src|source|kind|tag|status):(\S+)", re.IGNORECASE)
PHRASE_RE = re.compile(r'"([^"]+)"')


def parse_query(raw: str) -> tuple[str, dict[str, str]]:
    facets: dict[str, str] = {}

    def take_facet(m: re.Match) -> str:
        key = m.group(1).lower()
        facets["source" if key == "src" else key] = m.group(2)
        return ""

    rest = FACET_RE.sub(take_facet, raw).strip()

    terms: list[str] = []
    # Preserve quoted phrases verbatim.
    for pm in PHRASE_RE.finditer(rest):
        terms.append('"' + pm.group(1).replace('"', '""') + '"')
    leftover = PHRASE_RE.sub(" ", rest)

    for tok in leftover.split():
        # Prefix wildcard only on clean tokens (e.g. kerb*).
        if tok.endswith("*") and len(tok) > 2 and re.fullmatch(r"[A-Za-z0-9_.\-/:]+\*", tok):
            stem = tok[:-1].replace('"', '""')
            terms.append(f'"{stem}"*')
        else:
            # Quote every token so `-`, `:`, `.` never trigger FTS5 operator syntax.
            terms.append('"' + tok.replace('"', '""') + '"')

    return " ".join(terms), facets


# ── CLI commands ─────────────────────────────────────────────────────────────

def open_db(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    return con


VALID_KINDS = {"skills", "patt", "wiki", "runbook"}


def cmd_index(args: argparse.Namespace) -> None:
    sources: list[tuple[str, str, Path]] = []
    for spec in args.source:
        # Format: kind:name:path   e.g. skills:acs:/path/to/repo
        try:
            s_kind, s_name, s_path = spec.split(":", 2)
        except ValueError:
            raise SystemExit(f"Invalid source spec {spec!r} (expected kind:name:path)")
        if s_kind not in VALID_KINDS:
            raise SystemExit(f"Unknown source kind {s_kind!r} (expected one of: {', '.join(sorted(VALID_KINDS))})")
        resolved = Path(s_path).expanduser().resolve()
        if not resolved.is_dir():
            raise SystemExit(f"Source directory not found: {resolved}")
        if s_kind == "skills" and not (resolved / "index.json").is_file():
            raise SystemExit(f"skills source missing index.json at repo root: {resolved}")
        sources.append((s_kind, s_name, resolved))

    con = open_db(args.db)
    for s_name in dict.fromkeys(name for _, name, _ in sources):
        con.execute("DELETE FROM docs WHERE source = ?", (s_name,))
        con.execute("DELETE FROM chunks WHERE source = ?", (s_name,))

    doc_count = chunk_count = 0
    for s_kind, s_name, s_path in sources:
        if s_kind == "skills":
            it = iter_skills_repo(s_name, s_path, authority=1.0)
        elif s_kind == "patt":
            it = iter_patt_repo(s_name, s_path, authority=1.1)
        elif s_kind == "runbook":
            it = iter_markdown_wiki(s_name, s_path, kind="runbook", authority=1.8)
        else:
            it = iter_markdown_wiki(s_name, s_path, kind="reference", authority=1.2)

        for doc_row, sections in it:
            con.execute(
                "INSERT OR REPLACE INTO docs VALUES (?,?,?,?,?,?,?,?)",
                doc_row,
            )
            doc_count += 1
            src, dpath, _, kind, title, tags, fws, _ = doc_row
            for i, (crumb, body) in enumerate(sections):
                con.execute(
                    "INSERT INTO chunks VALUES (?,?,?,?,?,?,?,?,?)",
                    (f"{src}:{dpath}#{i}", src, dpath, kind, title, crumb, tags, fws, body),
                )
                chunk_count += 1

    con.execute("INSERT INTO chunks(chunks) VALUES('optimize')")
    con.commit()
    print(f"Indexed {doc_count} docs / {chunk_count} chunks -> {args.db}")


def cmd_wipe(args: argparse.Namespace) -> None:
    con = open_db(args.db)
    if args.source:
        docs_removed = chunks_removed = 0
        for s_name in dict.fromkeys(args.source):
            docs_removed += con.execute("DELETE FROM docs WHERE source = ?", (s_name,)).rowcount
            chunks_removed += con.execute("DELETE FROM chunks WHERE source = ?", (s_name,)).rowcount
        scope = ", ".join(dict.fromkeys(args.source))
    else:
        docs_removed = con.execute("DELETE FROM docs").rowcount
        chunks_removed = con.execute("DELETE FROM chunks").rowcount
        scope = "all sources"

    con.execute("INSERT INTO chunks(chunks) VALUES('optimize')")
    con.commit()
    con.execute("VACUUM")
    print(f"Wiped {scope} ({docs_removed} docs / {chunks_removed} chunks removed, curation kept) -> {args.db}")


def cmd_search(args: argparse.Namespace) -> None:
    con = open_db(args.db)
    fts_q, facets = parse_query(" ".join(args.query))
    if not fts_q:
        raise SystemExit("Empty search query.")

    where = ["chunks MATCH ?"]
    params: list[object] = [fts_q]
    if "source" in facets:
        where.append("c.source = ?")
        params.append(facets["source"])
    if "kind" in facets:
        where.append("c.kind = ?")
        params.append(facets["kind"])
    if "tag" in facets:
        where.append("(d.tags LIKE ? OR d.frameworks LIKE ?)")
        like = f"%{facets['tag']}%"
        params.extend([like, like])
    if "status" in facets:
        where.append("COALESCE(cur.status, 'unreviewed') = ?")
        params.append(facets["status"])
    elif not args.all:
        where.append("COALESCE(cur.status, 'unreviewed') != 'hide'")

    # Positional weights match chunks columns:
    # chunk_id, source, doc_path, kind, title, breadcrumb, tags, frameworks, body
    sql = f"""
        SELECT
            c.source,
            c.doc_path,
            c.kind,
            d.title,
            c.breadcrumb,
            d.abs_path,
            COALESCE(cur.status, 'unreviewed') AS status,
            snippet(chunks, 8, '[', ']', ' … ', 24) AS snip,
            bm25(chunks, 0, 0, 0, 0, 10.0, 6.0, 8.0, 8.0, 1.0)
              * d.authority
              * CASE COALESCE(cur.status, 'unreviewed')
                    WHEN 'adapted' THEN 1.4
                    WHEN 'star'    THEN 1.3
                    ELSE 1.0
                END AS score
        FROM chunks c
        JOIN docs d ON d.source = c.source AND d.doc_path = c.doc_path
        LEFT JOIN curation cur ON cur.source = c.source AND cur.doc_path = c.doc_path
        WHERE {' AND '.join(where)}
        ORDER BY score ASC
        LIMIT 80
    """
    seen: set[tuple[str, str]] = set()
    shown = 0
    for row in con.execute(sql, params):
        key = (row["source"], row["doc_path"])
        if key in seen:
            continue
        seen.add(key)
        badge = "" if row["status"] == "unreviewed" else f" [{row['status']}]"
        print(f"{shown + 1:2d}. [{row['source']}/{row['kind']}]{badge} {row['title']}  ({row['breadcrumb']})")
        print(f"    {row['snip'].replace(chr(10), ' ')}")
        print(f"    -> {row['source']}:{row['doc_path']}")
        shown += 1
        if shown >= args.limit:
            break
    if not shown:
        print("No matches.")


def cmd_show(args: argparse.Namespace) -> None:
    con = open_db(args.db)
    src, dpath = args.ref.split(":", 1)
    row = con.execute(
        "SELECT abs_path FROM docs WHERE source = ? AND doc_path = ?",
        (src, dpath),
    ).fetchone()
    if not row:
        raise SystemExit(f"Not found: {args.ref}")
    print(Path(row["abs_path"]).read_text(encoding="utf-8", errors="replace"))


def cmd_mark(args: argparse.Namespace) -> None:
    con = open_db(args.db)
    src, dpath = args.ref.split(":", 1)
    con.execute(
        "INSERT OR REPLACE INTO curation (source, doc_path, status, note) VALUES (?,?,?,?)",
        (src, dpath, args.status, args.note),
    )
    con.commit()
    print(f"Marked {args.ref} -> {args.status}")


def cmd_stats(args: argparse.Namespace) -> None:
    con = open_db(args.db)
    print(f"DB: {args.db}")
    if args.db.exists():
        print(f"Size: {args.db.stat().st_size / (1024 * 1024):.1f} MB")
    print("\nSources:")
    doc_rows = con.execute(
        "SELECT source, kind, COUNT(*) AS docs FROM docs GROUP BY source, kind ORDER BY source"
    ).fetchall()
    if not doc_rows:
        print("  (empty — run `dahelp index ...`)")
        return
    # Query FTS5 table directly (no join on UNINDEXED FTS5 columns).
    chunk_counts = dict(
        con.execute("SELECT source, COUNT(*) FROM chunks GROUP BY source").fetchall()
    )
    for r in doc_rows:
        print(f"  {r['source']:<8} {r['kind']:<10} {r['docs']:>5} docs  {chunk_counts.get(r['source'], 0):>6} chunks")
    cur_rows = con.execute(
        "SELECT status, COUNT(*) AS n FROM curation GROUP BY status ORDER BY status"
    ).fetchall()
    if cur_rows:
        print("\nCuration:")
        for r in cur_rows:
            print(f"  {r['status']:<12} {r['n']}")

def main() -> None:
    # Accept --db both before and after the subcommand without subparser defaults overriding it.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--db", type=Path, default=argparse.SUPPRESS, help=f"SQLite DB path (default: {DEFAULT_DB})")

    ap = argparse.ArgumentParser(prog="dahelp", parents=[common])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_idx = sub.add_parser("index", parents=[common], help="Index one or more repos (kind:name:path)")
    p_idx.add_argument("source", nargs="+", help="skills|patt|wiki|runbook:<name>:<path>")
    p_idx.set_defaults(func=cmd_index)

    p_w = sub.add_parser("wipe", parents=[common], help="Remove all or named sources from index (keeps curation)")
    p_w.add_argument("source", nargs="*", help="Source name(s) to remove; omit to wipe everything")
    p_w.set_defaults(func=cmd_wipe)

    p_s = sub.add_parser("search", parents=[common], help="Search indexed security docs")
    p_s.add_argument("query", nargs="+")
    p_s.add_argument("-n", "--limit", type=int, default=10)
    p_s.add_argument("--all", action="store_true", help="Include hidden docs")
    p_s.set_defaults(func=cmd_search)

    p_sh = sub.add_parser("show", parents=[common], help="Print full document by source:doc_path")
    p_sh.add_argument("ref")
    p_sh.set_defaults(func=cmd_show)

    p_m = sub.add_parser("mark", parents=[common], help="Curate a doc (star|adapted|hide|unreviewed)")
    p_m.add_argument("ref")
    p_m.add_argument("status", choices=["unreviewed", "star", "adapted", "hide"])
    p_m.add_argument("--note", default="")
    p_m.set_defaults(func=cmd_mark)

    p_st = sub.add_parser("stats", parents=[common], help="Show index and curation counts")
    p_st.set_defaults(func=cmd_stats)

    args = ap.parse_args()
    if not hasattr(args, "db"):
        args.db = DEFAULT_DB
    args.func(args)


if __name__ == "__main__":
    main()
