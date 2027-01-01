import logging
import os
import shlex
import shutil
import subprocess
from constants import framework_tool

logger = logging.getLogger(__name__)
_SEARCHSPLOIT_TIMEOUT = float(os.getenv("SEARCHSPLOIT_TIMEOUT", "30"))

# Canonical ExploitDB install locations. searchsploit is shipped as a single
# shell script under /opt/exploitdb on Kali/Parrot and similar. /usr/local/bin
# symlinks to it, and since /usr/local/bin is on sudo's secure_path,
# shutil.which("searchsploit") resolves it even when the framework runs as
# root. We still hard-code /opt/exploitdb/searchsploit as a fallback for boxes
# that lack the symlink (or where it has been removed/broken again), so a bare
# subprocess.run never raises FileNotFoundError. (See bootstrap.py's .env
# loading note about the same sudo env-stripping situation.)
_SEARCHSPLOIT_CANDIDATES = (
    "/opt/exploitdb/searchsploit",
    "/usr/local/bin/searchsploit",
    "/usr/bin/searchsploit",
)


def _resolve_searchsploit():
    """Locate the searchsploit binary, or return None if not installed."""
    found = shutil.which("searchsploit")
    if found and os.access(found, os.X_OK):
        return found
    for cand in _SEARCHSPLOIT_CANDIDATES:
        # os.path.exists follows symlinks; reject broken symlinks (e.g. the
        # /opt/expldb typo) so we don't hand subprocess a dangling path.
        if os.path.exists(cand) and os.access(cand, os.X_OK):
            return cand
    return None


#this module will be our primary searchsploit module, it will be used to search for exploits using the local searchsploit CLI.
@framework_tool(
    "Look up known exploits for a vulnerability or service using the local "
    "searchsploit CLI (ExploitDB). Pass keywords (e.g. 'apache 2.4' or "
    "'vsftpd backdoor') and get matching ExploitDB entries back.",
    next_hints=["index_modules (find matching Metasploit modules)"],
)
def search_exploit(query):
    # Use searchsploit command line tool to search for exploits.
    #
    # searchsploit treats each argv as a separate search term combined with AND
    # (see https://www.exploit-db.com/searchsploit: "term1 [term2] ... [termN]").
    # Passing the whole `query` as a single argument would search for the literal
    # string "apache 2.4" instead of "apache" AND "2.4", yielding no results.
    # shlex.split respects quoted sub-phrases a caller may want kept literal.
    #
    # --disable-colour keeps ANSI escape codes out of the captured stdout so the
    # framework/secretary can parse and relay the text cleanly.
    try:
        terms = shlex.split(query) if isinstance(query, str) else [str(t) for t in query]
        if not terms:
            return "Error: empty search query"
        # searchsploit does not support a '--' end-of-options separator
        # (fails with "illegal option -- -"), so reject option-like tokens
        # fail-closed to prevent flag injection (--nmap, -m/--mirror, -x, -u).
        bad_terms = [t for t in terms if t.startswith("-") or "\x00" in t or "\r" in t or "\n" in t]
        if bad_terms:
            return (
                f"Error: disallowed option-like search term(s) {bad_terms!r}. "
                "Pass plain keywords only (flags like --nmap, -m, -x, -u are blocked)."
            )
        binary = _resolve_searchsploit()
        if not binary:
            return ("Error: searchsploit not found. Install exploitdb "
                    "(apt install exploitdb) or ensure /opt/exploitdb/searchsploit "
                    "is executable and on PATH.")
        result = subprocess.run(
            [binary, '--disable-colour', *terms],
            capture_output=True,
            text=True,
            timeout=_SEARCHSPLOIT_TIMEOUT,
        )
        if result.returncode == 0:
            return result.stdout
        else:
            return f"Error: {result.stderr}"
    except subprocess.TimeoutExpired:
        return f"Error: searchsploit timed out after {_SEARCHSPLOIT_TIMEOUT:.0f}s"
    except ValueError as e:
        return f"Error: malformed search query: {e}"
    except Exception as e:
        logger.debug("swallowed exception in search_exploit", exc_info=True)
        return f"Exception occurred: {str(e)}"
