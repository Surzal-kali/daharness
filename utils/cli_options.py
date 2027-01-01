"""Shared strict CLI option parsing for subprocess-backed framework tools.

``subprocess.Popen(argv, shell=False)`` prevents shell injection, NOT
argument/option injection: the target binary still interprets every token in
``argv``.  This module gives scanner wrappers (``ffuf``, ``sqlmap``,
``masscan``, ``nmap``, ``amass``) one closed-allowlist, grammar-aware parser
so every wrapper validates options the same way instead of maintaining
ad-hoc denylists.

Design rules:
  - **Closed allowlist (default-deny):** unknown flags raise ``ValueError``.
  - **Real flag grammar:** handles ``--flag=val`` / ``-flag=val`` (Go/GNU),
    separate ``--flag val``, and (when opted in) attached short flags such as
    ``-p443``.  Normalizes Go double/single-dash equivalence (``--r`` vs
    ``-r``) before lookup.
  - **No positional smuggling:** bare non-flag tokens and ``--`` separators
    are rejected unless the caller explicitly handles positionals outside the
    options string.
  - **Structured inspection:** returns :class:`ParsedOptions` with parsed
    ``values`` and ``flags`` so policy injectors (rate caps, headers, ``-Pn``)
    never fall back to substring checks like ``"-rate" in " ".join(extra)``.
  - **Value validation:** rejects NUL bytes, unexpected CR/LF, leading-``-``
    values (unless explicitly allowed), invalid ints/floats/bounds/enums/
    regexes, and duplicate non-repeatable flags.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
import re
import shlex
from typing import Literal

FlagStyle = Literal["go", "gnu"]
FlagKind = Literal["bool", "int", "float", "str", "enum", "regex", "header"]

_BOOL_TRUE = frozenset({"true", "1"})
_BOOL_FALSE = frozenset({"false", "0"})


@dataclass(frozen=True)
class FlagSpec:
    """Validation specification for one allowed CLI flag."""

    kind: FlagKind
    repeatable: bool = False
    choices: frozenset[str] = frozenset()
    pattern: re.Pattern[str] | None = None
    min_value: int | float | None = None
    max_value: int | float | None = None
    allow_leading_dash: bool = False
    allow_newlines: bool = False
    # If set, emitted argv uses this canonical spelling (e.g. "-rate").
    canonical: str | None = None
    # If True, always emit as ``--flag=value`` instead of ``--flag value``.
    emit_eq: bool = False
    # Optional custom validator returning an error message string on failure.
    validator: Callable[[str], str | None] | None = None


@dataclass(frozen=True)
class ParsedOptions:
    """Validated argv list plus structured flag lookup maps."""

    argv: list[str]
    values: dict[str, list[str]] = field(default_factory=dict)
    flags: frozenset[str] = frozenset()

    def has(self, flag: str) -> bool:
        return flag in self.flags

    def get_all(self, flag: str) -> list[str]:
        return list(self.values.get(flag, ()))

    def get_last(self, flag: str, default: str | None = None) -> str | None:
        vals = self.values.get(flag)
        return vals[-1] if vals else default


def _normalize_go_key(name: str, specs: Mapping[str, FlagSpec]) -> str | None:
    """Match Go flag spelling where ``-flag`` and ``--flag`` are equivalent."""
    if name in specs:
        return name
    if name.startswith("--") and not name.startswith("---"):
        single = name[1:]
        if single in specs:
            return single
    elif name.startswith("-") and not name.startswith("--"):
        double = "-" + name
        if double in specs:
            return double
    return None


def _reject_reason_for(
    raw_flag: str,
    rejected_reasons: Mapping[str, str] | None,
    style: FlagStyle,
) -> str | None:
    if not rejected_reasons:
        return None
    if raw_flag in rejected_reasons:
        return rejected_reasons[raw_flag]
    if style == "go":
        if raw_flag.startswith("--") and raw_flag[1:] in rejected_reasons:
            return rejected_reasons[raw_flag[1:]]
        if (
            raw_flag.startswith("-")
            and not raw_flag.startswith("--")
            and ("-" + raw_flag) in rejected_reasons
        ):
            return rejected_reasons["-" + raw_flag]
    return None


def _check_control_chars(value: str, flag: str, allow_newlines: bool) -> None:
    if "\x00" in value:
        raise ValueError(f"flag {flag} value must not contain NUL bytes")
    if not allow_newlines and ("\r" in value or "\n" in value):
        raise ValueError(f"flag {flag} value must not contain CR/LF characters")


def _validate_value(flag: str, value: str, spec: FlagSpec) -> str:
    _check_control_chars(value, flag, spec.allow_newlines)
    if not spec.allow_leading_dash and value.startswith("-"):
        raise ValueError(
            f"flag {flag} value must not start with '-': {value!r}"
        )

    if spec.kind == "int":
        if not re.fullmatch(r"-?\d+", value):
            raise ValueError(f"flag {flag} expects an integer, got {value!r}")
        num = int(value)
        if spec.min_value is not None and num < spec.min_value:
            raise ValueError(
                f"flag {flag} must be >= {spec.min_value}, got {num}"
            )
        if spec.max_value is not None and num > spec.max_value:
            raise ValueError(
                f"flag {flag} must be <= {spec.max_value}, got {num}"
            )
        return str(num)

    if spec.kind == "float":
        try:
            num_f = float(value)
        except ValueError as exc:
            raise ValueError(
                f"flag {flag} expects a number, got {value!r}"
            ) from exc
        if num_f != num_f or num_f in (float("inf"), float("-inf")):
            raise ValueError(f"flag {flag} must be a finite number, got {value!r}")
        if spec.min_value is not None and num_f < spec.min_value:
            raise ValueError(
                f"flag {flag} must be >= {spec.min_value}, got {num_f}"
            )
        if spec.max_value is not None and num_f > spec.max_value:
            raise ValueError(
                f"flag {flag} must be <= {spec.max_value}, got {num_f}"
            )
        return value

    if spec.kind == "enum":
        if value not in spec.choices:
            allowed = ", ".join(sorted(spec.choices))
            raise ValueError(
                f"flag {flag} must be one of [{allowed}], got {value!r}"
            )
        return value

    if spec.kind == "regex":
        if spec.pattern is None or not spec.pattern.fullmatch(value):
            raise ValueError(
                f"flag {flag} has invalid value: {value!r}"
            )
        return value

    if spec.kind == "header":
        if ":" not in value:
            raise ValueError(
                f"flag {flag} expects 'Name: Value', got {value!r}"
            )
        hname, _ = value.split(":", 1)
        hname = hname.strip()
        if not hname or not re.fullmatch(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+", hname):
            raise ValueError(
                f"flag {flag} has invalid HTTP header name: {hname!r}"
            )
        return value

    if spec.kind == "str":
        if spec.pattern is not None and not spec.pattern.fullmatch(value):
            raise ValueError(
                f"flag {flag} has invalid value: {value!r}"
            )
        if spec.validator is not None:
            err = spec.validator(value)
            if err:
                raise ValueError(f"flag {flag}: {err}")
        return value

    raise ValueError(f"unsupported flag kind {spec.kind!r} for {flag}")


def _emit_value_pair(
    emit: str, value: str, style: FlagStyle, *, emit_eq: bool = False
) -> list[str]:
    # Always use ``-flag=value`` when value begins with ``-`` (or when the
    # spec requests ``emit_eq``) so no CLI parser can misread the value as
    # another flag.
    if emit_eq or value.startswith("-"):
        return [f"{emit}={value}"]
    if style == "go" and value == "":
        return [f"{emit}="]
    return [emit, value]


def parse_allowed_flags(
    options: str | None,
    specs: Mapping[str, FlagSpec],
    *,
    style: FlagStyle = "go",
    rejected_reasons: Mapping[str, str] | None = None,
    tool_name: str = "tool",
) -> ParsedOptions:
    """Parse and strictly validate ``options`` against ``specs``.

    Raises ``ValueError`` with a clear, actionable message on malformed
    quoting, unknown/disallowed flags, positional arguments, duplicate
    non-repeatable flags, missing values, or invalid flag values.
    """
    if not options or not options.strip():
        return ParsedOptions(argv=[])

    if "\x00" in options:
        raise ValueError(f"{tool_name} options must not contain NUL bytes")

    try:
        tokens = shlex.split(options)
    except ValueError as exc:
        raise ValueError(f"malformed {tool_name} options string: {exc}") from exc

    argv: list[str] = []
    values: dict[str, list[str]] = {}
    seen_flags: set[str] = set()

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            raise ValueError(
                f"disallowed '--' separator in {tool_name} options; "
                "pass targets through the dedicated parameter"
            )
        if not tok.startswith("-") or tok == "-":
            raise ValueError(
                f"unexpected positional argument in {tool_name} options: {tok!r}"
            )

        if "=" in tok:
            raw_flag, inline_val = tok.split("=", 1)
            has_inline = True
        else:
            raw_flag, inline_val = tok, None
            has_inline = False

        _check_control_chars(raw_flag, raw_flag, allow_newlines=False)

        key = (
            _normalize_go_key(raw_flag, specs)
            if style == "go"
            else (raw_flag if raw_flag in specs else None)
        )
        if key is None:
            reason = _reject_reason_for(raw_flag, rejected_reasons, style)
            if reason:
                raise ValueError(
                    f"disallowed {tool_name} flag {raw_flag!r}: {reason}"
                )
            allowed = ", ".join(sorted(specs))
            raise ValueError(
                f"disallowed {tool_name} flag {raw_flag!r}. "
                f"Allowed flags: [{allowed}]"
            )

        spec = specs[key]
        emit = spec.canonical or key

        if not spec.repeatable and emit in seen_flags:
            raise ValueError(
                f"duplicate {tool_name} flag {emit!r} is not allowed"
            )
        seen_flags.add(emit)

        if spec.kind == "bool":
            if has_inline:
                if style == "gnu":
                    raise ValueError(
                        f"boolean flag {emit} does not accept an inline value: {tok!r}"
                    )
                low = (inline_val or "").strip().lower()
                if low in _BOOL_TRUE:
                    argv.append(f"{emit}=true")
                    values.setdefault(emit, []).append("true")
                elif low in _BOOL_FALSE:
                    argv.append(f"{emit}=false")
                    values.setdefault(emit, []).append("false")
                else:
                    raise ValueError(
                        f"boolean flag {emit} expects true/false/1/0, got {inline_val!r}"
                    )
            else:
                argv.append(emit)
                values.setdefault(emit, []).append("true")
            i += 1
            continue

        if has_inline:
            raw_val = inline_val if inline_val is not None else ""
            i += 1
        else:
            if i + 1 >= len(tokens):
                raise ValueError(f"flag {emit} requires a value")
            raw_val = tokens[i + 1]
            i += 2

        clean_val = _validate_value(emit, raw_val, spec)
        if spec.validator is not None and spec.kind != "str":
            err = spec.validator(clean_val)
            if err:
                raise ValueError(f"flag {emit}: {err}")
        argv.extend(_emit_value_pair(emit, clean_val, style, emit_eq=spec.emit_eq))
        values.setdefault(emit, []).append(clean_val)

    return ParsedOptions(
        argv=argv,
        values=values,
        flags=frozenset(seen_flags),
    )


__all__ = [
    "FlagKind",
    "FlagSpec",
    "FlagStyle",
    "ParsedOptions",
    "parse_allowed_flags",
]
