"""Parameter introspection helpers for @framework_tool discovery.

Extracts per-parameter descriptions and type annotations from function
docstrings and signatures so the tool manifest's parameter schema is useful
to the secretary model instead of being generic placeholders like
``"description": "Parameter module_path"``.
"""

import ast
import collections.abc as _cabc
import inspect
import logging
import re
import types
import typing as _typing
from collections.abc import Callable
from typing import Any

logger = logging.getLogger(__name__)

_UNRESOLVED = object()

_UNION_ORIGINS: tuple[Any, ...] = (
    (_typing.Union, types.UnionType)
    if hasattr(types, "UnionType")
    else (_typing.Union,)
)

_SAFE_BUILTINS: dict[str, Any] = {
    "int": int,
    "float": float,
    "bool": bool,
    "str": str,
    "bytes": bytes,
    "list": list,
    "dict": dict,
    "tuple": tuple,
    "set": set,
    "frozenset": frozenset,
    "object": object,
    "None": type(None),
}

_SAFE_TYPING: dict[str, Any] = {
    name: getattr(_typing, name)
    for name in (
        "Any",
        "Annotated",
        "Callable",
        "Dict",
        "Final",
        "FrozenSet",
        "Iterable",
        "List",
        "Literal",
        "Mapping",
        "MutableMapping",
        "MutableSequence",
        "Optional",
        "Sequence",
        "Set",
        "Tuple",
        "Union",
    )
    if hasattr(_typing, name)
}

_SAFE_CABC: dict[str, Any] = {
    name: getattr(_cabc, name)
    for name in (
        "Callable",
        "Iterable",
        "Mapping",
        "MutableMapping",
        "MutableSequence",
        "Sequence",
    )
    if hasattr(_cabc, name)
}

_SAFE_NAMES: dict[str, Any] = {**_SAFE_BUILTINS, **_SAFE_TYPING}

_SUBSCRIPTABLE: tuple[Any, ...] = (
    list,
    dict,
    tuple,
    set,
    frozenset,
    *_SAFE_TYPING.values(),
    *_SAFE_CABC.values(),
)


def _eval_type_node(node: ast.AST) -> Any:
    """Safely evaluate a type-annotation AST node without calling eval()."""
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (str, int, float, bool, bytes)) or node.value is None or node.value is Ellipsis:
            return node.value
        raise ValueError(f"Unsupported constant in annotation: {node.value!r}")
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        val = _eval_type_node(node.operand)
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            return -val if isinstance(node.op, ast.USub) else +val
        raise ValueError(f"Unsupported unary operand in annotation: {val!r}")
    if isinstance(node, ast.Name):
        if node.id in _SAFE_NAMES:
            return _SAFE_NAMES[node.id]
        raise ValueError(f"Unknown type name in annotation: {node.id!r}")
    if isinstance(node, ast.Attribute):
        if (
            isinstance(node.value, ast.Name)
            and node.value.id in ("typing", "_typing", "t")
            and node.attr in _SAFE_TYPING
        ):
            return _SAFE_TYPING[node.attr]
        if (
            isinstance(node.value, ast.Attribute)
            and isinstance(node.value.value, ast.Name)
            and node.value.value.id == "collections"
            and node.value.attr == "abc"
            and node.attr in _SAFE_CABC
        ):
            return _SAFE_CABC[node.attr]
        raise ValueError(f"Unsupported attribute in annotation: {ast.dump(node)}")
    if isinstance(node, ast.Tuple):
        return tuple(_eval_type_node(elt) for elt in node.elts)
    if isinstance(node, ast.List):
        return [_eval_type_node(elt) for elt in node.elts]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        left = _eval_type_node(node.left)
        right = _eval_type_node(node.right)
        return _typing.Union[left, right]
    if isinstance(node, ast.Subscript):
        base = _eval_type_node(node.value)
        if not any(base is allowed for allowed in _SUBSCRIPTABLE):
            raise ValueError(f"Disallowed subscript target in annotation: {base!r}")
        arg = _eval_type_node(node.slice)
        return base[arg]
    raise ValueError(f"Unsupported AST node in annotation: {type(node).__name__}")


def _resolve_annotation(annotation: Any) -> Any:
    """Resolve PEP 563 string annotations via a restricted AST evaluator."""
    if not isinstance(annotation, str):
        return annotation
    try:
        tree = ast.parse(annotation.strip(), mode="eval")
        return _eval_type_node(tree.body)
    except (SyntaxError, ValueError, TypeError, KeyError):
        logger.debug("failed to resolve annotation %r", annotation, exc_info=True)
        return _UNRESOLVED


def parse_param_docs(func: Callable) -> dict[str, str]:
    """Parse per-parameter descriptions from a function's docstring.

    Supports Google-style (``Args:``) and NumPy-style (``Parameters``
    section) docstrings.  Returns a dict mapping parameter name to its
    description string.  Falls back to an empty dict when the docstring
    has no structured parameter docs.
    """
    doc = inspect.getdoc(func)
    if not doc:
        return {}

    result: dict[str, str] = {}

    # Google-style: "Args:\n    name: description\n    name2: desc2"
    google_match = re.search(
        r"(?:Args|Arguments|Parameters)\s*:\s*\n((?:[ \t]+.+\n?)+)", doc
    )
    if google_match:
        block = google_match.group(1)
        # A parameter entry is a "name: desc" header line; any subsequent
        # indented line that is NOT a new "name: desc" header is a continuation
        # of the previous parameter's description (e.g. the multi-line
        # '(e.g. "--batch --forms --risk=3")' example under `options`).
        # Without this, continuation lines were silently dropped and the
        # manifest lost critical usage hints -- which is why the secretary
        # never learned to pass `--batch` to sqlmap and the scan blocked on
        # an interactive prompt until the turn timeout fired.
        current_name = None
        for line in block.splitlines():
            m = re.match(r"\s*(\w+)\s*(?:\([^)]*\))?\s*:\s*(.+)", line)
            if m:
                # New parameter header.
                current_name = m.group(1)
                result[current_name] = m.group(2).strip()
            elif current_name and line.strip():
                # Continuation of the previous parameter's description.
                result[current_name] = (result[current_name] + " " + line.strip()).strip()
        if result:
            return result

    # NumPy-style: "Parameters\n----------\nname : type\n    description"
    numpy_match = re.search(
        r"^Parameters[ \t]*\n[ \t]*-+[ \t]*\n(.*?)(?=\n[ \t]*[A-Z][a-z]+[ \t]*\n|\n[ \t]*-+|\Z)",
        doc,
        re.MULTILINE | re.DOTALL
    )
    if numpy_match:
        block = numpy_match.group(1)
        current_name = None
        current_desc = ""
        for line in block.splitlines():
            # Parameter header: "name : type" or just "name"
            header = re.match(r"\s*(\w+)\s*(?::\s*\S+)?\s*$", line)
            if header:
                if current_name and current_desc:
                    result[current_name] = current_desc.strip()
                current_name = header.group(1)
                current_desc = ""
            elif line.startswith("    ") and current_name:
                current_desc += " " + line.strip()
        if current_name and current_desc:
            result[current_name] = current_desc.strip()
        if result:
            return result

    return result


def annotation_to_schema_type(annotation: Any) -> str:
    """Map a Python type annotation to a JSON Schema type string.

    Falls back to "string" for untyped parameters (no annotation or
    ``inspect.Parameter.empty``), which is the safe default since most
    tool arguments are strings.

    Handles:
      - Bare types (int, str, bool, dict, list, ...)
      - typing module generics (Dict[str, Any], List[int], Tuple[...])
      - Optional[X] / Union[X, None] -> recurse on the non-None arm
      - str | None PEP-604 unions -> same recursion
      - Literal["a","b"] -> "string" (enum constraints come from
        :func:`annotation_to_schema_extras`, which the registry merges
        into the property dict alongside the type).
      - String annotations (PEP 563 ``from __future__ import annotations``):
        resolved via a restricted AST evaluator (never ``eval()``).
        Without this, every tool in a ``from __future__ import annotations``
        module would render as ``"string"`` in the manifest.
    """
    if annotation is inspect.Parameter.empty:
        return "string"

    annotation = _resolve_annotation(annotation)
    if annotation is _UNRESOLVED:
        return "string"

    origin = _typing.get_origin(annotation)
    args = _typing.get_args(annotation)

    # typing.Literal — return "string" and let annotation_to_schema_extras
    # add the enum constraint.
    if origin is _typing.Literal:
        return "string"

    # typing.Optional[X] and PEP-604 X | None both surface as Union/UnionType.
    if origin in _UNION_ORIGINS and args:
        non_none = [a for a in args if a is not type(None)]
        if non_none and len(non_none) < len(args):
            # Strip the None and recurse on the remaining arm.
            return annotation_to_schema_type(non_none[0])
        return "string"

    # typing.Dict[str, int], typing.List[int], etc. — the origin is
    # the bare builtin (dict/list/tuple); look that up in the type_map.
    if origin is not None:
        if origin in _TYPE_MAP:
            return _TYPE_MAP[origin]
        return "string"

    return _TYPE_MAP.get(annotation, "string")


def annotation_to_schema_extras(annotation: Any) -> dict[str, Any]:
    """Return extra JSON Schema constraints an annotation implies, beyond
    its top-level ``type``.

    Currently produces ``{"enum": [...]}`` for ``Literal[...]`` annotations
    (including PEP 563 string annotations, ``Optional[Literal[...]]``, and
    ``Literal[...] | None``), which is the only annotation-derived constraint
    we need beyond the primitive type. Returns an empty dict for everything else.
    """
    if annotation is inspect.Parameter.empty:
        return {}
    annotation = _resolve_annotation(annotation)
    if annotation is _UNRESOLVED:
        return {}
    origin = _typing.get_origin(annotation)
    args = _typing.get_args(annotation)
    if origin in _UNION_ORIGINS and args:
        non_none = [a for a in args if a is not type(None)]
        if len(non_none) == 1:
            return annotation_to_schema_extras(non_none[0])
        return {}
    if origin is _typing.Literal and args:
        # Literal values can be strings, ints, bools, None; JSON-encode them
        # as their literal Python repr so the manifest round-trips cleanly.
        enum = [v for v in args if v is not None]
        if enum:
            return {"enum": enum}
    return {}


_TYPE_MAP = {
    int: "integer",
    float: "number",
    bool: "boolean",
    str: "string",
    list: "array",
    dict: "object",
    tuple: "array",
    _cabc.Sequence: "array",
    _cabc.MutableSequence: "array",
    _cabc.Iterable: "array",
    _cabc.Mapping: "object",
    _cabc.MutableMapping: "object",
}
