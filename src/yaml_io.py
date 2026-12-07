"""Zero-dependency YAML serializer & parser for Git-tracked Risk Register files.

Supports the structured YAML subset used in `/risk-register/RISK-*.yaml`:
  - Mappings (including nested mappings)
  - Sequences of scalars and sequences of mappings (e.g., `audit_log`)
  - Quoted & unquoted strings, ints, floats, booleans, and null
  - `#` comment lines
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

_BOOL_TRUE = {"true", "True", "TRUE"}
_BOOL_FALSE = {"false", "False", "FALSE"}
_NULL_VALS = {"null", "Null", "NULL", "~", ""}
_INT_RE = re.compile(r"^-?\d+$")
_FLOAT_RE = re.compile(r"^-?\d+\.\d+$")


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if val in _NULL_VALS:
        return None
    if val in _BOOL_TRUE:
        return True
    if val in _BOOL_FALSE:
        return False
    if val == "[]":
        return []
    if val == "{}":
        return {}
    if (val.startswith('"') and val.endswith('"')) and len(val) >= 2:
        try:
            return json.loads(val)
        except json.JSONDecodeError:
            return val[1:-1]
    if (val.startswith("'") and val.endswith("'")) and len(val) >= 2:
        return val[1:-1].replace("''", "'")
    if _INT_RE.match(val):
        return int(val)
    if _FLOAT_RE.match(val):
        return float(val)
    return val


def _format_scalar(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    text = str(val)
    # Quote strings containing YAML-sensitive characters or ambiguous scalar literals
    needs_quote = (
        text == ""
        or text in _BOOL_TRUE
        or text in _BOOL_FALSE
        or text in _NULL_VALS
        or _INT_RE.match(text) is not None
        or _FLOAT_RE.match(text) is not None
        or any(ch in text for ch in (":", "#", "{", "}", "[", "]", "\n", '"', "'", ","))
        or text.startswith((" ", "-", "?", "@", "`", "*", "&", "!"))
        or text.endswith(" ")
    )
    if needs_quote:
        return json.dumps(text)
    return text


def dump_yaml(data: dict[str, Any], *, header_comment: str | None = None) -> str:
    """Serialize a structured dict to clean, Git-diff-friendly YAML."""
    lines: list[str] = []
    if header_comment:
        for cline in header_comment.splitlines():
            lines.append(f"# {cline}" if cline else "#")

    def _emit(obj: Any, indent: int) -> None:
        pad = " " * indent
        if isinstance(obj, dict):
            for key, value in obj.items():
                if isinstance(value, dict):
                    if not value:
                        lines.append(f"{pad}{key}: {{}}")
                    else:
                        lines.append(f"{pad}{key}:")
                        _emit(value, indent + 2)
                elif isinstance(value, list):
                    if not value:
                        lines.append(f"{pad}{key}: []")
                    else:
                        lines.append(f"{pad}{key}:")
                        _emit(value, indent + 2)
                else:
                    lines.append(f"{pad}{key}: {_format_scalar(value)}")
        elif isinstance(obj, list):
            for item in obj:
                if isinstance(item, dict):
                    if not item:
                        lines.append(f"{pad}- {{}}")
                        continue
                    items_list = list(item.items())
                    first_k, first_v = items_list[0]
                    if isinstance(first_v, (dict, list)) and first_v:
                        lines.append(f"{pad}- {first_k}:")
                        _emit(first_v, indent + 4)
                    else:
                        lines.append(f"{pad}- {first_k}: {_format_scalar(first_v)}")
                    for k, v in items_list[1:]:
                        if isinstance(v, (dict, list)) and v:
                            lines.append(f"{pad}  {k}:")
                            _emit(v, indent + 4)
                        else:
                            lines.append(f"{pad}  {k}: {_format_scalar(v)}")
                else:
                    lines.append(f"{pad}- {_format_scalar(item)}")

    _emit(data, 0)
    return "\n".join(lines) + "\n"


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _split_key_value(text: str) -> tuple[str, str]:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                return text[:idx].strip(), text[idx + 1 :].strip()
    raise ValueError(f"Expected 'key: value' mapping entry, got: {text!r}")


def load_yaml(text: str) -> dict[str, Any]:
    """Parse structured YAML text into a Python dictionary."""
    raw_lines: list[tuple[int, str]] = []
    for line in text.splitlines():
        cleaned = _strip_comment(line)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        raw_lines.append((indent, cleaned.lstrip(" ")))

    if not raw_lines:
        return {}

    def _parse_block(start_idx: int, min_indent: int) -> tuple[Any, int]:
        if start_idx >= len(raw_lines):
            return {}, start_idx
        first_indent, first_content = raw_lines[start_idx]
        if first_content.startswith("- ") or first_content == "-":
            return _parse_list(start_idx, first_indent)
        return _parse_dict(start_idx, first_indent)

    def _parse_dict(idx: int, base_indent: int) -> tuple[dict[str, Any], int]:
        result: dict[str, Any] = {}
        while idx < len(raw_lines):
            indent, content = raw_lines[idx]
            if indent < base_indent:
                break
            if indent > base_indent or content.startswith("- "):
                break
            key, val_part = _split_key_value(content)
            idx += 1
            if val_part == "":
                if idx < len(raw_lines) and raw_lines[idx][0] > base_indent:
                    nested, idx = _parse_block(idx, raw_lines[idx][0])
                    result[key] = nested
                else:
                    result[key] = None
            else:
                result[key] = _parse_scalar(val_part)
        return result, idx

    def _parse_list(idx: int, base_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while idx < len(raw_lines):
            indent, content = raw_lines[idx]
            if indent < base_indent:
                break
            if indent != base_indent or not (content.startswith("- ") or content == "-"):
                break
            after_dash = content[2:].strip() if content.startswith("- ") else ""
            idx += 1

            if after_dash == "":
                if idx < len(raw_lines) and raw_lines[idx][0] > base_indent:
                    nested, idx = _parse_block(idx, raw_lines[idx][0])
                    items.append(nested)
                else:
                    items.append(None)
                continue

            # Check if list item is an inline mapping (`- key: val`)
            is_mapping_item = False
            if not (after_dash.startswith('"') or after_dash.startswith("'")):
                try:
                    k0, v0 = _split_key_value(after_dash)
                    is_mapping_item = bool(k0)
                except ValueError:
                    is_mapping_item = False

            if is_mapping_item:
                item_dict: dict[str, Any] = {}
                if v0 == "":
                    if idx < len(raw_lines) and raw_lines[idx][0] > base_indent + 2:
                        nested_val, idx = _parse_block(idx, raw_lines[idx][0])
                        item_dict[k0] = nested_val
                    else:
                        item_dict[k0] = None
                else:
                    item_dict[k0] = _parse_scalar(v0)

                if idx < len(raw_lines) and raw_lines[idx][0] > base_indent:
                    sub_indent = raw_lines[idx][0]
                    extra, idx = _parse_dict(idx, sub_indent)
                    item_dict.update(extra)
                items.append(item_dict)
            else:
                items.append(_parse_scalar(after_dash))
        return items, idx

    parsed, _ = _parse_block(0, raw_lines[0][0])
    if not isinstance(parsed, dict):
        raise ValueError("Top-level Risk Register YAML document must be a mapping.")
    return parsed


def load_yaml_file(path: str | Path) -> dict[str, Any]:
    return load_yaml(Path(path).read_text(encoding="utf-8"))


def save_yaml_file(
    path: str | Path, data: dict[str, Any], *, header_comment: str | None = None
) -> Path:
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(dump_yaml(data, header_comment=header_comment), encoding="utf-8")
    return dest
