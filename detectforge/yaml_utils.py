"""YAML helpers with a small stdlib fallback for common Sigma documents."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

try:  # pragma: no cover - covered naturally when PyYAML is installed.
    import yaml as _pyyaml
except ModuleNotFoundError:  # pragma: no cover - fallback is tested instead.
    _pyyaml = None


class YamlError(ValueError):
    """Raised when YAML cannot be parsed or emitted."""


def safe_load(text: str) -> Any:
    """Load YAML text using PyYAML when available, otherwise a Sigma-focused parser."""

    if _pyyaml is not None:
        return _pyyaml.safe_load(text)

    lines = list(_logical_lines(text))
    if not lines:
        return None
    value, index = _parse_block(lines, 0, lines[0][0])
    if index != len(lines):
        raise YamlError(f"Unexpected YAML content near line {index + 1}")
    return value


def safe_dump(value: Any) -> str:
    """Serialize a Python value to YAML."""

    if _pyyaml is not None:
        return _pyyaml.safe_dump(value, sort_keys=False, allow_unicode=False)

    return "\n".join(_dump_value(value, 0)) + "\n"


def _logical_lines(text: str) -> Iterator[tuple[int, str]]:
    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        yield indent, raw_line.strip()


def _parse_block(lines: list[tuple[int, str]], index: int, indent: int) -> tuple[Any, int]:
    if index >= len(lines):
        return {}, index
    if lines[index][0] < indent:
        return {}, index
    if lines[index][1].startswith("- "):
        return _parse_list(lines, index, indent)
    return _parse_dict(lines, index, indent)


def _parse_list(lines: list[tuple[int, str]], index: int, indent: int) -> tuple[list[Any], int]:
    result: list[Any] = []
    while index < len(lines):
        line_indent, content = lines[index]
        if line_indent != indent or not content.startswith("- "):
            break
        item_text = content[2:].strip()
        if not item_text:
            child_indent = _next_indent(lines, index + 1, indent)
            item, index = _parse_block(lines, index + 1, child_indent)
            result.append(item)
            continue
        if ":" in item_text and not _is_quoted(item_text):
            key, value = _split_key_value(item_text)
            item: dict[str, Any] = {key: _parse_scalar(value) if value else {}}
            index += 1
            if index < len(lines) and lines[index][0] > indent:
                nested, index = _parse_dict(lines, index, lines[index][0])
                item.update(nested)
            result.append(item)
            continue
        result.append(_parse_scalar(item_text))
        index += 1
    return result, index


def _parse_dict(lines: list[tuple[int, str]], index: int, indent: int) -> tuple[dict[str, Any], int]:
    result: dict[str, Any] = {}
    while index < len(lines):
        line_indent, content = lines[index]
        if line_indent < indent:
            break
        if line_indent > indent:
            raise YamlError(f"Unexpected indentation near: {content}")
        if content.startswith("- "):
            break
        key, value = _split_key_value(content)
        index += 1
        if value:
            result[key] = _parse_scalar(value)
            continue
        if index >= len(lines) or lines[index][0] <= indent:
            result[key] = {}
            continue
        child_indent = lines[index][0]
        child, index = _parse_block(lines, index, child_indent)
        result[key] = child
    return result, index


def _next_indent(lines: list[tuple[int, str]], index: int, current_indent: int) -> int:
    if index >= len(lines):
        return current_indent + 2
    return lines[index][0]


def _split_key_value(content: str) -> tuple[str, str]:
    if ":" not in content:
        raise YamlError(f"Expected key/value pair near: {content}")
    key, value = content.split(":", 1)
    return key.strip(), value.strip()


def _parse_scalar(value: str) -> Any:
    if value in {"null", "Null", "NULL", "~"}:
        return None
    if value in {"true", "True", "TRUE"}:
        return True
    if value in {"false", "False", "FALSE"}:
        return False
    if _is_quoted(value):
        return value[1:-1]
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part.strip()) for part in inner.split(",")]
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        return value


def _is_quoted(value: str) -> bool:
    return len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}


def _dump_value(value: Any, indent: int) -> list[str]:
    prefix = " " * indent
    if isinstance(value, dict):
        lines: list[str] = []
        for key, item in value.items():
            if _is_scalar(item):
                lines.append(f"{prefix}{key}: {_format_scalar(item)}")
            else:
                lines.append(f"{prefix}{key}:")
                lines.extend(_dump_value(item, indent + 2))
        return lines
    if isinstance(value, list):
        lines = []
        for item in value:
            if _is_scalar(item):
                lines.append(f"{prefix}- {_format_scalar(item)}")
            else:
                lines.append(f"{prefix}-")
                lines.extend(_dump_value(item, indent + 2))
        return lines
    return [f"{prefix}{_format_scalar(value)}"]


def _is_scalar(value: Any) -> bool:
    return not isinstance(value, dict | list)


def _format_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return str(value)
    text = str(value)
    if not text or text.strip() != text or any(char in text for char in [":", "#", "[", "]", "{", "}"]):
        return repr(text)
    return text
