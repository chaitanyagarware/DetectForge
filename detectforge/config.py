"""Configuration loading for DetectForge."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from detectforge.yaml_utils import safe_load


@dataclass(frozen=True, slots=True)
class DetectForgeConfig:
    """Runtime configuration resolved from environment variables and config files."""

    default_provider: str = "openai"
    default_model: str | None = None
    output_dir: Path = Path("output")
    openai_api_key: str | None = None
    anthropic_api_key: str | None = None
    ollama_url: str = "http://localhost:11434"
    nvd_api_key: str | None = None
    misp_url: str | None = None
    misp_api_key: str | None = None


def load_config(path: str | Path | None = None) -> DetectForgeConfig:
    """Load DetectForge configuration with environment variables taking precedence."""

    config_path = Path(path).expanduser() if path else Path("~/.detectforge/config.yaml").expanduser()
    file_config = _read_config_file(config_path)

    return DetectForgeConfig(
        default_provider=_get("DETECTFORGE_DEFAULT_PROVIDER", file_config, "default_provider", "openai"),
        default_model=_get("DETECTFORGE_DEFAULT_MODEL", file_config, "default_model", None),
        output_dir=Path(_get("DETECTFORGE_OUTPUT_DIR", file_config, "output_dir", "output")),
        openai_api_key=_get("OPENAI_API_KEY", file_config, "openai_api_key", None),
        anthropic_api_key=_get("ANTHROPIC_API_KEY", file_config, "anthropic_api_key", None),
        ollama_url=_get(
            "DETECTFORGE_OLLAMA_URL",
            file_config,
            "ollama_url",
            "http://localhost:11434",
        ),
        nvd_api_key=_get("NVD_API_KEY", file_config, "nvd_api_key", None),
        misp_url=_get("MISP_URL", file_config, "misp_url", None),
        misp_api_key=_get("MISP_API_KEY", file_config, "misp_api_key", None),
    )


def _read_config_file(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    data = safe_load(path.read_text(encoding="utf-8"))
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"Config file must contain a mapping: {path}")
    return data


def _get(env_name: str, file_config: dict[str, Any], key: str, default: Any) -> Any:
    value = os.getenv(env_name)
    if value not in {None, ""}:
        return value
    return file_config.get(key, default)
