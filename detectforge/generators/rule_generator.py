"""AI Sigma rule generation orchestration."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass

from detectforge.config import DetectForgeConfig, load_config
from detectforge.generators.prompts.sigma_generation import SYSTEM_PROMPT, build_user_prompt
from detectforge.generators.providers.anthropic_provider import AnthropicProvider
from detectforge.generators.providers.base import BaseProvider, ProviderError
from detectforge.generators.providers.ollama_provider import OllamaProvider
from detectforge.generators.providers.openai_provider import OpenAIProvider
from detectforge.models import DetectionRule, ThreatIntelContext
from detectforge.yaml_utils import safe_dump

LOGGER = logging.getLogger(__name__)


class RuleGenerationError(RuntimeError):
    """Raised when generated Sigma content is invalid."""


@dataclass(slots=True)
class RuleGenerator:
    """Generate and validate Sigma rules from normalized threat intelligence."""

    provider: str | BaseProvider | None = None
    model: str | None = None
    config: DetectForgeConfig | None = None

    async def generate(self, context: ThreatIntelContext) -> DetectionRule:
        """Generate a Sigma detection rule for the provided context."""

        provider = self._provider()
        user_prompt = build_user_prompt(context)
        LOGGER.debug("Generating Sigma rule for %s using %s", context.title, provider.__class__.__name__)
        try:
            response = await provider.generate_text(SYSTEM_PROMPT, user_prompt)
        except ProviderError:
            raise
        except Exception as exc:  # noqa: BLE001 - provider SDKs can raise broad exceptions.
            raise RuleGenerationError(f"Rule generation failed: {exc}") from exc

        sigma_yaml = clean_sigma_yaml(response)
        try:
            rule = DetectionRule.from_sigma_yaml(sigma_yaml)
        except ValueError as exc:
            raise RuleGenerationError(f"Generated content is not valid Sigma YAML: {exc}") from exc
        return _ensure_context_tags(rule, context)

    def _provider(self) -> BaseProvider:
        if isinstance(self.provider, BaseProvider):
            return self.provider

        config = self.config or load_config()
        provider_name = (self.provider or config.default_provider).lower()
        model = self.model or config.default_model
        if provider_name == "openai":
            return OpenAIProvider(model=model or "gpt-4o", api_key=config.openai_api_key)
        if provider_name == "anthropic":
            return AnthropicProvider(model=model or "claude-sonnet-4-6", api_key=config.anthropic_api_key)
        if provider_name == "ollama":
            return OllamaProvider(model=model or "llama3", base_url=config.ollama_url)
        raise RuleGenerationError(f"Unsupported provider: {provider_name}")


def clean_sigma_yaml(response: str) -> str:
    """Remove markdown fences and surrounding prose from a provider response."""

    text = response.strip()
    fence_match = re.search(r"```(?:yaml|yml)?\s*(.*?)```", text, flags=re.IGNORECASE | re.DOTALL)
    if fence_match:
        text = fence_match.group(1).strip()
    return text


def deterministic_sigma(context: ThreatIntelContext) -> DetectionRule:
    """Create a deterministic Sigma rule for dry runs and local smoke tests."""

    command_terms = _terms_for_context(context)
    rule_data: dict[str, object] = {
        "title": f"{context.title} Detection",
        "status": "experimental",
        "description": context.description,
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": {
            "selection": {"CommandLine|contains": command_terms},
            "condition": "selection",
        },
        "falsepositives": ["Administrative scripts and legitimate security tooling"],
        "level": context.normalized_severity(),
    }
    if context.ttp_ids:
        rule_data["tags"] = [f"attack.{context.ttp_ids[0].lower()}"]
    sigma_yaml = safe_dump(rule_data)
    return DetectionRule.from_sigma_yaml(sigma_yaml)


def _ensure_context_tags(rule: DetectionRule, context: ThreatIntelContext) -> DetectionRule:
    existing = {tag.lower() for tag in rule.tags}
    for ttp_id in context.ttp_ids:
        tag = f"attack.{ttp_id.lower()}"
        if tag not in existing:
            rule.tags.append(tag)
    if not rule.raw_yaml:
        rule.raw_yaml = rule.to_sigma_yaml()
    return rule


def _terms_for_context(context: ThreatIntelContext) -> list[str]:
    lowered = " ".join([context.title, context.description, *context.log_sources]).lower()
    if "powershell" in lowered or "t1059.001" in " ".join(context.ttp_ids).lower():
        return ["-EncodedCommand", "FromBase64String", "IEX", "DownloadString"]
    if "credential" in lowered or "lsass" in lowered:
        return ["lsass", "sekurlsa", "procdump", "comsvcs.dll"]
    if "network" in lowered:
        return ["curl", "wget", "bitsadmin", "certutil"]
    return [context.title, *context.ttp_ids, *context.cve_ids]
