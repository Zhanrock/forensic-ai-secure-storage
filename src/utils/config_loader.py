"""
Configuration Loader
=====================
Loads YAML configuration with environment variable substitution.
Provides typed access to each config section.
"""

import os
import re
import logging
from pathlib import Path
from typing import Any, Dict, Optional

import yaml

logger = logging.getLogger(__name__)


class ConfigError(Exception):
    pass


class StorageConfig:
    """
    Central config manager. Resolves ${VAR} env-var references.
    """

    def __init__(self, config_path: str = "configs/storage_config.yaml"):
        self._path = Path(config_path)
        self._data: Dict[str, Any] = {}
        self._load()

    def _load(self) -> None:
        if not self._path.exists():
            raise ConfigError(f"Config not found: {self._path}")
        raw = self._path.read_text(encoding="utf-8")
        resolved = re.sub(
            r"\$\{([^}]+)\}",
            lambda m: os.environ.get(m.group(1), ""),
            raw,
        )
        try:
            self._data = yaml.safe_load(resolved)
        except yaml.YAMLError as e:
            raise ConfigError(f"Invalid YAML: {e}") from e

    def get(self, path: str, default: Any = None) -> Any:
        parts = path.split(".")
        val = self._data
        for p in parts:
            if not isinstance(val, dict):
                return default
            val = val.get(p, default)
            if val is default:
                return default
        return val

    def section(self, name: str) -> Dict[str, Any]:
        return self._data.get(name, {})

    @property
    def postgresql(self) -> Dict:
        return self.section("postgresql")

    @property
    def mongodb(self) -> Dict:
        return self.section("mongodb")

    @property
    def crypto(self) -> Dict:
        return self.section("crypto")

    @property
    def evidence(self) -> Dict:
        return self.section("evidence")


_instance: Optional[StorageConfig] = None


def get_config(path: str = "configs/storage_config.yaml") -> StorageConfig:
    global _instance
    if _instance is None:
        _instance = StorageConfig(path)
    return _instance


def reset_config() -> None:
    """Reset singleton — used in tests."""
    global _instance
    _instance = None
