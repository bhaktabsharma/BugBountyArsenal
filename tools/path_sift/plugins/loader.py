"""
plugins/loader.py – Automatic plugin discovery and registration.

Scans the plugins/ directory for Python files and loads any class
that inherits from a plugin base class.

Usage:
  loader = PluginLoader()
  loader.discover()
  payloads = loader.get_all_payloads(platform="linux")
"""
import os
import importlib.util
import logging
from typing import Optional

from plugins.base import (
    PayloadPlugin, DetectorPlugin, EncoderPlugin,
    ReporterPlugin, FingerprintPlugin,
)

logger = logging.getLogger(__name__)

PLUGIN_DIR = os.path.dirname(os.path.abspath(__file__))


class PluginLoader:
    """Discovers and manages all installed PathSift plugins."""

    def __init__(self, plugin_dir: Optional[str] = None):
        self.plugin_dir = plugin_dir or PLUGIN_DIR
        self.payload_plugins: list[PayloadPlugin] = []
        self.detector_plugins: list[DetectorPlugin] = []
        self.encoder_plugins: list[EncoderPlugin] = []
        self.reporter_plugins: list[ReporterPlugin] = []
        self.fingerprint_plugins: list[FingerprintPlugin] = []
        self._loaded_files: list[str] = []

    def discover(self) -> int:
        """
        Scan plugin directory for Python files and load plugins.
        Returns number of plugin classes loaded.
        """
        count = 0
        for fname in sorted(os.listdir(self.plugin_dir)):
            if fname.startswith("_") or not fname.endswith(".py"):
                continue
            if fname in ("base.py", "loader.py"):
                continue
            path = os.path.join(self.plugin_dir, fname)
            try:
                count += self._load_file(path)
                self._loaded_files.append(fname)
            except Exception as exc:
                logger.warning(f"Failed to load plugin {fname}: {exc}")
        logger.info(f"Plugins: {count} class(es) from {len(self._loaded_files)} file(s)")
        return count

    def _load_file(self, path: str) -> int:
        """Load a plugin file and register any plugin classes found."""
        spec = importlib.util.spec_from_file_location("_plugin_module", path)
        if not spec or not spec.loader:
            return 0
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        count = 0
        for attr_name in dir(module):
            attr = getattr(module, attr_name)
            if not isinstance(attr, type) or attr_name.startswith("_"):
                continue
            try:
                if issubclass(attr, PayloadPlugin) and attr is not PayloadPlugin:
                    self.payload_plugins.append(attr())
                    count += 1
                elif issubclass(attr, DetectorPlugin) and attr is not DetectorPlugin:
                    self.detector_plugins.append(attr())
                    count += 1
                elif issubclass(attr, EncoderPlugin) and attr is not EncoderPlugin:
                    self.encoder_plugins.append(attr())
                    count += 1
                elif issubclass(attr, ReporterPlugin) and attr is not ReporterPlugin:
                    self.reporter_plugins.append(attr())
                    count += 1
                elif issubclass(attr, FingerprintPlugin) and attr is not FingerprintPlugin:
                    self.fingerprint_plugins.append(attr())
                    count += 1
            except TypeError:
                pass
        return count

    def get_all_payloads(
        self,
        platform: str = "unknown",
        framework: str = "unknown",
        context: Optional[dict] = None,
    ) -> list[str]:
        """Collect payloads from all payload plugins, sorted by priority."""
        all_payloads: list[str] = []
        sorted_plugins = sorted(self.payload_plugins, key=lambda p: p.get_priority())
        for plugin in sorted_plugins:
            try:
                payloads = plugin.get_payloads(platform, framework, context)
                all_payloads.extend(payloads)
                logger.debug(f"Plugin {plugin.name}: {len(payloads)} payloads")
            except Exception as exc:
                logger.warning(f"Payload plugin {plugin.name} failed: {exc}")
        return all_payloads

    def get_encoder_transforms(self) -> dict:
        """Return encoder plugin transforms as a dict (name → function)."""
        transforms = {}
        for plugin in self.encoder_plugins:
            try:
                name = plugin.get_transform_name()
                transforms[name] = plugin.encode
                logger.debug(f"Encoder plugin registered: {name}")
            except Exception as exc:
                logger.warning(f"Encoder plugin {plugin.name} failed: {exc}")
        return transforms

    def get_reporter(self, format_name: str) -> Optional[ReporterPlugin]:
        """Find a reporter plugin by format name."""
        for plugin in self.reporter_plugins:
            if plugin.format_name == format_name:
                return plugin
        return None

    def list_plugins(self) -> dict:
        return {
            "payload": [p.name for p in self.payload_plugins],
            "detector": [p.name for p in self.detector_plugins],
            "encoder": [p.name for p in self.encoder_plugins],
            "reporter": [p.name for p in self.reporter_plugins],
            "fingerprint": [p.name for p in self.fingerprint_plugins],
            "files_loaded": self._loaded_files,
        }


# Singleton instance
_loader: Optional[PluginLoader] = None

def get_plugin_loader(plugin_dir: Optional[str] = None) -> PluginLoader:
    global _loader
    if _loader is None:
        _loader = PluginLoader(plugin_dir)
        _loader.discover()
    return _loader
