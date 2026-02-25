"""
Tests for plugin system.
"""

import pytest
import asyncio
from pathlib import Path
import tempfile
import sys

from bbos.core.plugin import (
    BasePlugin, PluginRegistry, PluginCapabilities,
    PluginCategory, ScanContext, plugin
)
from bbos.core.models import Target, Vulnerability, Evidence, url, TargetType


class TestPluginInterface:
    """Verify BasePlugin contract."""
    
    def test_abstract_methods_required(self):
        """Cannot instantiate without implementing abstract methods."""
        class Incomplete(BasePlugin):
            name = "incomplete"
        
        with pytest.raises(TypeError):
            Incomplete()
    
    def test_concrete_plugin_instantiates(self):
        """Complete implementation works."""
        class Concrete(BasePlugin):
            name = "concrete"
            categories = [PluginCategory.SCANNER]
            target_types = [TargetType.URL]
            
            def _define_capabilities(self):
                return PluginCapabilities()
            
            async def can_scan(self, target):
                return True
            
            async def scan(self, context):
                yield Vulnerability(name="Test", plugin=self.name)
            
            async def generate_poc(self, vuln, persona):
                return "curl http://test"
            
            async def explain(self, vuln, level, context=None):
                return "Explanation"
        
        p = Concrete()
        assert p.name == "concrete"
        assert PluginCategory.SCANNER in p.categories


class TestPluginRegistry:
    """Verify plugin discovery and management."""
    
    def test_register_valid_plugin(self):
        registry = PluginRegistry()
        
        class TestScanner(BasePlugin):
            name = "test_scanner"
            categories = [PluginCategory.SCANNER]
            target_types = [TargetType.URL]
            
            def _define_capabilities(self):
                return PluginCapabilities()
            
            async def can_scan(self, target):
                return target.type == TargetType.URL
            
            async def scan(self, context):
                if await self.can_scan(context.target):
                    yield Vulnerability(
                        name="Test Finding",
                        plugin=self.name,
                        target=context.target
                    )
            
            async def generate_poc(self, vuln, persona):
                return f"curl {vuln.target.normalized}"
            
            async def explain(self, vuln, level, context=None):
                return f"Found vulnerability at {level} level"
        
        registry.register(TestScanner)
        assert "test_scanner" in registry._plugins
        assert TestScanner in registry._plugins.values()
    
    def test_register_non_plugin_fails(self):
        registry = PluginRegistry()
        
        class NotAPlugin:
            pass
        
        with pytest.raises(TypeError):
            registry.register(NotAPlugin)
    
    def test_get_plugin_creates_instance(self):
        registry = PluginRegistry()
        
        class SingletonPlugin(BasePlugin):
            name = "singleton"
            categories = [PluginCategory.SCANNER]
            target_types = [TargetType.URL]
            
            def _define_capabilities(self):
                return PluginCapabilities()
            
            async def can_scan(self, target):
                return True
            
            async def scan(self, context):
                yield Vulnerability(name="X", plugin=self.name)
            
            async def generate_poc(self, vuln, persona):
                return "poc"
            
            async def explain(self, vuln, level, context=None):
                return "explanation"
        
        registry.register(SingletonPlugin)
        
        p1 = registry.get_plugin("singleton")
        p2 = registry.get_plugin("singleton")
        
        assert p1 is p2  # Same instance
        assert isinstance(p1, SingletonPlugin)
    
    def test_get_for_target_filters_by_type(self):
        registry = PluginRegistry()
        
        class WebScanner(BasePlugin):
            name = "web_scanner"
            categories = [PluginCategory.SCANNER]
            target_types = [TargetType.URL]
            
            def _define_capabilities(self):
                return PluginCapabilities()
            
            async def can_scan(self, target):
                return True
            
            async def scan(self, context):
                yield Vulnerability(name="Web", plugin=self.name)
            
            async def generate_poc(self, vuln, persona):
                return "web-poc"
            
            async def explain(self, vuln, level, context=None):
                return "web-explanation"
        
        class MobileScanner(BasePlugin):
            name = "mobile_scanner"
            categories = [PluginCategory.SCANNER]
            target_types = [TargetType.MOBILE_APK]
            
            def _define_capabilities(self):
                return PluginCapabilities()
            
            async def can_scan(self, target):
                return True
            
            async def scan(self, context):
                yield Vulnerability(name="Mobile", plugin=self.name)
            
            async def generate_poc(self, vuln, persona):
                return "mobile-poc"
            
            async def explain(self, vuln, level, context=None):
                return "mobile-explanation"
        
        registry.register(WebScanner)
        registry.register(MobileScanner)
        
        web_plugins = registry.get_for_target(url("https://test.com"))
        assert len(web_plugins) == 1
        assert web_plugins[0].name == "web_scanner"
        
        apk_plugins = registry.get_for_target(
            Target(raw="/tmp/test.apk", type=TargetType.MOBILE_APK)
        )
        assert len(apk_plugins) == 1
        assert apk_plugins[0].name == "mobile_scanner"
    
    def test_list_plugins_metadata(self):
        registry = PluginRegistry()
        
        class MetaPlugin(BasePlugin):
            name = "meta_plugin"
            version = "2.0.0"
            author = "Test Author"
            description = "Test description"
            categories = [PluginCategory.RECON, PluginCategory.SCANNER]
            target_types = [TargetType.URL, TargetType.DOMAIN]
            
            def _define_capabilities(self):
                return PluginCapabilities()
            
            async def can_scan(self, target):
                return True
            
            async def scan(self, context):
                yield Vulnerability(name="Meta", plugin=self.name)
            
            async def generate_poc(self, vuln, persona):
                return "meta-poc"
            
            async def explain(self, vuln, level, context=None):
                return "meta-explanation"
        
        registry.register(MetaPlugin)
        
        info = registry.list_plugins()
        assert "meta_plugin" in info
        assert info["meta_plugin"]["version"] == "2.0.0"
        assert info["meta_plugin"]["author"] == "Test Author"
        assert "RECON" in info["meta_plugin"]["categories"]
        assert "SCANNER" in info["meta_plugin"]["categories"]
        assert "URL" in info["meta_plugin"]["target_types"]


class TestPluginDecorator:
    """Verify @plugin decorator."""
    
    def test_decorator_sets_metadata(self):
        @plugin(
            name="decorated_scanner",
            version="1.5.0",
            categories=[PluginCategory.SCANNER],
            target_types=[TargetType.URL]
        )
        class DecoratedPlugin(BasePlugin):
            def _define_capabilities(self):
                return PluginCapabilities()
            
            async def can_scan(self, target):
                return True
            
            async def scan(self, context):
                yield Vulnerability(name="Decorated", plugin=self.name)
            
            async def generate_poc(self, vuln, persona):
                return "decorated-poc"
            
            async def explain(self, vuln, level, context=None):
                return "decorated-explanation"
        
        assert DecoratedPlugin.name == "decorated_scanner"
        assert DecoratedPlugin.version == "1.5.0"
        assert PluginCategory.SCANNER in DecoratedPlugin.categories
        assert TargetType.URL in DecoratedPlugin.target_types


class TestAsyncScanning:
    """Verify async scan execution."""
    
    @pytest.mark.asyncio
    async def test_scan_yields_vulnerabilities(self):
        class YieldingPlugin(BasePlugin):
            name = "yielder"
            categories = [PluginCategory.SCANNER]
            target_types = [TargetType.URL]
            
            def _define_capabilities(self):
                return PluginCapabilities()
            
            async def can_scan(self, target):
                return True
            
            async def scan(self, context):
                for i in range(3):
                    yield Vulnerability(
                        name=f"Vuln-{i}",
                        plugin=self.name,
                        target=context.target
                    )
            
            async def generate_poc(self, vuln, persona):
                return f"poc-for-{vuln.name}"
            
            async def explain(self, vuln, level, context=None):
                return f"explanation-for-{vuln.name}"
        
        registry = PluginRegistry()
        registry.register(YieldingPlugin)
        
        target = url("https://test.com")
        findings = []
        
        async for vuln in registry.scan_with_all(target):
            findings.append(vuln)
        
        assert len(findings) == 3
        assert all(v.plugin == "yielder" for v in findings)
