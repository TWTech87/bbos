"""
Plugin system for Bug Bounty OS.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import AsyncIterator, Dict, List, Optional, Callable, Any, Set
from enum import Enum, auto
import asyncio
import importlib
import inspect
from pathlib import Path

from bbos.core.models import Target, Vulnerability, Evidence, TargetType


class PluginCategory(Enum):
    RECON = auto()
    SCANNER = auto()
    EXPLOIT = auto()
    REPORTER = auto()
    AI = auto()


@dataclass
class PluginCapabilities:
    supports_parallel: bool = True
    max_concurrency: int = 5
    is_async: bool = True
    can_mutate_state: bool = False
    requires_auth: bool = False
    produces_network_traffic: bool = True
    is_destructive: bool = False
    supported_categories: Set[PluginCategory] = field(default_factory=set)
    produces_evidence_types: List[str] = field(default_factory=list)
    cpu_intensive: bool = False
    memory_intensive: bool = False
    disk_intensive: bool = False
    network_intensive: bool = True


@dataclass
class ScanContext:
    target: Target
    config: Dict[str, Any] = field(default_factory=dict)
    scope_rules: List[Dict] = field(default_factory=list)
    rate_limiter: Optional[Any] = None
    callbacks: Dict[str, Callable] = field(default_factory=dict)
    start_time: Optional[Any] = None
    items_scanned: int = 0
    items_found: int = 0


class BasePlugin(ABC):
    name: str = "base_plugin"
    version: str = "1.0.0"
    author: str = ""
    description: str = ""
    website: str = ""
    categories: List[PluginCategory] = field(default_factory=list)
    target_types: List[TargetType] = field(default_factory=list)
    
    def __init__(self, config: Optional[Dict] = None):
        self.config = config or {}
        self._capabilities = self._define_capabilities()
        self._state: Dict[str, Any] = {}
        self._setup()
    
    def _define_capabilities(self) -> PluginCapabilities:
        return PluginCapabilities()
    
    def _setup(self):
        pass
    
    @property
    def capabilities(self) -> PluginCapabilities:
        return self._capabilities
    
    @abstractmethod
    async def can_scan(self, target: Target) -> bool:
        pass
    
    @abstractmethod
    async def scan(self, context: ScanContext) -> AsyncIterator[Vulnerability]:
        pass
    
    @abstractmethod
    async def generate_poc(self, vuln: Vulnerability, persona: Dict[str, Any]) -> str:
        pass
    
    @abstractmethod
    async def explain(self, vuln: Vulnerability, level: str = "intermediate", context: Optional[Dict] = None) -> str:
        pass
    
    async def pre_scan(self, context: ScanContext) -> bool:
        return True
    
    async def post_scan(self, context: ScanContext, findings: List[Vulnerability]):
        pass
    
    async def on_findings(self, findings: List[Vulnerability]):
        pass
    
    def _is_in_scope(self, target: Target, context: ScanContext) -> bool:
        for rule in context.scope_rules:
            if not rule.get("match", lambda x: True)(target):
                return False
        return True
    
    async def _rate_limited_request(self, context: ScanContext, request_func: Callable, *args, **kwargs):
        if context.rate_limiter:
            await context.rate_limiter.acquire()
        return await request_func(*args, **kwargs)


class PluginRegistry:
    def __init__(self):
        self._plugins: Dict[str, type] = {}
        self._instances: Dict[str, BasePlugin] = {}
        self._by_category: Dict[PluginCategory, List[str]] = {cat: [] for cat in PluginCategory}
        self._by_target_type: Dict[TargetType, List[str]] = {tt: [] for tt in TargetType}
    
    def register(self, plugin_class: type):
        if not issubclass(plugin_class, BasePlugin):
            raise TypeError(f"{plugin_class} must inherit from BasePlugin")
        if not hasattr(plugin_class, 'name') or plugin_class.name == "base_plugin":
            raise ValueError(f"{plugin_class} must define unique name")
        
        name = plugin_class.name
        self._plugins[name] = plugin_class
        
        for cat in plugin_class.categories:
            self._by_category[cat].append(name)
        for tt in plugin_class.target_types:
            self._by_target_type[tt].append(name)
    
    def load_from_directory(self, path: Path, recursive: bool = True):
        pattern = "**/*.py" if recursive else "*.py"
        for file_path in path.glob(pattern):
            if file_path.stem.startswith("_"):
                continue
            try:
                spec = importlib.util.spec_from_file_location(file_path.stem, file_path)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                for name, obj in inspect.getmembers(module):
                    if (inspect.isclass(obj) and 
                        issubclass(obj, BasePlugin) and 
                        obj is not BasePlugin and
                        not inspect.isabstract(obj)):
                        self.register(obj)
            except Exception as e:
                print(f"Failed to load {file_path}: {e}")
    
    def get_plugin(self, name: str, config: Optional[Dict] = None) -> BasePlugin:
        if name not in self._instances:
            if name not in self._plugins:
                raise KeyError(f"Plugin {name} not registered")
            plugin_class = self._plugins[name]
            self._instances[name] = plugin_class(config)
        return self._instances[name]
    
    def get_for_target(self, target: Target, categories: Optional[List[PluginCategory]] = None) -> List[BasePlugin]:
        compatible = []
        candidates = self._by_target_type.get(target.type, [])
        for name in candidates:
            plugin = self.get_plugin(name)
            if categories:
                if not any(cat in plugin.categories for cat in categories):
                    continue
            compatible.append(plugin)
        return compatible
    
    def get_by_category(self, category: PluginCategory) -> List[BasePlugin]:
        return [self.get_plugin(name) for name in self._by_category.get(category, [])]
    
    def list_plugins(self) -> Dict[str, Dict]:
        return {
            name: {
                "version": cls.version,
                "author": cls.author,
                "description": cls.description,
                "categories": [c.name for c in cls.categories],
                "target_types": [t.name for t in cls.target_types]
            }
            for name, cls in self._plugins.items()
        }
    
    async def scan_with_all(self, target: Target, config: Optional[Dict] = None, categories: Optional[List[PluginCategory]] = None) -> AsyncIterator[Vulnerability]:
        plugins = self.get_for_target(target, categories)
        if not plugins:
            return
        
        parallel_safe = [p for p in plugins if p.capabilities.supports_parallel]
        sequential = [p for p in plugins if not p.capabilities.supports_parallel]
        
        # Run parallel-safe plugins concurrently using asyncio.gather with return_exceptions
        if parallel_safe:
            semaphore = asyncio.Semaphore(max(p.capabilities.max_concurrency for p in parallel_safe))
            
            async def run_plugin(plugin: BasePlugin) -> List[Vulnerability]:
                async with semaphore:
                    context = ScanContext(target=target, config=config or {})
                    if not await plugin.pre_scan(context):
                        return []
                    if not await plugin.can_scan(target):
                        return []
                    findings = []
                    try:
                        async for vuln in plugin.scan(context):
                            findings.append(vuln)
                    finally:
                        await plugin.post_scan(context, findings)
                    return findings
            
            # Run all plugins concurrently, collect results
            tasks = [run_plugin(p) for p in parallel_safe]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            
            # Yield findings from each plugin
            for result in results:
                if isinstance(result, Exception):
                    continue  # Log error, continue with other plugins
                for vuln in result:
                    yield vuln
        
        # Run sequential plugins one at a time
        for plugin in sequential:
            context = ScanContext(target=target, config=config or {})
            if not await plugin.pre_scan(context):
                continue
            if not await plugin.can_scan(target):
                continue
            findings = []
            async for vuln in plugin.scan(context):
                findings.append(vuln)
                yield vuln
            await plugin.post_scan(context, findings)


def plugin(name: str, version: str = "1.0.0", categories: List[PluginCategory] = None, target_types: List[TargetType] = None):
    def decorator(cls):
        cls.name = name
        cls.version = version
        cls.categories = categories or []
        cls.target_types = target_types or []
        return cls
    return decorator
