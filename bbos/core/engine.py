"""
Orchestration engine for Bug Bounty OS.
"""

import asyncio
import hashlib
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum, auto
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Dict, List, Optional, Set, Union
import json
import logging

from bbos.core.models import Target, Vulnerability, Evidence, ProgramScope, TargetType
from bbos.core.plugin import BasePlugin, PluginRegistry, PluginCategory, ScanContext


logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('bbos.engine')


class ScanPhase(Enum):
    INITIALIZING = auto()
    RECON = auto()
    SCANNING = auto()
    ANALYZING = auto()
    REPORTING = auto()
    COMPLETED = auto()
    FAILED = auto()


class RateLimiter:
    def __init__(
        self,
        requests_per_second: float = 10.0,
        burst: int = 10,
        min_interval: float = 0.05
    ):
        self.rate = requests_per_second
        self.burst = burst
        self.min_interval = min_interval
        self._tokens = burst
        self._last_update = time.monotonic()
        self._last_request = 0.0
        self._lock = asyncio.Lock()
    
    async def acquire(self):
        async with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_update
            self._tokens = min(self.burst, self._tokens + elapsed * self.rate)
            self._last_update = now
            
            time_since_last = now - self._last_request
            if time_since_last < self.min_interval:
                await asyncio.sleep(self.min_interval - time_since_last)
            
            while self._tokens < 1:
                wait_time = (1 - self._tokens) / self.rate
                await asyncio.sleep(wait_time)
                now = time.monotonic()
                elapsed = now - self._last_update
                self._tokens = min(self.burst, self._tokens + elapsed * self.rate)
                self._last_update = now
            
            self._tokens -= 1
            self._last_request = time.monotonic()


@dataclass
class ScanConfig:
    scope: ProgramScope = field(default_factory=lambda: ProgramScope(in_scope=[{"pattern": ".*", "type": "regex"}]))
    max_concurrent_plugins: int = 5
    max_concurrent_requests: int = 10
    requests_per_second: float = 10.0
    enable_recon: bool = True
    enable_scanning: bool = True
    enable_exploitation: bool = False
    output_format: str = "json"
    output_path: Optional[Path] = None
    realtime_callback: Optional[Callable[[Vulnerability], None]] = None
    explanation_level: str = "intermediate"
    enable_ai_analysis: bool = True
    max_failures_per_plugin: int = 3
    continue_on_failure: bool = True
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "max_concurrent_plugins": self.max_concurrent_plugins,
            "requests_per_second": self.requests_per_second,
            "enable_recon": self.enable_recon,
            "enable_scanning": self.enable_scanning,
            "explanation_level": self.explanation_level,
        }


@dataclass 
class ScanResult:
    scan_id: str = field(default_factory=lambda: hashlib.sha256(str(time.time()).encode()).hexdigest()[:16])
    target: Optional[Target] = None
    config: ScanConfig = field(default_factory=ScanConfig)
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: Optional[datetime] = None
    duration_seconds: float = 0.0
    current_phase: ScanPhase = ScanPhase.INITIALIZING
    phase_history: List[Dict[str, Any]] = field(default_factory=list)
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    plugins_executed: List[str] = field(default_factory=list)
    plugins_failed: Dict[str, str] = field(default_factory=dict)
    requests_made: int = 0
    bytes_transferred: int = 0
    audit_log: List[Dict[str, Any]] = field(default_factory=list)
    
    def add_audit_event(self, event: str, details: Dict[str, Any] = None):
        self.audit_log.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "details": details or {}
        })
    
    def transition_to(self, phase: ScanPhase):
        self.current_phase = phase
        self.phase_history.append({
            "phase": phase.name,
            "timestamp": datetime.now(timezone.utc).isoformat()
        })
        logger.info(f"Scan {self.scan_id} entered phase: {phase.name}")
    
    def finalize(self):
        self.completed_at = datetime.now(timezone.utc)
        self.duration_seconds = (self.completed_at - self.started_at).total_seconds()
        self.transition_to(ScanPhase.COMPLETED)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "target": self.target.to_dict() if self.target else None,
            "config": self.config.to_dict(),
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "duration_seconds": self.duration_seconds,
            "current_phase": self.current_phase.name,
            "vulnerability_count": len(self.vulnerabilities),
            "severity_breakdown": self._severity_breakdown(),
            "plugins_executed": self.plugins_executed,
            "plugins_failed": self.plugins_failed,
            "audit_log": self.audit_log
        }
    
    def _severity_breakdown(self) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for v in self.vulnerabilities:
            counts[v.severity] = counts.get(v.severity, 0) + 1
        return counts


class DeduplicationEngine:
    def __init__(self):
        self._fingerprints: Set[str] = set()
        self._vulns_by_fingerprint: Dict[str, Vulnerability] = {}
    
    def _fingerprint(self, vuln: Vulnerability) -> str:
        components = [
            vuln.target.normalized if vuln.target else "",
            vuln.name,
            vuln.cwe_id or "",
            str(vuln.cvss_vector)
        ]
        content = "|".join(components)
        return hashlib.sha256(content.encode()).hexdigest()[:32]
    
    def add_or_merge(self, vuln: Vulnerability) -> Optional[Vulnerability]:
        fp = self._fingerprint(vuln)
        
        if fp not in self._fingerprints:
            self._fingerprints.add(fp)
            self._vulns_by_fingerprint[fp] = vuln
            return vuln
        
        existing = self._vulns_by_fingerprint[fp]
        existing.evidence.extend(vuln.evidence)
        
        severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        if severity_order.get(vuln.severity, 0) > severity_order.get(existing.severity, 0):
            existing.severity = vuln.severity
            existing.cvss_score = vuln.cvss_score
        
        existing.metadata.update(vuln.metadata)
        logger.debug(f"Merged duplicate finding: {vuln.name}")
        return existing
    
    def get_all(self) -> List[Vulnerability]:
        return list(self._vulns_by_fingerprint.values())


class ScanEngine:
    def __init__(
        self,
        plugin_registry: Optional[PluginRegistry] = None,
        config: Optional[ScanConfig] = None
    ):
        self.registry = plugin_registry or PluginRegistry()
        self.config = config or ScanConfig()
        self._dedup = DeduplicationEngine()
        self._rate_limiter: Optional[RateLimiter] = None
    
    async def scan(
        self,
        target: Target,
        scope: Optional[ProgramScope] = None
    ) -> ScanResult:
        result = ScanResult(target=target, config=self.config)
        effective_scope = scope or self.config.scope
        allowed, reason = effective_scope.validate_target(target)
        
        if not allowed:
            logger.error(f"Target rejected by scope: {reason}")
            result.add_audit_event("TARGET_REJECTED", {"reason": reason})
            result.transition_to(ScanPhase.FAILED)
            return result
        
        result.add_audit_event("TARGET_ACCEPTED", {
            "normalized": target.normalized,
            "type": target.type.name
        })
        
        self._rate_limiter = RateLimiter(
            requests_per_second=self.config.requests_per_second,
            burst=int(self.config.requests_per_second * 2)
        )
        
        try:
            if self.config.enable_recon:
                result.transition_to(ScanPhase.RECON)
                await self._run_phase(result, target, [PluginCategory.RECON], "Reconnaissance")
            
            if self.config.enable_scanning:
                result.transition_to(ScanPhase.SCANNING)
                await self._run_phase(result, target, [PluginCategory.SCANNER], "Vulnerability Scanning")
            
            if self.config.enable_ai_analysis:
                result.transition_to(ScanPhase.ANALYZING)
                await self._analyze_findings(result)
            
            result.vulnerabilities = self._dedup.get_all()
            result.finalize()
            
        except Exception as e:
            logger.exception("Scan failed with exception")
            result.transition_to(ScanPhase.FAILED)
            result.add_audit_event("SCAN_FAILED", {"error": str(e)})
        
        return result
    
    async def _run_phase(self, result: ScanResult, target: Target, categories: List[PluginCategory], phase_name: str):
        plugins = self.registry.get_for_target(target, categories)
        if not plugins:
            logger.info(f"No plugins found for {phase_name}")
            return
        
        if not self.config.enable_exploitation:
            plugins = [p for p in plugins if not p.capabilities.is_destructive]
        
        semaphore = asyncio.Semaphore(self.config.max_concurrent_plugins)
        
        async def run_with_semaphore(plugin: BasePlugin):
            async with semaphore:
                return await self._execute_plugin(result, target, plugin)
        
        tasks = [run_with_semaphore(p) for p in plugins]
        await asyncio.gather(*tasks, return_exceptions=True)
    
    async def _execute_plugin(self, result: ScanResult, target: Target, plugin: BasePlugin) -> bool:
        plugin_name = plugin.name
        result.plugins_executed.append(plugin_name)
        
        context = ScanContext(target=target, config=plugin.config, rate_limiter=self._rate_limiter)
        
        try:
            if not await plugin.pre_scan(context):
                logger.info(f"Plugin {plugin_name} declined to scan")
                return False
            
            if not await plugin.can_scan(target):
                logger.debug(f"Plugin {plugin_name} cannot handle target")
                return False
            
            finding_count = 0
            async for vuln in plugin.scan(context):
                finding_count += 1
                if self.config.realtime_callback:
                    self.config.realtime_callback(vuln)
                merged = self._dedup.add_or_merge(vuln)
                if merged is vuln:
                    result.add_audit_event("VULNERABILITY_FOUND", {
                        "plugin": plugin_name,
                        "name": vuln.name,
                        "severity": vuln.severity
                    })
            
            logger.info(f"Plugin {plugin_name} found {finding_count} vulnerabilities")
            await plugin.post_scan(context, [])
            return True
            
        except Exception as e:
            logger.exception(f"Plugin {plugin_name} failed")
            result.plugins_failed[plugin_name] = str(e)
            if not self.config.continue_on_failure:
                raise
            return False
    
    async def _analyze_findings(self, result: ScanResult):
        logger.info(f"Analyzing {len(self._dedup.get_all())} findings")
        result.add_audit_event("ANALYSIS_STARTED")
        
        for vuln in self._dedup.get_all():
            if not vuln.impact_summary:
                vuln.impact_summary = {
                    "beginner": f"Found {vuln.name}. This may be a security issue.",
                    "intermediate": vuln.description or f"Detected {vuln.name}",
                    "advanced": vuln.technical_details or vuln.description,
                    "expert": vuln.technical_details or "See evidence for technical details"
                }
        
        result.add_audit_event("ANALYSIS_COMPLETED")
    
    def export_report(self, result: ScanResult, path: Path):
        with open(path, 'w') as f:
            json.dump(result.to_dict(), f, indent=2)
        logger.info(f"Report exported to {path}")


async def scan_target(
    target: Union[str, Target],
    scope: Optional[ProgramScope] = None,
    **config_overrides
) -> ScanResult:
    if isinstance(target, str):
        target = Target(raw=target, type=TargetType.URL)
    
    config = ScanConfig(**config_overrides)
    engine = ScanEngine(config=config)
    
    return await engine.scan(target, scope)
