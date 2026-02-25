"""
Universal data models for Bug Bounty OS.
Designed for extensibility: new target types, evidence formats,
and vulnerability classes can be added without touching this file.
"""

from __future__ import annotations

import uuid
import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum, auto
from pathlib import Path
from typing import Any, Dict, List, Optional, Callable, Union
from urllib.parse import urlparse, urlunparse


class TargetType(Enum):
    """
    Extensible target classification.
    New technologies add entries here; existing code continues working.
    """
    # Network layer
    URL = auto()
    IP_HOST = auto()
    IP_RANGE = auto()
    DOMAIN = auto()
    EMAIL = auto()
    
    # Application layer
    MOBILE_APK = auto()
    MOBILE_IPA = auto()
    FILE_BINARY = auto()
    FILE_FIRMWARE = auto()
    FILE_SOURCE = auto()
    CONTAINER_IMAGE = auto()
    CONTAINER_RUNTIME = auto()
    
    # Cloud/Infrastructure
    CLOUD_AWS = auto()
    CLOUD_AZURE = auto()
    CLOUD_GCP = auto()
    KUBERNETES = auto()
    
    # Hardware/Physical
    HARDWARE_UART = auto()
    HARDWARE_SPI = auto()
    HARDWARE_I2C = auto()
    HARDWARE_JTAG = auto()
    HARDWARE_SWD = auto()
    
    # Protocol/RF
    PROTOCOL_BLE = auto()
    PROTOCOL_CAN = auto()
    PROTOCOL_MODBUS = auto()
    PROTOCOL_ZIGBEE = auto()
    PROTOCOL_LORA = auto()
    PROTOCOL_NFC = auto()
    
    # Future-proofing
    CUSTOM = auto()
    
    def __repr__(self) -> str:
        return f"TargetType.{self.name}"


@dataclass(frozen=True)
class Target:
    """
    Universal target reference.
    Immutable to prevent scan-time mutation.
    """
    
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    raw: str = ""
    type: TargetType = TargetType.URL
    normalized: str = field(default="", compare=True)
    context: Dict[str, Any] = field(default_factory=dict, hash=False)
    validation_errors: List[str] = field(default_factory=list, compare=False)
    is_valid: bool = field(default=True, compare=False)
    
    def __post_init__(self):
        object.__setattr__(self, '_normalizers', self._default_normalizers())
        object.__setattr__(self, '_validators', self._default_validators())
        
        if not self.normalized:
            object.__setattr__(self, 'normalized', self._normalize())
        
        is_valid, errors = self._validate()
        object.__setattr__(self, 'is_valid', is_valid)
        object.__setattr__(self, 'validation_errors', errors)
    
    def _default_normalizers(self) -> Dict[TargetType, Callable]:
        return {
            TargetType.URL: self._normalize_url,
            TargetType.IP_HOST: self._normalize_ip_host,
            TargetType.IP_RANGE: self._normalize_ip_range,
            TargetType.DOMAIN: self._normalize_domain,
            TargetType.EMAIL: self._normalize_email,
            TargetType.MOBILE_APK: self._normalize_file_path,
            TargetType.MOBILE_IPA: self._normalize_file_path,
            TargetType.FILE_BINARY: self._normalize_file_path,
            TargetType.FILE_FIRMWARE: self._normalize_file_path,
            TargetType.FILE_SOURCE: self._normalize_file_path,
            TargetType.CONTAINER_IMAGE: self._normalize_container,
            TargetType.HARDWARE_UART: self._normalize_hardware,
            TargetType.PROTOCOL_BLE: self._normalize_protocol,
            TargetType.CUSTOM: lambda x: x,
        }
    
    def _default_validators(self) -> Dict[TargetType, Callable]:
        return {
            TargetType.URL: self._validate_url,
            TargetType.IP_HOST: self._validate_ip_host,
            TargetType.IP_RANGE: self._validate_ip_range,
            TargetType.MOBILE_APK: self._validate_apk_exists,
            TargetType.CUSTOM: lambda x: (True, []),
        }
    
    def _normalize(self) -> str:
        normalizer = self._normalizers.get(self.type, lambda x: x)
        try:
            return normalizer(self.raw)
        except Exception:
            return self.raw
    
    def _validate(self) -> tuple[bool, List[str]]:
        validator = self._validators.get(self.type, lambda x: (True, []))
        try:
            return validator(self.normalized)
        except Exception as e:
            return False, [f"Validation error: {str(e)}"]
    
    def _normalize_url(self, raw: str) -> str:
        if '://' not in raw:
            raw = 'https://' + raw
        parsed = urlparse(raw.lower())
        path = parsed.path or '/'
        if '//' in path:
            path = path.replace('//', '/')
        query = '&'.join(sorted(parsed.query.split('&'))) if parsed.query else ''
        return urlunparse((parsed.scheme, parsed.netloc, path, '', query, ''))
    
    def _normalize_ip_host(self, raw: str) -> str:
        import ipaddress
        try:
            ip = ipaddress.ip_address(raw.strip())
            return str(ip)
        except ValueError:
            return raw
    
    def _normalize_ip_range(self, raw: str) -> str:
        import ipaddress
        try:
            network = ipaddress.ip_network(raw.strip(), strict=False)
            return str(network)
        except ValueError:
            return raw
    
    def _normalize_domain(self, raw: str) -> str:
        return raw.lower().strip().rstrip('.')
    
    def _normalize_email(self, raw: str) -> str:
        if '@' not in raw:
            return raw.lower()
        local, domain = raw.rsplit('@', 1)
        return f"{local.lower()}@{domain.lower()}"
    
    def _normalize_file_path(self, raw: str) -> str:
        if raw.startswith('file://'):
            raw = raw[7:]
        return str(Path(raw).expanduser().resolve())
    
    def _normalize_container(self, raw: str) -> str:
        if '://' not in raw:
            return f"docker://{raw}"
        return raw.lower()
    
    def _normalize_hardware(self, raw: str) -> str:
        if '://' not in raw and raw.startswith('/'):
            return f"uart://{raw}"
        return raw.lower()
    
    def _normalize_protocol(self, raw: str) -> str:
        if '://' not in raw:
            if ':' in raw and len(raw) == 17:
                return f"ble://{raw.lower()}"
        return raw.lower()
    
    def _validate_url(self, normalized: str) -> tuple[bool, List[str]]:
        errors = []
        if '://' not in normalized:
            errors.append("Missing URL scheme")
            return False, errors
        scheme, rest = normalized.split('://', 1)
        if scheme not in ('http', 'https'):
            errors.append(f"Unsupported scheme: {scheme}")
        host = rest.split('/')[0] if '/' in rest else rest
        if not host or ('.' not in host and host != 'localhost'):
            errors.append("Invalid host")
        if '..' in normalized:
            errors.append("Path traversal detected")
        return len(errors) == 0, errors
    
    def _validate_ip_host(self, normalized: str) -> tuple[bool, List[str]]:
        import ipaddress
        try:
            ipaddress.ip_address(normalized)
            return True, []
        except ValueError as e:
            return False, [f"Invalid IP: {str(e)}"]
    
    def _validate_ip_range(self, normalized: str) -> tuple[bool, List[str]]:
        import ipaddress
        try:
            network = ipaddress.ip_network(normalized, strict=False)
            if network.num_addresses > 65536:
                return False, [f"Network too large: {network.num_addresses} addresses"]
            return True, []
        except ValueError as e:
            return False, [f"Invalid CIDR: {str(e)}"]
    
    def _validate_apk_exists(self, normalized: str) -> tuple[bool, List[str]]:
        errors = []
        path = Path(normalized)
        if not path.exists():
            errors.append(f"File not found: {normalized}")
        elif not path.is_file():
            errors.append(f"Not a file: {normalized}")
        elif path.suffix.lower() != '.apk':
            errors.append(f"Not APK: {path.suffix}")
        elif path.stat().st_size == 0:
            errors.append("File empty")
        return len(errors) == 0, errors
    
    def get_fingerprint(self) -> str:
        content = f"{self.type.name}:{self.normalized}"
        return hashlib.sha256(content.encode()).hexdigest()[:16]
    
    def with_context(self, **kwargs) -> Target:
        new_context = {**self.context, **kwargs}
        return Target(
            raw=self.raw,
            type=self.type,
            context=new_context
        )
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type.name,
            "raw": self.raw,
            "normalized": self.normalized,
            "is_valid": self.is_valid,
            "validation_errors": self.validation_errors,
            "context": self.context,
            "fingerprint": self.get_fingerprint(),
            "created_at": self.created_at.isoformat()
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Target:
        return cls(
            id=data.get("id", str(uuid.uuid4())),
            raw=data["raw"],
            type=TargetType[data["type"]],
            context=data.get("context", {})
        )
    
    def __str__(self) -> str:
        return f"{self.type.name}:{self.normalized}"
    
    def __hash__(self) -> int:
        return hash((self.type, self.normalized))


class TargetTypeRegistry:
    """Allows plugins to register new target types."""
    
    _instance = None
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._normalizers: Dict[TargetType, Callable] = {}
            cls._instance._validators: Dict[TargetType, Callable] = {}
        return cls._instance
    
    def register_normalizer(self, target_type: TargetType, handler: Callable):
        self._normalizers[target_type] = handler
    
    def register_validator(self, target_type: TargetType, handler: Callable):
        self._validators[target_type] = handler
    
    def get_normalizer(self, target_type: TargetType) -> Optional[Callable]:
        return self._normalizers.get(target_type)
    
    def get_validator(self, target_type: TargetType) -> Optional[Callable]:
        return self._validators.get(target_type)


@dataclass
class Evidence:
    """Type-agnostic evidence container."""
    
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    type: str = ""
    format: str = ""
    data: Any = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "format": self.format,
            "data": self.data,
            "metadata": self.metadata,
            "timestamp": self.timestamp.isoformat()
        }


@dataclass
class Vulnerability:
    """Universal finding representation."""
    
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    plugin: str = ""
    plugin_version: str = "1.0.0"
    name: str = ""
    cwe_id: Optional[str] = None
    owasp_category: Optional[str] = None
    cvss_score: float = 0.0
    cvss_vector: str = ""
    severity: str = "info"
    confidence: float = 1.0
    target: Optional[Target] = None
    evidence: List[Evidence] = field(default_factory=list)
    description: str = ""
    technical_details: str = ""
    impact_summary: Dict[str, str] = field(default_factory=dict)
    remediation: str = ""
    poc_template: str = ""
    poc_variables: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    def get_impact(self, level: str = "intermediate") -> str:
        return self.impact_summary.get(level, self.impact_summary.get("intermediate", self.description))
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "plugin": self.plugin,
            "name": self.name,
            "severity": self.severity,
            "target": self.target.to_dict() if self.target else None,
            "evidence": [e.to_dict() for e in self.evidence],
            "description": self.description,
            "created_at": self.created_at.isoformat()
        }


# Factory functions

def url(target: str, **context) -> Target:
    return Target(raw=target, type=TargetType.URL, context=context)

def apk(path: str, **context) -> Target:
    return Target(raw=path, type=TargetType.MOBILE_APK, context=context)

def ipa(path: str, **context) -> Target:
    return Target(raw=path, type=TargetType.MOBILE_IPA, context=context)

def ip(host: str, **context) -> Target:
    return Target(raw=host, type=TargetType.IP_HOST, context=context)

def cidr(range_str: str, **context) -> Target:
    return Target(raw=range_str, type=TargetType.IP_RANGE, context=context)

def domain(name: str, **context) -> Target:
    return Target(raw=name, type=TargetType.DOMAIN, context=context)

def firmware(path: str, **context) -> Target:
    return Target(raw=path, type=TargetType.FILE_FIRMWARE, context=context)

def ble(mac_address: str, **context) -> Target:
    return Target(raw=mac_address, type=TargetType.PROTOCOL_BLE, context=context)

def can_bus(interface: str, **context) -> Target:
    return Target(raw=interface, type=TargetType.PROTOCOL_CAN, context=context)


@dataclass
class ProgramScope:
    """Complete bounty program definition."""
    
    name: str = ""
    platform: str = "custom"  # hackerone, bugcrowd, intigriti, custom
    url: str = ""
    
    # Scope lists (order matters - first match wins)
    in_scope: List[Dict[str, Any]] = field(default_factory=list)
    out_of_scope: List[Dict[str, Any]] = field(default_factory=list)
    
    # Global settings
    default_rate_limit: Dict[str, Any] = field(default_factory=dict)
    global_headers: Dict[str, str] = field(default_factory=dict)
    authentication: Dict[str, Any] = field(default_factory=dict)
    
    # Special rules
    no_automation: List[str] = field(default_factory=list)
    sensitive_endpoints: List[str] = field(default_factory=list)
    report_template: str = "standard"
    
    def validate_target(self, target: Target) -> tuple[bool, Optional[str]]:
        """Check if target is in scope."""
        # Check out-of-scope first
        for rule in self.out_of_scope:
            pattern = rule.get("pattern", "")
            if self._matches(target.normalized, pattern, rule.get("type", "regex")):
                return False, f"Matches out-of-scope: {pattern}"
        
        # Check in-scope
        for rule in self.in_scope:
            pattern = rule.get("pattern", "")
            if self._matches(target.normalized, pattern, rule.get("type", "regex")):
                return True, None
        
        # Default deny
        return False, "No matching in-scope rule"
    
    def _matches(self, target_str: str, pattern: str, pattern_type: str) -> bool:
        """Check if target matches pattern."""
        import re
        if pattern_type == "regex":
            return bool(re.search(pattern, target_str))
        elif pattern_type == "glob":
            # Simple glob to regex
            regex = pattern.replace("*", ".*").replace("?", ".")
            return bool(re.search(regex, target_str))
        return target_str == pattern
