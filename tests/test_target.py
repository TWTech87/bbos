"""
Tests for Target class longevity.
"""

import pytest
from pathlib import Path
from bbos.core.models import (
    Target, TargetType, url, apk, ip, cidr,
    domain, firmware, ble, can_bus, TargetTypeRegistry,
    Evidence, Vulnerability
)


class TestTargetLongevity:
    """Verify extensibility promises."""
    
    def test_url_normalization(self):
        t = url("Example.COM/path?b=2&a=1#frag")
        assert t.normalized == "https://example.com/path?a=1&b=2"
        assert t.is_valid
    
    def test_url_invalid_no_host(self):
        t = url("http:///path")
        assert not t.is_valid
        assert any("host" in e.lower() for e in t.validation_errors)
    
    def test_apk_validation_missing_file(self):
        t = apk("/nonexistent/app.apk")
        assert not t.is_valid
        assert any("not found" in e.lower() for e in t.validation_errors)
    
    def test_apk_validation_wrong_extension(self):
        temp = Path("/tmp/fake.txt")
        temp.write_text("fake")
        t = apk(str(temp))
        assert not t.is_valid
        assert any("apk" in e.lower() for e in t.validation_errors)
        temp.unlink()
    
    def test_ip_normalization_ipv6(self):
        t = ip("2001:0db8:0000:0000:0000:0000:0000:0001")
        assert t.normalized == "2001:db8::1"
    
    def test_cidr_validation_too_large(self):
        t = cidr("0.0.0.0/8")
        assert not t.is_valid
        assert any("too large" in e.lower() for e in t.validation_errors)
    
    def test_ble_normalization(self):
        t = ble("AA:BB:CC:DD:EE:FF")
        assert t.normalized == "ble://aa:bb:cc:dd:ee:ff"
    
    def test_target_immutable(self):
        t = url("https://example.com")
        with pytest.raises(AttributeError):
            t.raw = "https://evil.com"
    
    def test_target_with_context(self):
        t1 = url("https://api.example.com", auth_token="secret123")
        t2 = t1.with_context(timeout=30)
        assert t1.id != t2.id
        assert t1.normalized == t2.normalized
        assert t1.context["auth_token"] == "secret123"
        assert t2.context["timeout"] == 30
        assert "timeout" not in t1.context
        assert t2.context["auth_token"] == "secret123"
        assert t2.context["timeout"] == 30
    
    def test_fingerprint_consistency(self):
        t1 = url("https://Example.COM/path")
        t2 = url("https://example.com/path")
        assert t1.get_fingerprint() == t2.get_fingerprint()
    
    def test_fingerprint_uniqueness(self):
        t1 = url("https://example.com/path1")
        t2 = url("https://example.com/path2")
        assert t1.get_fingerprint() != t2.get_fingerprint()
    
    def test_serialization_roundtrip(self):
        t1 = url("https://example.com", deep=True)
        data = t1.to_dict()
        t2 = Target.from_dict(data)
        assert t2.normalized == t1.normalized
        assert t2.type == t1.type
        assert t2.context == t1.context
    
    def test_plugin_extensibility(self):
        registry = TargetTypeRegistry()
        custom_type = TargetType.CUSTOM
        def normalize_custom(raw: str) -> str:
            return f"custom://{raw.lower()}"
        def validate_custom(normalized: str) -> tuple[bool, list]:
            if normalized.startswith("custom://"):
                return True, []
            return False, ["Must start with custom://"]
        registry.register_normalizer(custom_type, normalize_custom)
        registry.register_validator(custom_type, validate_custom)
        assert registry.get_normalizer(custom_type)("Test") == "custom://test"
        assert registry.get_validator(custom_type)("custom://test") == (True, [])
    
    def test_factory_functions(self):
        assert url("https://x.com").type == TargetType.URL
        assert apk("/tmp/x.apk").type == TargetType.MOBILE_APK
        assert ip("1.2.3.4").type == TargetType.IP_HOST
        assert cidr("10.0.0.0/24").type == TargetType.IP_RANGE
        assert domain("example.com").type == TargetType.DOMAIN
        assert firmware("/tmp/fw.bin").type == TargetType.FILE_FIRMWARE
        assert ble("aa:bb:cc:dd:ee:ff").type == TargetType.PROTOCOL_BLE
        assert can_bus("can0").type == TargetType.PROTOCOL_CAN
    
    def test_evidence_creation(self):
        e = Evidence(type="http_traffic", format="json", data={"status": 200})
        assert e.type == "http_traffic"
        assert e.format == "json"
        assert "id" in e.to_dict()
    
    def test_vulnerability_creation(self):
        v = Vulnerability(
            name="SQL Injection",
            plugin="test_scanner",
            severity="high",
            description="Test vulnerability"
        )
        assert v.name == "SQL Injection"
        assert v.severity == "high"
        assert "id" in v.to_dict()


class TestFutureProofing:
    """Simulate adding technologies that don't exist yet."""
    
    def test_hypothetical_quantum_target(self):
        t = Target(
            raw="quantum://entangled-node-7",
            type=TargetType.CUSTOM,
            context={
                "protocol_version": "QRNG-2.0",
                "key_exchange": "lattice-based"
            }
        )
        assert t.type == TargetType.CUSTOM
        assert t.context["protocol_version"] == "QRNG-2.0"
        assert t.is_valid
    
    def test_hypothetical_neural_interface(self):
        t = Target(
            raw="neural://user-42/cortex-7",
            type=TargetType.CUSTOM,
            context={
                "bandwidth_hz": 10000,
                "encryption": "neural-hashing-v3"
            }
        )
        assert "bandwidth_hz" in t.context
        assert t.get_fingerprint()
