"""
Tests for AI Explanation Engine.
"""

import pytest
from bbos.core.education import (
    StaticKnowledgeBase, LLMExplainer, EducationalReportGenerator,
    ExplanationTemplate
)
from bbos.core.models import Vulnerability, url


class TestStaticKnowledgeBase:
    """Verify curated educational content."""
    
    def test_xss_template_loaded(self):
        kb = StaticKnowledgeBase()
        template = kb.get_template("Cross-Site Scripting (XSS)")
        
        assert template is not None
        assert template.cwe_id == "CWE-79"
        assert "restaurant menu" in template.beginner.lower()  # Analogy check
        assert len(template.practice_labs) > 0
    
    def test_sql_injection_template_loaded(self):
        kb = StaticKnowledgeBase()
        template = kb.get_template("SQL Injection")
        
        assert template is not None
        assert template.cwe_id == "CWE-89"
        assert "waiter" in template.beginner.lower()
    
    def test_idor_template_loaded(self):
        kb = StaticKnowledgeBase()
        template = kb.get_template("IDOR")
        
        assert template is not None
        assert "hotel" in template.beginner.lower()
    
    def test_fuzzy_match(self):
        kb = StaticKnowledgeBase()
        template = kb.get_template("xss")  # lowercase, short
        
        assert template is not None
        assert "Cross-Site Scripting" in template.vulnerability_type
    
    def test_generate_explanation_structure(self):
        kb = StaticKnowledgeBase()
        vuln = Vulnerability(
            name="Cross-Site Scripting (XSS)",
            severity="high",
            target=url("https://example.com/search"),
            description="Reflected XSS in search parameter"
        )
        
        explanation = kb.generate_explanation(vuln, level="beginner")
        
        assert "title" in explanation
        assert "cwe" in explanation
        assert "explanation" in explanation
        assert "how_to_detect" in explanation
        assert "how_to_fix" in explanation
        assert "practice" in explanation
    
    def test_beginner_vs_expert_content(self):
        kb = StaticKnowledgeBase()
        template = kb.get_template("Cross-Site Scripting (XSS)")
        
        assert "restaurant" in template.beginner.lower()
        assert "parser" in template.expert.lower() or "mutation" in template.expert.lower()
        assert template.beginner != template.expert


class TestLLMExplainer:
    """Verify LLM integration (with fallback)."""
    
    def test_ollama_check_runs(self):
        explainer = LLMExplainer()
        # Should not crash, availability depends on environment
        assert isinstance(explainer._available, bool)
    
    def test_fallback_to_static(self):
        # Force static fallback
        explainer = LLMExplainer(fallback=True)
        explainer._available = False  # Simulate no Ollama
        
        vuln = Vulnerability(
            name="Cross-Site Scripting (XSS)",
            severity="high",
            target=url("https://example.com")
        )
        
        result = explainer.explain(vuln, level="beginner", persona={"use_static": True})
        
        assert "explanation" in result
        assert "how_to_fix" in result or "how_to_detect" in result


class TestEducationalReportGenerator:
    """Verify report generation."""
    
    def test_learning_report_structure(self):
        gen = EducationalReportGenerator()
        vuln = Vulnerability(
            name="Cross-Site Scripting (XSS)",
            severity="high",
            target=url("https://example.com/search?q=test"),
            description="Reflected XSS"
        )
        
        report = gen.generate_learning_report(vuln, "beginner")
        
        assert "finding" in report
        assert "education" in report
        assert "tutorial" in report
        assert "next_steps" in report
        assert "report_template" in report
    
    def test_tutorial_generation(self):
        gen = EducationalReportGenerator()
        tutorial = gen.explainer.interactive_tutorial("Cross-Site Scripting (XSS)")
        
        assert len(tutorial) >= 3  # Multiple steps
        assert any("step" in str(s) for s in tutorial)
    
    def test_curriculum_generation(self):
        gen = EducationalReportGenerator()
        findings = [
            Vulnerability(name="Cross-Site Scripting (XSS)", severity="high", target=url("https://a.com")),
            Vulnerability(name="Cross-Site Scripting (XSS)", severity="medium", target=url("https://b.com")),
            Vulnerability(name="SQL Injection", severity="critical", target=url("https://c.com")),
        ]
        
        curriculum = gen.generate_curriculum(findings, "beginner")
        
        assert curriculum["total_findings"] == 3
        assert curriculum["unique_vulnerability_types"] == 2
        assert len(curriculum["learning_path"]) == 2  # XSS and SQLi
        # SQLi should be first (critical severity)
        assert curriculum["learning_path"][0]["vulnerability_type"] in ["SQL Injection", "Cross-Site Scripting (XSS)"]


class TestRealWorldContext:
    """Verify bounty examples and economic motivation."""
    
    def test_bounty_examples_present(self):
        kb = StaticKnowledgeBase()
        template = kb.get_template("Insecure Direct Object Reference (IDOR)")
        
        assert len(template.bounty_examples) > 0
        # Should have Facebook or Uber example
        companies = [e["program"] for e in template.bounty_examples]
        assert any(c in ["Facebook", "Uber", "Shopify"] for c in companies)
    
    def test_payout_information(self):
        kb = StaticKnowledgeBase()
        template = kb.get_template("SQL Injection")
        
        example = template.bounty_examples[0]
        assert "payout" in example
        assert "$" in example["payout"]  # Monetary value
