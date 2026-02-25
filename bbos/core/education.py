"""
AI Explanation Engine for Bug Bounty OS.

Transforms raw vulnerabilities into educational experiences.
Local LLM-first: no API keys, no cloud dependencies, works air-gapped.
"""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Callable
import subprocess
import logging

from bbos.core.models import Vulnerability, Evidence


logger = logging.getLogger('bbos.education')


@dataclass
class ExplanationTemplate:
    """
    Structured explanation for a vulnerability type.
    
    Four levels of depth, from absolute beginner to expert researcher.
    """
    vulnerability_type: str           # "XSS", "SQL Injection", etc.
    cwe_id: Optional[str] = None
    
    # Tiered explanations
    beginner: str = ""                # Conceptual, analogy-heavy, no jargon
    intermediate: str = ""            # Technical but accessible, basic code
    advanced: str = ""                # Deep technical, exploitation variants
    expert: str = ""                  # Research-grade, novel techniques, edge cases
    
    # Practical components
    how_to_detect: str = ""           # Step-by-step detection methodology
    how_to_exploit: str = ""            # Safe exploitation for PoC
    how_to_remediate: str = ""          # Fix with code examples
    how_to_prevent: str = ""            # Secure coding patterns
    
    # Learning resources
    further_reading: List[str] = field(default_factory=list)  # URLs, books, papers
    practice_labs: List[str] = field(default_factory=list)      # Vulnerable apps to practice
    related_vulns: List[str] = field(default_factory=list)      # "If you found this, also check for..."
    
    # Real-world context
    bounty_examples: List[Dict] = field(default_factory=list)   # {"program": "HackerOne", "payout": "$500", "title": "..."}
    cvss_scenarios: Dict[str, str] = field(default_factory=dict)  # {"network": "CVSS:3.1/AV:N/...", "local": "..."}


class StaticKnowledgeBase:
    """
    Curated educational content for common vulnerability types.
    
    Fallback when LLM unavailable. Validated, high-quality, human-written.
    """
    
    _instance = None
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._templates: Dict[str, ExplanationTemplate] = {}
            cls._instance._load_builtins()
        return cls._instance
    
    def _load_builtins(self):
        """Load built-in templates for critical vulnerability types."""
        
        self._templates["Cross-Site Scripting (XSS)"] = ExplanationTemplate(
            vulnerability_type="Cross-Site Scripting (XSS)",
            cwe_id="CWE-79",
            
            beginner="""
Imagine a website as a restaurant menu. Normally, you can only order what's printed.
But what if you could write your own items on the menu, and the kitchen would cook them?
XSS is like writing "Free food for everyone" on the menu—when the waiter brings it to the kitchen,
they actually make free food for everyone. On websites, attackers write code on forms that
gets executed in other people's browsers when they view the page.
""",
            
            intermediate="""
XSS occurs when user input is rendered in a web page without proper encoding.
There are three types:
- Reflected: Payload in URL, immediate response
- Stored: Payload saved to database, affects all viewers
- DOM-based: Client-side JavaScript modifies page unsafely

The core issue: The browser can't distinguish between legitimate code and attacker code
when both come from the same source (the server).
""",
            
            advanced="""
XSS exploitation chains:
1. Identify injection point (search box, comment field, URL parameter)
2. Determine context (HTML tag, JavaScript string, CSS, URL)
3. Craft payload for specific context:
   - HTML: <img src=x onerror=alert(1)>
   - JS: ';alert(1);'
   - Template: {{constructor.constructor('alert(1)')()}}
4. Bypass filters: encoding, case variation, null bytes, event handlers
5. Escalate: session theft via document.cookie, keylogging, CSRF token extraction

Modern defenses: CSP, SameSite cookies, X-Frame-Options, but bypasses exist.
""",
            
            expert="""
Research frontiers:
- Mutation XSS: Differing parser behaviors between server/WAF and browser
- DOM Clobbering: Overriding JS variables via HTML id attributes
- XS-Leaks: Side-channel data extraction without full script execution
- CSP Bypasses: JSONP endpoints, AngularJS sandbox escapes, unsafe-inline abuse

Novel detection: Differential fuzzing of browser parsers vs. server sanitization.
""",
            
            how_to_detect="""
1. Input reflection test: Enter <b>test</b> in every field, check if bold
2. JavaScript context test: Enter ';alert(0);' in search, check console
3. Stored XSS: Submit comment with <img src=x onerror=alert(1)>, view in another session
4. DOM XSS: Modify URL hash to #<img src=x onerror=alert(1)>, check execution
5. Use automated scanner (this tool) for comprehensive coverage
""",
            
            how_to_exploit="""
Safe PoC for reports:
- Use alert(document.domain) to prove execution without harm
- For stored XSS: show cookie extraction via alert(document.cookie)
- Escalate to account takeover: demonstrate session hijacking in isolated environment
- Never use BeEF or keyloggers on production without explicit permission
""",
            
            how_to_remediate="""
Context-aware encoding:
- HTML context: Use template auto-escaping or html.escape()
- JavaScript context: JSON.stringify() for data, never concatenate
- URL context: encodeURIComponent()
- CSS context: Strict validation, no user input in style blocks

Content Security Policy:
Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'
""",
            
            how_to_prevent="""
Secure patterns:
- Template engines with auto-escaping (Jinja2, React JSX)
- DOMPurify for client-side sanitization
- Trusted Types API for JavaScript
- Input validation: whitelist, not blacklist

Anti-patterns to avoid:
- innerHTML with user input
- document.write()
- eval() with any external data
- Blacklist filtering (bypassable)
""",
            
            further_reading=[
                "https://owasp.org/www-community/attacks/xss/",
                "https://portswigger.net/web-security/cross-site-scripting",
                "https://html5sec.org/"
            ],
            
            practice_labs=[
                "DVWA (Damn Vulnerable Web Application)",
                "WebGoat",
                "PortSwigger Web Security Academy",
                "XSS Game by Google"
            ],
            
            related_vulns=["HTML Injection", "Open Redirect", "CSRF", "Clickjacking"],
            
            bounty_examples=[
                {"program": "Shopify", "payout": "$500", "severity": "Medium", "title": "Stored XSS in product reviews"},
                {"program": "HackerOne", "payout": "$2500", "severity": "High", "title": "Reflected XSS in search with CSP bypass"}
            ]
        )
        
        # Add more templates here...
        self._templates["SQL Injection"] = ExplanationTemplate(
            vulnerability_type="SQL Injection",
            cwe_id="CWE-89",
            beginner="SQL Injection is like giving a waiter a note that says 'Give me everyone's order history' and they actually do it because they don't check if you're allowed to ask that.",
            intermediate="SQL Injection occurs when user input is concatenated into database queries without parameterization. Attackers can read, modify, or delete any data the database user can access.",
            advanced="Union-based, error-based, blind (time-based, boolean-based), stacked queries. Database-specific: MySQL information_schema, PostgreSQL pg_catalog, MSSQL xp_cmdshell. WAF bypasses: encoding, comments, keyword splitting.",
            expert="Second-order SQLi, ORM injection (HQL, JPQL), NoSQL injection (MongoDB $where, $ne), ORM leak attacks. Research: differential analysis of prepared statement implementations.",
            how_to_detect="Single quote test: ' → error? Comment test: ' -- → different behavior? Boolean: ' AND 1=1 vs ' AND 1=2. Time delay: ' AND SLEEP(5)--",
            how_to_exploit="UNION SELECT to extract data. Error-based: extractvalue() for MySQL. Blind: binary search with SUBSTRING(). Out-of-band: DNS exfiltration with LOAD_FILE().",
            how_to_remediate="Parameterized queries (prepared statements): cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,)). ORM with safe query builders.",
            how_to_prevent="Never concatenate SQL. Use ORM safely (avoid raw()). Least privilege database user. Input validation as defense in depth.",
            further_reading=["https://portswigger.net/web-security/sql-injection", "https://owasp.org/www-community/attacks/SQL_Injection"],
            practice_labs=["DVWA", "SQLi Labs", "PortSwigger SQL Injection labs"],
            related_vulns=["NoSQL Injection", "ORM Injection", "Command Injection", "LDAP Injection"],
            bounty_examples=[{"program": "Yahoo", "payout": "$10,000", "severity": "Critical", "title": "Blind SQLi in search leading to full database access"}]
        )
        
        # IDOR template
        self._templates["Insecure Direct Object Reference (IDOR)"] = ExplanationTemplate(
            vulnerability_type="Insecure Direct Object Reference (IDOR)",
            cwe_id="CWE-639",
            beginner="IDOR is like a hotel where room 101 has a 'Do Not Disturb' sign, but you can just walk into room 102, 103, any room because the hotel doesn't check if you're supposed to be there. On websites, it's changing a number in the URL to see other people's data.",
            intermediate="IDOR occurs when applications expose internal object references (database IDs, filenames) and fail to verify the user owns that resource. Common in REST APIs: /api/user/123/profile → change to /api/user/124/profile and see another user's data.",
            advanced="IDOR variants: horizontal (same role, different user), vertical (lower role to higher role), contextual (access outside business relationship). Mass assignment: modifying JSON to set admin=true. Predictable IDs: sequential integers vs UUIDs.",
            expert="Cryptographic IDOR: analyzing IDOR in encrypted/pseudorandom references. Business logic IDOR: accessing resources through alternative workflows (e.g., export feature bypassing view permission). Compound IDOR: chaining multiple weak references.",
            how_to_detect="1. Find endpoints with IDs: /order/123, /download/file.pdf, /api/v1/users/456. 2. Change ID to adjacent numbers. 3. Check if data belongs to current user. 4. Test with different sessions (attacker vs victim). 5. Look for ID patterns: sequential, predictable, encoded.",
            how_to_exploit="Automate with Burp Intruder: number range 1-10000. Check for bulk operations: /api/orders?ids=1,2,3,4. Test access control: can admin endpoints be reached by changing role parameter?",
            how_to_remediate="Access control on every request: verify session.user_id owns resource.id. Use indirect references: /order/me instead of /order/123, or encrypted IDs. Avoid exposing raw database IDs.",
            how_to_prevent="Centralized authorization service. Resource-level access control (RLAC). UUIDs instead of sequential IDs (security through obscurity, not security, but raises cost).",
            further_reading=["https://portswigger.net/web-security/access-control/idor", "https://owasp.org/www-community/vulnerabilities/Insecure_Direct_Object_Reference"],
            practice_labs=["DVWA", "WebGoat IDOR lessons", "BugBountyHunter IDOR labs"],
            related_vulns=["Broken Access Control", "Mass Assignment", "Path Traversal"],
            bounty_examples=[{"program": "Facebook", "payout": "$25,000", "severity": "High", "title": "IDOR allowing deletion of any user's photos"}, {"program": "Uber", "payout": "$6,500", "severity": "Medium", "title": "IDOR in driver API exposing other drivers' earnings"}]
        )
    
    def get_template(self, vuln_name: str) -> Optional[ExplanationTemplate]:
        """Retrieve template by vulnerability name."""
        # Exact match
        if vuln_name in self._templates:
            return self._templates[vuln_name]
        
        # Fuzzy match
        for name, template in self._templates.items():
            if vuln_name.lower() in name.lower() or name.lower() in vuln_name.lower():
                return template
        
        return None
    
    def generate_explanation(
        self,
        vuln: Vulnerability,
        level: str = "intermediate",
        include_detection: bool = True,
        include_remediation: bool = True
    ) -> Dict[str, str]:
        """
        Generate complete educational package for a finding.
        
        Falls back to generic template if specific type not found.
        """
        template = self.get_template(vuln.name)
        
        if not template:
            # Generic fallback
            return {
                "what_is_it": f"{vuln.name} is a security vulnerability.",
                "why_it_matters": "This could allow attackers to compromise the application.",
                "how_to_fix": "Review secure coding practices for this vulnerability type.",
                "learn_more": "https://owasp.org"
            }
        
        # Build comprehensive explanation
        result = {
            "title": template.vulnerability_type,
            "cwe": template.cwe_id,
            "explanation": getattr(template, level, template.intermediate),
            "your_finding": {
                "location": vuln.target.normalized if vuln.target else "Unknown",
                "severity": vuln.severity,
                "confidence": f"{vuln.confidence:.0%}"
            }
        }
        
        if include_detection:
            result["how_to_detect"] = template.how_to_detect
            result["how_to_exploit_safe"] = template.how_to_exploit
        
        if include_remediation:
            result["how_to_fix"] = template.how_to_remediate
            result["how_to_prevent"] = template.how_to_prevent
        
        result["practice"] = {
            "labs": template.practice_labs,
            "further_reading": template.further_reading
        }
        
        result["real_world"] = {
            "similar_bounties": template.bounty_examples,
            "related_vulnerabilities": template.related_vulns
        }
        
        return result


class LLMExplainer:
    """
    Local LLM-based explanation generator.
    
    Uses Ollama (Mistral, Llama 3, etc.) for dynamic, context-aware explanations.
    Falls back to StaticKnowledgeBase if LLM unavailable.
    """
    
    def __init__(self, model: str = "mistral", fallback: bool = True):
        self.model = model
        self.fallback = fallback
        self._static = StaticKnowledgeBase()
        self._available = self._check_ollama()
    
    def _check_ollama(self) -> bool:
        """Check if Ollama is running locally."""
        try:
            result = subprocess.run(
                ["ollama", "list"],
                capture_output=True,
                timeout=5
            )
            return result.returncode == 0 and self.model in result.stdout.decode()
        except (FileNotFoundError, subprocess.TimeoutExpired):
            logger.warning("Ollama not available. Using static knowledge base.")
            return False
    
    def _build_prompt(
        self,
        vuln: Vulnerability,
        level: str,
        persona: Dict[str, Any]
    ) -> str:
        """Construct prompt for LLM."""
        
        evidence_summary = ""
        for ev in vuln.evidence[:3]:  # Top 3 evidence items
            evidence_summary += f"\n- {ev.type}: {str(ev.data)[:200]}"
        
        static_template = self._static.get_template(vuln.name)
        base_knowledge = ""
        if static_template:
            base_knowledge = f"""
Base knowledge about {vuln.name}:
Beginner explanation: {static_template.beginner[:500]}
Intermediate explanation: {static_template.intermediate[:500]}
"""
        
        prompt = f"""You are a cybersecurity educator explaining a bug bounty finding to a {level}-level student.

Vulnerability: {vuln.name}
Severity: {vuln.severity}
Location: {vuln.target.normalized if vuln.target else 'Unknown'}
Description: {vuln.description}

Evidence:{evidence_summary}

{base_knowledge}

Explain this finding to a {level}-level student. Include:
1. What this vulnerability is (in terms they understand)
2. Why it matters in this specific context
3. How they could verify it themselves
4. What the fix would look like

Keep it practical, encouraging, and accurate. Avoid FUD."""
        
        return prompt
    
    def explain(
        self,
        vuln: Vulnerability,
        level: str = "intermediate",
        persona: Optional[Dict[str, Any]] = None
    ) -> Dict[str, str]:
        """
        Generate explanation using LLM or fallback.
        """
        if not self._available or not persona or persona.get("use_static", False):
            return self._static.generate_explanation(vuln, level)
        
        try:
            prompt = self._build_prompt(vuln, level, persona or {})
            
            result = subprocess.run(
                ["ollama", "run", self.model, prompt],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode == 0:
                return {
                    "generated_by": f"ollama:{self.model}",
                    "explanation": result.stdout,
                    "fallback_available": True
                }
            else:
                raise RuntimeError(f"LLM error: {result.stderr}")
                
        except Exception as e:
            logger.error(f"LLM generation failed: {e}")
            if self.fallback:
                return self._static.generate_explanation(vuln, level)
            raise
    
    def interactive_tutorial(
        self,
        vuln_type: str,
        callback: Optional[Callable[[str], None]] = None
    ) -> List[Dict[str, str]]:
        """
        Generate step-by-step interactive tutorial for vulnerability type.
        
        Returns list of steps with checks for understanding.
        """
        template = self._static.get_template(vuln_type)
        if not template:
            return [{"error": f"No tutorial available for {vuln_type}"}]
        
        steps = [
            {
                "step": 1,
                "title": "Understanding the Basics",
                "content": template.beginner,
                "check": "Can you explain this vulnerability to a non-technical friend?",
                "hint": "Use the analogy provided in the explanation."
            },
            {
                "step": 2,
                "title": "Technical Deep Dive",
                "content": template.intermediate,
                "check": "What are the three contexts where this vulnerability can occur?",
                "practical": "Find 3 input fields on a test site and check if they sanitize input."
            },
            {
                "step": 3,
                "title": "Safe Exploitation",
                "content": template.how_to_exploit,
                "warning": "Only test on systems you have permission to test!",
                "check": "Write a safe proof-of-concept that uses alert() instead of malicious code."
            },
            {
                "step": 4,
                "title": "Fixing the Issue",
                "content": template.how_to_remediate,
                "check": "What encoding function would you use for HTML context?",
                "code_challenge": "Rewrite a vulnerable code snippet securely."
            },
            {
                "step": 5,
                "title": "Real-World Practice",
                "content": "Apply what you learned",
                "labs": template.practice_labs,
                "bounty_examples": template.bounty_examples,
                "check": "Complete at least one practice lab before reporting this finding."
            }
        ]
        
        return steps


class EducationalReportGenerator:
    """
    Generate reports that teach, not just inform.
    """
    
    def __init__(self, explainer: Optional[LLMExplainer] = None):
        self.explainer = explainer or LLMExplainer()
        self._static = StaticKnowledgeBase()
    
    def generate_learning_report(
        self,
        vuln: Vulnerability,
        student_level: str = "intermediate"
    ) -> Dict[str, Any]:
        """
        Full educational report for a single finding.
        """
        explanation = self.explainer.explain(vuln, student_level)
        tutorial = self.explainer.interactive_tutorial(vuln.name)
        
        return {
            "finding": {
                "title": vuln.name,
                "severity": vuln.severity,
                "location": vuln.target.normalized if vuln.target else None
            },
            "education": explanation,
            "tutorial": tutorial,
            "next_steps": {
                "practice": explanation.get("practice", {}).get("labs", []),
                "read": explanation.get("practice", {}).get("further_reading", []),
                "similar_findings": explanation.get("real_world", {}).get("similar_bounties", [])
            },
            "report_template": self._generate_hackerone_template(vuln, explanation)
        }
    
    def _generate_hackerone_template(
        self,
        vuln: Vulnerability,
        explanation: Dict[str, str]
    ) -> str:
        """Generate HackerOne-style report with educational annotations."""
        
        template = f"""## Summary
{explanation.get('explanation', vuln.description)}

## Steps to Reproduce
1. Navigate to {vuln.target.normalized if vuln.target else 'the vulnerable endpoint'}
2. {explanation.get('how_to_detect', 'Enter the payload in the vulnerable field')}
3. Observe the vulnerability

## Impact
{explanation.get('why_it_matters', 'This vulnerability allows attackers to compromise user data.')}

## Remediation
{explanation.get('how_to_fix', 'Implement proper input validation and output encoding.')}

## References
{chr(10).join(explanation.get('practice', {}).get('further_reading', []))}

---
*This report was generated with educational assistance from BBOS (Bug Bounty OS)*
*Learning resources: {', '.join(explanation.get('practice', {}).get('labs', [])[:2])}*
"""
        return template
    
    def generate_curriculum(
        self,
        findings: List[Vulnerability],
        student_level: str = "beginner"
    ) -> Dict[str, Any]:
        """
        Generate personalized learning curriculum based on findings.
        
        "You found 3 XSS variants. Here's your learning path..."
        """
        # Group by vulnerability type
        by_type: Dict[str, List[Vulnerability]] = {}
        for v in findings:
            by_type.setdefault(v.name, []).append(v)
        
        curriculum = {
            "student_level": student_level,
            "total_findings": len(findings),
            "unique_vulnerability_types": len(by_type),
            "learning_path": []
        }
        
        for vuln_type, vulns in sorted(by_type.items(), key=lambda x: len(x[1]), reverse=True):
            template = self._static.get_template(vuln_type)
            
            curriculum["learning_path"].append({
                "vulnerability_type": vuln_type,
                "instances_found": len(vulns),
                "priority": "High" if any(v.severity in ["critical", "high"] for v in vulns) else "Medium",
                "estimated_learning_time": "2-4 hours",
                "resources": template.practice_labs if template else [],
                "mastery_check": f"Find and report a {vuln_type} vulnerability on a practice target"
            })
        
        return curriculum
