#!/usr/bin/env python3
"""
BBOS Command Line Interface

The user-facing entry point. Handles argument parsing,
configuration, and scan execution.
"""

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Optional

from bbos.core.engine import ScanEngine, ScanConfig, scan_target
from bbos.core.models import ProgramScope, Target, TargetType
from bbos.core.education import EducationalReportGenerator
from bbos.core.plugin import PluginRegistry


def create_parser() -> argparse.ArgumentParser:
    """Define CLI argument structure."""
    parser = argparse.ArgumentParser(
        prog="bbos",
        description="Bug Bounty OS - Learn while you hack",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  bbos scan https://example.com --level beginner
  bbos scan target.com --scope scope.yaml --output report.json
  bbos plugins list
  bbos education xss --level expert

For more help: https://github.com/TWTech87/bbos
        """
    )
    
    subparsers = parser.add_subparsers(dest="command", help="Available commands")
    
    # Scan command
    scan_parser = subparsers.add_parser("scan", help="Scan a target")
    scan_parser.add_argument("target", help="Target URL, IP, or file")
    scan_parser.add_argument(
        "--scope", "-s",
        type=Path,
        help="Scope definition file (YAML)"
    )
    scan_parser.add_argument(
        "--output", "-o",
        type=Path,
        help="Output file (JSON)"
    )
    scan_parser.add_argument(
        "--level", "-l",
        default="intermediate",
        choices=["beginner", "intermediate", "advanced", "expert"],
        help="Educational explanation level"
    )
    scan_parser.add_argument(
        "--recon", "-r",
        action="store_true",
        help="Enable reconnaissance phase"
    )
    scan_parser.add_argument(
        "--no-scan",
        action="store_true",
        help="Skip vulnerability scanning (recon only)"
    )
    
    # Plugins command
    plugins_parser = subparsers.add_parser("plugins", help="Manage plugins")
    plugins_sub = plugins_parser.add_subparsers(dest="plugins_command")
    
    plugins_sub.add_parser("list", help="List installed plugins")
    plugins_sub.add_parser("install", help="Install a plugin").add_argument("name")
    plugins_sub.add_parser("remove", help="Remove a plugin").add_argument("name")
    
    # Education command
    edu_parser = subparsers.add_parser("education", help="Learn about vulnerabilities")
    edu_parser.add_argument("topic", help="Vulnerability type (xss, sqli, idor, etc.)")
    edu_parser.add_argument(
        "--level", "-l",
        default="beginner",
        choices=["beginner", "intermediate", "advanced", "expert"]
    )
    
    # Config command
    config_parser = subparsers.add_parser("config", help="Show configuration")
    
    return parser


def load_scope(path: Path) -> Optional[ProgramScope]:
    """Load scope from YAML file."""
    try:
        import yaml
        with open(path) as f:
            data = yaml.safe_load(f)
        return ProgramScope(**data)
    except Exception as e:
        print(f"Error loading scope file: {e}", file=sys.stderr)
        return None


async def cmd_scan(args) -> int:
    """Execute scan command."""
    print(f"BBOS Scan")
    print(f"Target: {args.target}")
    print(f"Level: {args.level}")
    print("-" * 40)
    
    # Load scope if provided
    scope = None
    if args.scope:
        scope = load_scope(args.scope)
        if not scope:
            return 1
    
    # Build config
    config = ScanConfig(
        enable_recon=args.recon,
        enable_scanning=not args.no_scan,
        explanation_level=args.level
    )
    
    # Execute scan
    try:
        result = await scan_target(
            args.target,
            scope=scope,
            **config.to_dict()
        )
    except Exception as e:
        print(f"Scan failed: {e}", file=sys.stderr)
        return 1
    
    # Display results
    print(f"\nPhase: {result.current_phase.name}")
    print(f"Duration: {result.duration_seconds:.2f}s")
    print(f"Plugins executed: {len(result.plugins_executed)}")
    print(f"Vulnerabilities found: {len(result.vulnerabilities)}")
    
    if result.plugins_failed:
        print(f"\nFailed plugins: {', '.join(result.plugins_failed.keys())}")
    
    # Educational output
    if result.vulnerabilities:
        print("\n" + "=" * 40)
        print("FINDINGS")
        print("=" * 40)
        
        gen = EducationalReportGenerator()
        
        for i, vuln in enumerate(result.vulnerabilities, 1):
            print(f"\n[{i}] {vuln.name}")
            print(f"    Severity: {vuln.severity}")
            print(f"    Location: {vuln.target.normalized if vuln.target else 'Unknown'}")
            
            # Show educational snippet
            report = gen.generate_learning_report(vuln, args.level)
            explanation = report["education"].get("explanation", "")[:200]
            print(f"    Learn: {explanation}...")
            
            # Show bounty potential
            bounties = report.get("real_world", {}).get("similar_bounties", [])
            if bounties:
                example = bounties[0]
                print(f"    Paid: {example.get('payout', 'N/A')} ({example.get('program', 'Unknown')})")
    
    else:
        print("\nNo vulnerabilities found.")
        print("\nTIP: Install plugins to enable detection:")
        print("  bbos plugins install nuclei-templates")
        print("  bbos plugins install custom-scanner")
        print("\nOr learn about vulnerabilities:")
        print("  bbos education xss")
    
    # Save output if requested
    if args.output:
        with open(args.output, 'w') as f:
            json.dump(result.to_dict(), f, indent=2)
        print(f"\nReport saved: {args.output}")
    
    return 0


def cmd_plugins(args) -> int:
    """Execute plugins command."""
    registry = PluginRegistry()
    
    if args.plugins_command == "list":
        plugins = registry.list_plugins()
        if not plugins:
            print("No plugins installed.")
            print("\nInstall plugins:")
            print("  bbos plugins install nuclei-templates")
            return 0
        
        print("Installed plugins:")
        for name, info in plugins.items():
            print(f"  {name} v{info['version']}")
            print(f"    {info['description'][:60]}...")
            print(f"    Categories: {', '.join(info['categories'])}")
    
    elif args.plugins_command == "install":
        print(f"Installing plugin: {args.name}")
        print("NOTE: Plugin installation not yet implemented.")
        print("Manual installation: pip install bbos-plugin-{name}")
    
    elif args.plugins_command == "remove":
        print(f"Removing plugin: {args.name}")
        print("NOTE: Plugin removal not yet implemented.")
    
    else:
        print("Usage: bbos plugins [list|install|remove]")
        return 1
    
    return 0


def cmd_education(args) -> int:
    """Execute education command."""
    from bbos.core.education import StaticKnowledgeBase
    
    kb = StaticKnowledgeBase()
    template = kb.get_template(args.topic)
    
    if not template:
        print(f"Unknown topic: {args.topic}")
        print(f"Available: xss, sqli, idor, csrf, ssrf, lfi, rce")
        return 1
    
    print(f"\n{'='*60}")
    print(f"{template.vulnerability_type}")
    print(f"{'='*60}")
    
    explanation = getattr(template, args.level, template.intermediate)
    print(f"\n{explanation}")
    
    print(f"\n{'-'*60}")
    print("DETECTION")
    print(f"{'-'*60}")
    print(template.how_to_detect)
    
    print(f"\n{'-'*60}")
    print("REMEDIATION")
    print(f"{'-'*60}")
    print(template.how_to_remediate)
    
    if template.bounty_examples:
        print(f"\n{'-'*60}")
        print("REAL BOUNTIES")
        print(f"{'-'*60}")
        for ex in template.bounty_examples[:3]:
            print(f"  {ex['program']}: {ex['payout']} - {ex['title']}")
    
    print(f"\n{'-'*60}")
    print("PRACTICE LABS")
    print(f"{'-'*60}")
    for lab in template.practice_labs:
        print(f"  - {lab}")
    
    return 0


def cmd_config(args) -> int:
    """Show configuration."""
    import bbos
    
    print("BBOS Configuration")
    print(f"Version: 0.1.0-alpha")
    print(f"Python: {sys.version.split()[0]}")
    print(f"Location: {Path(bbos.__file__).parent}")
    
    print("\nPlugin directories:")
    print(f"  System: {Path.home() / '.bbos' / 'plugins'}")
    print(f"  Project: ./bbos_plugins/")
    
    print("\nDefault settings:")
    config = ScanConfig()
    for key, value in config.to_dict().items():
        print(f"  {key}: {value}")
    
    return 0


def main() -> int:
    """Main entry point."""
    parser = create_parser()
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return 1
    
    # Route to appropriate handler
    if args.command == "scan":
        return asyncio.run(cmd_scan(args))
    elif args.command == "plugins":
        return cmd_plugins(args)
    elif args.command == "education":
        return cmd_education(args)
    elif args.command == "config":
        return cmd_config(args)
    
    return 0


if __name__ == "__main__":
    sys.exit(main())
