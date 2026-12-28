from __future__ import annotations

import shutil
from typing import Any, Dict, List
import httpx
from fastapi import APIRouter, Depends

from app.config import settings
from app.routers.auth import get_current_user, require_role

router = APIRouter()


@router.get("/agents")
async def get_agents_status():
    """Report native readiness; hosted provider settings never enable inference."""
    from pathlib import Path
    from native_intelligence.runtime import LocalFindingClassifierRuntime

    native_ready = False
    native_model = "no trained local artifact"
    if all((
        settings.native_classifier_artifact_path,
        settings.native_classifier_artifact_sha256,
        settings.native_classifier_model_version,
    )):
        try:
            runtime = LocalFindingClassifierRuntime(
                artifact_path=Path(settings.native_classifier_artifact_path),
                artifact_sha256=settings.native_classifier_artifact_sha256,
                model_version=settings.native_classifier_model_version,
            )
            native_ready = runtime.describe().ready
            native_model = settings.native_classifier_model_version
        except Exception:
            native_ready = False
            native_model = "configured artifact unavailable"

    agents = [
        {
            "id": "vulnerability_agent",
            "name": "Vulnerability Agent",
            "role": "Parser & Classifier",
            "description": "Normalizes scanner observations deterministically; the packaged native CWE classifier adds shadow predictions linked to tool output without changing findings.",
            "status": "active",
            "prompt_file": "vulnerability_analysis.txt"
        },
        {
            "id": "remediation_agent",
            "name": "Remediation Agent",
            "role": "Fix Advisor",
            "description": "Generated remediation guidance is unavailable until a suitable local task model is trained and evaluated.",
            "status": "inactive",
            "prompt_file": "remediation_advice.txt"
        },
        {
            "id": "risk_scoring_agent",
            "name": "Risk Scoring Agent",
            "role": "CVSS Calculator",
            "description": "Uses the existing deterministic CVSS fallback; learned risk prioritization is not yet integrated.",
            "status": "active",
            "prompt_file": "risk_scoring.txt"
        },
        {
            "id": "report_agent",
            "name": "Report Agent",
            "role": "Executive Summarizer",
            "description": "Builds structured reports with deterministic summary fallback; native report generation is not yet available.",
            "status": "active",
            "prompt_file": "report_generation.txt"
        },
        {
            "id": "shannon_agent",
            "name": "Shannon Agent",
            "role": "Entropy Analyzer & Secrets Detector",
            "description": "Calculates Shannon Entropy alongside regex rules to identify exposed high-entropy secrets (API keys, private keys, authentication tokens) in probed files or HTTP responses.",
            "status": "active",
            "prompt_file": ""
        },
        {
            "id": "exploit_agent",
            "name": "Exploit Agent",
            "role": "Exploit Stage Vulnerability Auditor & Verifier",
            "description": "Runs authorized safe probes and confirms only candidates supported by matching probe evidence.",
            "status": "active",
            "prompt_file": "exploit_verification.txt"
        },
        {
            "id": "passive_discovery_agent",
            "name": "Passive Discovery Agent",
            "role": "Passive Asset Discovery Planner",
            "description": "Plans passive Subfinder and Amass discovery; discovered assets do not expand scan scope automatically.",
            "status": "active",
            "prompt_file": ""
        },
        {
            "id": "network_mapping_agent",
            "name": "Network Mapping Agent",
            "role": "Bounded Network Scan Planner",
            "description": "Applies bounded Naabu and Nmap profiles to the declared target and keeps runtime rate and timeout limits.",
            "status": "active",
            "prompt_file": ""
        },
        {
            "id": "web_mapping_agent",
            "name": "Web Mapping Agent",
            "role": "Web Surface Scan Planner",
            "description": "Plans low-impact HTTP probing, technology fingerprinting, and passive crawling within authorized origins.",
            "status": "active",
            "prompt_file": ""
        },
        {
            "id": "vulnerability_scanning_agent",
            "name": "Vulnerability Scanning Agent",
            "role": "Curated Vulnerability Scan Planner",
            "description": "Plans curated, non-destructive checks and leaves candidate validation to evidence-based deterministic controls.",
            "status": "active",
            "prompt_file": ""
        },
        {
            "id": "controlled_exploitation_agent",
            "name": "Controlled Exploitation Agent",
            "role": "Gated Exploitation Planner",
            "description": "Requires explicit exploitation opt-in and the existing per-stage operator approval and safety gates.",
            "status": "active",
            "prompt_file": ""
        },
        {
            "id": "scope_writing_agent",
            "name": "Scope Writing Agent",
            "role": "Authorized Target Scope Drafter",
            "description": "Drafts a narrow target scope and exclusions; it never asserts authorization, starts a scan, or adds discovered hosts.",
            "status": "active",
            "prompt_file": ""
        }
    ]

    return {
        "active_provider": "native",
        "active_model": native_model,
        "provider_configured": native_ready,
        "openai_configured": False,
        "claude_configured": False,
        "ollama_configured": False,
        "native_classifier_ready": native_ready,
        "native_classifier_shadow_enabled": settings.native_classifier_shadow_enabled,
        "agents": agents
    }


@router.get("/tools")
async def get_tools_status():
    """Retrieve installation status, execution mode, and capability metadata for security tools."""
    tools = [
        {
            "id": "subfinder",
            "name": "Subfinder",
            "phase": "Reconnaissance",
            "description": "Discovers active subdomains using passive OSINT sources.",
            "binary": "subfinder",
            "fallback_implemented": True,
            "docker_image": settings.subfinder_docker_image,
        },
        {
            "id": "amass",
            "name": "Amass",
            "phase": "Reconnaissance",
            "description": "Performs DNS mapping and OSINT-based subdomain enumeration.",
            "binary": "amass",
            "fallback_implemented": True,
            "docker_image": None,
        },
        {
            "id": "naabu",
            "name": "Naabu",
            "phase": "Reconnaissance",
            "description": "Fast port scanner using TCP/UDP SYN probes.",
            "binary": "naabu",
            "fallback_implemented": True,
            "docker_image": None,
        },
        {
            "id": "nmap",
            "name": "Nmap",
            "phase": "Reconnaissance",
            "description": "Standard port scanner, service detection, and scripting engine.",
            "binary": "nmap",
            "fallback_implemented": True,
            "docker_image": settings.nmap_docker_image,
        },
        {
            "id": "httpx_probe",
            "name": "httpx-probe",
            "phase": "Reconnaissance",
            "description": "HTTP probing tool to identify web technologies, titles, and live endpoints.",
            "binary": "httpx",
            "fallback_implemented": True,
            "docker_image": None,
        },
        {
            "id": "whatweb",
            "name": "WhatWeb",
            "phase": "Reconnaissance",
            "description": "Technology fingerprinting of content management systems, plugins, and servers.",
            "binary": "whatweb",
            "fallback_implemented": True,
            "docker_image": None,
        },
        {
            "id": "nuclei",
            "name": "Nuclei",
            "phase": "Vulnerability Scanning",
            "description": "Fast, template-based vulnerability scanner for web targets.",
            "binary": "nuclei",
            "fallback_implemented": False,
            "docker_image": settings.nuclei_docker_image,
        },
        {
            "id": "nikto",
            "name": "Nikto",
            "phase": "Vulnerability Scanning",
            "description": "Scans web servers for outdated software, common misconfigurations, and dangerous paths.",
            "binary": "nikto",
            "fallback_implemented": True,
            "docker_image": settings.nikto_docker_image,
        },
        {
            "id": "dalfox",
            "name": "Dalfox",
            "phase": "Vulnerability Scanning",
            "description": "Detects Cross-Site Scripting (XSS) vulnerabilities via active injection.",
            "binary": "dalfox",
            "fallback_implemented": True,
            "docker_image": None,
        },
        {
            "id": "zap",
            "name": "OWASP ZAP",
            "phase": "Vulnerability Scanning",
            "description": "Orchestrates active and passive vulnerability analysis using OWASP ZAP API.",
            "binary": "zap-api",
            "fallback_implemented": True,
            "docker_image": None,
        },
        {
            "id": "sqlmap",
            "name": "SQLmap",
            "phase": "Exploitation",
            "description": "Automated SQL injection detection and database takeover tool.",
            "binary": "sqlmap",
            "fallback_implemented": True,
            "docker_image": settings.sqlmap_docker_image,
        }
    ]

    execution_mode = settings.tool_execution_mode
    results = []

    for tool in tools:
        binary_path = None
        is_installed = False

        if tool["id"] == "zap":
            try:
                async with httpx.AsyncClient(timeout=1.5) as client:
                    resp = await client.get(settings.zap_base_url)
                    is_installed = resp.status_code < 500
                    binary_path = settings.zap_base_url
            except Exception:
                is_installed = False
        else:
            binary_name = tool["binary"]
            found_path = shutil.which(binary_name)
            if found_path:
                is_installed = True
                binary_path = found_path

        # Determine status classification
        if is_installed:
            status = "available"
        elif execution_mode == "docker" and tool["docker_image"]:
            status = "available"  # Available via container running
        elif tool["fallback_implemented"]:
            status = "fallback"
        else:
            status = "missing"

        results.append({
            "id": tool["id"],
            "name": tool["name"],
            "phase": tool["phase"],
            "description": tool["description"],
            "binary": tool["binary"],
            "execution_mode": "docker" if (execution_mode == "docker" and tool["docker_image"]) else "subprocess",
            "docker_image": tool["docker_image"],
            "status": status,
            "binary_path": binary_path,
            "fallback_implemented": tool["fallback_implemented"]
        })

    return {
        "execution_mode": execution_mode,
        "tools": results
    }


@router.post("/clear-history")
async def clear_history(current_user: Dict[str, Any] = Depends(require_role("admin"))):
    """Delete all documents in scans, findings, reports, and raw_findings collections to clear database history."""
    from app.database import get_db
    db = get_db()

    collections = ["scans", "findings", "reports", "raw_findings"]
    purged_counts = {}

    for coll in collections:
        result = await db[coll].delete_many({})
        purged_counts[coll] = result.deleted_count

    return {
        "status": "success",
        "message": "Scan history cleared successfully",
        "purged_counts": purged_counts
    }

