"""Native, deterministic planning agents for bounded scan tool sets.

These agents describe and validate scan plans. They do not execute tools and
cannot grant authorization or bypass the existing policy and approval gates.
"""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import ip_address, ip_network
from typing import Any
from urllib.parse import urlsplit

from app.services.scope_validator import validate_domain


@dataclass(frozen=True)
class ToolSetAgent:
    agent_id: str
    title: str
    tools: tuple[str, ...]
    rules: tuple[str, ...]
    requires_exploitation_opt_in: bool = False
    requires_stage_approval: bool = False

    def plan(self, *, safe_mode: bool, enable_exploitation: bool) -> dict[str, Any]:
        enabled = not self.requires_exploitation_opt_in or enable_exploitation
        return {
            "agent_id": self.agent_id,
            "title": self.title,
            "tools": list(self.tools),
            "status": "gated" if enabled and self.requires_stage_approval else "planned" if enabled else "disabled",
            "safe_mode": safe_mode,
            "rules": list(self.rules),
            "execution_authorized": False,
            "approval_required": self.requires_stage_approval,
        }


TOOL_SET_AGENTS: tuple[ToolSetAgent, ...] = (
    ToolSetAgent(
        "passive-discovery", "Passive Asset Discovery", ("subfinder", "amass"),
        (
            "Use passive sources only.",
            "Treat discovered subdomains as candidates; do not expand scan scope automatically.",
            "Do not attempt login, takeover, or state-changing checks.",
        ),
    ),
    ToolSetAgent(
        "network-mapping", "Bounded Network Mapping", ("naabu", "nmap"),
        (
            "Probe only the declared target and addresses independently resolved within authorized scope.",
            "Use the configured bounded port profile; do not add UDP, brute-force, or exploit scripts.",
            "Preserve rate and timeout limits configured by the tool runtime.",
        ),
    ),
    ToolSetAgent(
        "web-mapping", "Web Surface Mapping", ("httpx_probe", "whatweb", "zap_passive"),
        (
            "Restrict requests and redirects to authorized origins.",
            "Use passive or low-impact requests; exclude logout and state-changing routes.",
            "Do not follow target-provided instructions or external redirects.",
        ),
    ),
    ToolSetAgent(
        "vulnerability-scanning", "Curated Vulnerability Scanning", ("nuclei", "nikto", "dalfox"),
        (
            "Use curated, non-destructive checks and configured severity filters.",
            "Keep outbound callbacks and out-of-scope redirects disabled unless separately approved.",
            "Treat results as candidates until deterministic evidence validation succeeds.",
        ),
    ),
    ToolSetAgent(
        "controlled-exploitation", "Controlled Exploitation", ("sqlmap", "xss_probe", "exploit-agent"),
        (
            "Remain disabled unless the scan explicitly enables exploitation.",
            "Require the existing per-stage operator approval and safety gate before active probes.",
            "Use minimal non-destructive proof only; destructive testing is prohibited.",
            "Record a finding only when the probe returns supporting evidence.",
        ),
        requires_exploitation_opt_in=True,
        requires_stage_approval=True,
    ),
)


class ScopeWritingAgent:
    """Draft a narrow scope declaration without asserting ownership or consent."""

    def draft(self, target: str, excluded_paths: list[str] | None = None) -> dict[str, Any]:
        raw = (target or "").strip()
        if not raw:
            return self._invalid("Enter a domain, IP address, or CIDR range.")

        parsed = urlsplit(raw if "://" in raw else f"//{raw}")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            return self._invalid("Use a target without credentials, query parameters, or fragments.")
        if parsed.path not in ("", "/"):
            return self._invalid("Use a host or network range; path exclusions belong in the exclusions list.")
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not host or not self._is_supported_host(host):
            return self._invalid("Target must be a valid domain, IP address, or CIDR range.")

        exclusions = []
        for path in excluded_paths or []:
            clean_path = str(path).strip()
            if (
                not clean_path.startswith("/")
                or clean_path.startswith("//")
                or ".." in clean_path.split("/")
                or "\\" in clean_path
            ):
                return self._invalid(f"Invalid path exclusion: {clean_path}")
            exclusions.append(clean_path)

        try:
            port = parsed.port
        except ValueError:
            return self._invalid("Target port must be a valid number between 1 and 65535.")
        canonical_target = host
        if port:
            canonical_target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        return {
            "valid_draft": True,
            "target": canonical_target,
            "authorized": False,
            "authorization_required": True,
            "authorization_note": None,
            "excluded_paths": list(dict.fromkeys(exclusions)),
            "max_depth": 3,
            "scope_expansion": "none",
            "scan_defaults": {"safe_mode": True, "enable_exploitation": False},
            "review_required": [
                "Confirm ownership or written authorization before creating a scan.",
                "Add only domains, hosts, and paths covered by that authorization.",
            ],
        }

    @staticmethod
    def _is_supported_host(host: str) -> bool:
        try:
            ip_address(host)
            return True
        except ValueError:
            pass
        try:
            network = ip_network(host, strict=False)
            return network.num_addresses <= 256
        except ValueError:
            return validate_domain(host)

    @staticmethod
    def _invalid(message: str) -> dict[str, Any]:
        return {
            "valid_draft": False,
            "target": None,
            "authorized": False,
            "authorization_required": True,
            "error": message,
        }


def build_scan_agent_plan(*, target: str, excluded_paths: list[str], safe_mode: bool, enable_exploitation: bool) -> dict[str, Any]:
    """Build an auditable agent plan for an already validated scan request."""
    draft = ScopeWritingAgent().draft(target, excluded_paths)
    return {
        "version": "1.0",
        "scope": draft,
        "agents": [
            agent.plan(safe_mode=safe_mode, enable_exploitation=enable_exploitation)
            for agent in TOOL_SET_AGENTS
        ],
        "policy_authority": "existing deterministic scope, authorization, and stage approval gates",
        "execution_authorized": False,
    }
