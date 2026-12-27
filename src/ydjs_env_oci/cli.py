"""
OCI Local Control Plane CLI Manager (ydjs_env_oci.cli).

Validates the local Oracle Cloud Infrastructure (OCI) CLI environment,
configuration file, and live IAM authentication, then provides a unified
tenancy audit, bidirectional ~/.ssh and ~/.oci key synchronization,
tier-adaptive 2-VCN / 4-VM guided provisioning, Local VCN Peering,
OCI Bastion multi-workstation SSH enrollment, online boot-volume expansion,
and chained VCN/VM teardown across a strict five-layer architecture.
"""

from __future__ import annotations

import argparse
import calendar
import configparser
import datetime
import hashlib
import ipaddress
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from abc import ABC, abstractmethod
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, Generic, List, Optional, Sequence, Tuple, TypeVar

import questionary
from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table

T = TypeVar("T")

# [Protocol, API, and Reference Constants]
#
# Standard IANA IP protocol numbers (RFC 790), OCI Compute power actions,
# SSH key discovery exclusions, and official architectural reference URLs.
PROTOCOL_LABELS: Dict[str, str] = {
    "6": "TCP",
    "17": "UDP",
    "1": "ICMP",
    "58": "ICMPv6",
    "all": "ALL",
}

POWER_ACTIONS: List[str] = [
    "START",
    "STOP",
    "SOFTSTOP",
    "RESET",
    "SOFTRESET",
    "DIAGNOSTICREBOOT",
    "REBOOTMIGRATE",
]

IPV4_DEFAULT_ROUTE = "0.0.0.0/0"  # RFC 791 default IPv4 gateway route
SSH_NON_KEY_FILES = {"config", "known_hosts", "known_hosts.old", "authorized_keys"}
TWELVE_FACTOR_PARITY_URL = "https://12factor.net/dev-prod-parity"
PUBLIC_IP_ECHO_URLS: Tuple[str, ...] = (
    "https://checkip.amazonaws.com",
    "https://api.ipify.org",
)
VALID_SSH_USERS = {"opc", "ubuntu", "ec2-user"}

# Private sentinel separating Cancel from any valid payload including None
_CANCEL_SENTINEL = object()
MAX_DASHBOARD_EXTRA_ROWS = 5


class ComplianceStatus(str, Enum):
    """Typed compliance classification for guided and custom or paid cloud resources."""

    OK = "OK"
    OPEN = "OPEN"
    CUSTOM = "CUSTOM"
    VIOLATION = "VIOLATION"


class WorkflowRowKind(str, Enum):
    """Typed discriminator separating guided, extra, and overflow-summary rows cleanly."""

    GUIDED_VCN = "GUIDED_VCN"
    EXTRA_VCN = "EXTRA_VCN"
    GUIDED_VM = "GUIDED_VM"
    EXTRA_VM = "EXTRA_VM"
    SUMMARY = "SUMMARY"


@dataclass(frozen=True)
class WorkflowTableRow:
    """Strongly typed row model rendered inside Table 2 of the Always Free dashboard."""

    kind: WorkflowRowKind
    slot_label: str
    framed_target: str
    actual_state: str
    status: ComplianceStatus
    detail: str


class RuleScopeKind(str, Enum):
    """Recommended network exposure scope for a security rule preset."""

    PUBLIC = "PUBLIC"
    WORKSTATION = "WORKSTATION"
    VCN_INTERNAL = "VCN_INTERNAL"


class SecurityTargetScope(str, Enum):
    """Official OCI virtual firewall layer and workload role scope."""

    SUBNET_BASELINE = "SUBNET_BASELINE"
    NSG_ADMIN = "NSG_ADMIN"
    NSG_WEB = "NSG_WEB"
    NSG_DB = "NSG_DB"
    NSG_GAME = "NSG_GAME"
    NSG_WORKLOAD = "NSG_WORKLOAD"


SECURITY_TARGET_SCOPE_LABELS: Dict[SecurityTargetScope, str] = {
    SecurityTargetScope.SUBNET_BASELINE: "Subnet Baseline (Security List)",
    SecurityTargetScope.NSG_ADMIN: "Admin NSG",
    SecurityTargetScope.NSG_WEB: "Web Workload NSG",
    SecurityTargetScope.NSG_DB: "DB Workload NSG",
    SecurityTargetScope.NSG_GAME: "Game Workload NSG",
    SecurityTargetScope.NSG_WORKLOAD: "General Workload NSG",
}

WORKLOAD_NSG_TEMPLATES: Tuple[Tuple[str, str], ...] = (
    ("nsg-web", "Web & Reverse Proxy (HTTPS, HTTP, HTTP/3, Alt-HTTP)"),
    ("nsg-db", "Databases & Caches (PostgreSQL, MySQL, MongoDB, Valkey, CouchDB, Oracle)"),
    ("nsg-game", "Game Servers (Minecraft Java, Bedrock UDP, Geyser NetherNet TCP)"),
    ("nsg-app", "General Workload NSG (all Web, DB, Game, and Admin workload rules)"),
)


@dataclass(frozen=True)
class SecurityRulePreset:
    """Official IANA or vendor port and security-scope preset for vcn-secrules framing."""

    category: str
    service_name: str
    protocol: str
    port: int
    default_scope: RuleScopeKind
    description: str
    sensitive: bool = False
    target_layer: str = "workload_nsg"


@dataclass(frozen=True)
class RuleToggleItem:
    """Declarative multi-select checkbox entry representing one preset or existing ingress rule."""

    key: str
    section: str
    label: str
    protocol: str
    port: int
    source_cidr: str
    description: str
    initially_checked: bool
    disabled_reason: Optional[str] = None
    existing_rule_id: Optional[str] = None
    existing_rule: Optional[Dict[str, Any]] = None
    sensitive: bool = False


# [Official IANA, OCI, and Vendor Port Security Presets]
#
# Standard subnet baseline and workload ports paired with least-privilege default CIDRs
# and official OCI placement layers (Security List vs. role-based NSG).
SECURITY_RULE_PRESETS: Tuple[SecurityRulePreset, ...] = (
    # Subnet Baseline (Security List - applies to all VNICs in subnet per OCI Securing Networking)
    SecurityRulePreset(
        "Base",
        "Internal VCN Ping (Health)",
        "icmp",
        8,
        RuleScopeKind.VCN_INTERNAL,
        "ICMP Ping - Internal VCN Health Checks",
        target_layer="subnet_baseline",
    ),
    # Web & Reverse Proxy (NSG)
    SecurityRulePreset("Web", "HTTPS", "tcp", 443, RuleScopeKind.PUBLIC, "HTTPS - Public TLS Web Traffic"),
    SecurityRulePreset("Web", "HTTP", "tcp", 80, RuleScopeKind.PUBLIC, "HTTP - Public Web / ACME Redirect"),
    SecurityRulePreset("Web", "HTTP/3 (QUIC)", "udp", 443, RuleScopeKind.PUBLIC, "HTTP/3 (QUIC) - Public TLS Web Transport"),
    SecurityRulePreset("Web", "Alt-HTTP / Jenkins / Dev Proxy", "tcp", 8080, RuleScopeKind.VCN_INTERNAL, "Alt-HTTP - App / Jenkins / Reverse Proxy"),
    # Databases & Caches (NSG - never 0.0.0.0/0 by default per CIS and vendor security guides)
    SecurityRulePreset("DB", "PostgreSQL", "tcp", 5432, RuleScopeKind.VCN_INTERNAL, "PostgreSQL - RDBMS (VCN Internal)", sensitive=True),
    SecurityRulePreset("DB", "MySQL / MariaDB", "tcp", 3306, RuleScopeKind.VCN_INTERNAL, "MySQL / MariaDB - RDBMS (VCN Internal)", sensitive=True),
    SecurityRulePreset("DB", "MongoDB", "tcp", 27017, RuleScopeKind.VCN_INTERNAL, "MongoDB - Document NoSQL (VCN Internal)", sensitive=True),
    SecurityRulePreset("DB", "Valkey / Redis", "tcp", 6379, RuleScopeKind.VCN_INTERNAL, "Valkey / Redis - Key-Value Cache (VCN Internal)", sensitive=True),
    SecurityRulePreset("DB", "CouchDB", "tcp", 5984, RuleScopeKind.VCN_INTERNAL, "CouchDB - Document NoSQL (VCN Internal)", sensitive=True),
    SecurityRulePreset("DB", "Oracle Database (SQL*Net)", "tcp", 1521, RuleScopeKind.VCN_INTERNAL, "Oracle Database - SQL*Net Listener (VCN Internal)", sensitive=True),
    # Game Servers (NSG)
    SecurityRulePreset("Game", "Minecraft Java Edition", "tcp", 25565, RuleScopeKind.PUBLIC, "Minecraft Java Edition - Game Server"),
    SecurityRulePreset("Game", "Minecraft Bedrock Edition", "udp", 19132, RuleScopeKind.PUBLIC, "Minecraft Bedrock Edition - Game Server"),
    SecurityRulePreset("Game", "Minecraft Bedrock (NetherNet)", "tcp", 19132, RuleScopeKind.PUBLIC, "Geyser NetherNet - Bedrock TCP Signaling"),
    # Administration, VPN & Monitoring (Admin NSG)
    SecurityRulePreset("Admin", "SSH Remote Management", "tcp", 22, RuleScopeKind.WORKSTATION, "SSH - Workstation Management", sensitive=True),
    SecurityRulePreset("Admin", "WireGuard VPN", "udp", 51820, RuleScopeKind.PUBLIC, "WireGuard - Encrypted VPN Tunnel"),
    SecurityRulePreset("Admin", "Cockpit / Prometheus", "tcp", 9090, RuleScopeKind.WORKSTATION, "Cockpit / Prometheus - Admin & Metrics", sensitive=True),
    SecurityRulePreset("Admin", "Grafana / Dev Dashboard", "tcp", 3000, RuleScopeKind.WORKSTATION, "Grafana / Dev Dashboard - Monitoring UI"),
)

_PRESET_BY_PROTO_PORT: Dict[Tuple[str, int], SecurityRulePreset] = {
    (p.protocol.lower(), p.port): p for p in SECURITY_RULE_PRESETS
}
SENSITIVE_PUBLIC_PORTS = {p.port for p in SECURITY_RULE_PRESETS if p.sensitive}


def classify_security_target_scope(target_type: str, display_name: str) -> SecurityTargetScope:
    """Classify an OCI Security List or NSG into its official network security scope."""
    if target_type == "sl":
        return SecurityTargetScope.SUBNET_BASELINE
    low = (display_name or "").strip().lower()
    if "admin" in low or "ssh" in low:
        return SecurityTargetScope.NSG_ADMIN
    if low.startswith("nsg-web") or "-web" in low or low.endswith("web"):
        return SecurityTargetScope.NSG_WEB
    if low.startswith("nsg-db") or "-db" in low or low.endswith("db"):
        return SecurityTargetScope.NSG_DB
    if low.startswith("nsg-game") or "-game" in low or low.endswith("game"):
        return SecurityTargetScope.NSG_GAME
    return SecurityTargetScope.NSG_WORKLOAD


def _recommended_nsg_for_category(category: str) -> str:
    return {
        "Web": "nsg-web",
        "DB": "nsg-db",
        "Game": "nsg-game",
        "Admin": "nsg-ssh-admin",
    }.get(category, "workload NSG")


def evaluate_preset_scope_eligibility(
    preset: SecurityRulePreset, target_scope: SecurityTargetScope
) -> Optional[str]:
    """Return None when preset belongs in target_scope, else a concise policy reason."""
    if target_scope is SecurityTargetScope.SUBNET_BASELINE:
        if preset.target_layer == "subnet_baseline":
            return None
        return f"belongs in {_recommended_nsg_for_category(preset.category)} (workload NSG)"

    if preset.target_layer == "subnet_baseline":
        return "belongs in Security List (subnet baseline)"

    if target_scope is SecurityTargetScope.NSG_WORKLOAD:
        return None

    expected_cat = {
        SecurityTargetScope.NSG_ADMIN: "Admin",
        SecurityTargetScope.NSG_WEB: "Web",
        SecurityTargetScope.NSG_DB: "DB",
        SecurityTargetScope.NSG_GAME: "Game",
    }.get(target_scope)
    if preset.category == expected_cat:
        return None
    return f"use {_recommended_nsg_for_category(preset.category)}"


def is_protected_oci_baseline_rule(rule: Dict[str, Any]) -> Optional[str]:
    """Return lock reason if rule is an OCI required Default Security List baseline rule."""
    if str(rule.get("direction") or "INGRESS").upper() != "INGRESS":
        return None
    if str(rule.get("protocol") or "").strip().lower() != "1":
        return None
    icmp_opts = rule.get("icmp-options") or rule.get("icmpOptions") or {}
    icmp_type = icmp_opts.get("type")
    icmp_code = icmp_opts.get("code")
    if icmp_type == 3 and icmp_code == 4:
        return "OCI required subnet baseline (Path MTU)"
    if icmp_type == 3 and icmp_code is None:
        return "OCI required subnet baseline (VCN Unreachable)"
    return None


def build_oci_ingress_rule_payload(
    protocol: str,
    port: int,
    source_cidr: str,
    description: str,
    *,
    for_nsg: bool = False,
) -> Dict[str, Any]:
    """Build an OCI camelCase ingress security rule payload for TCP, UDP, or ICMP."""
    proto_l = protocol.strip().lower()
    if proto_l == "icmp":
        payload: Dict[str, Any] = {
            "protocol": "1",
            "source": source_cidr,
            "sourceType": "CIDR_BLOCK",
            "icmpOptions": {"type": int(port), "code": 0},
            "description": description,
        }
    else:
        proto_num = "6" if proto_l == "tcp" else "17"
        port_key = "tcpOptions" if proto_l == "tcp" else "udpOptions"
        payload = {
            "protocol": proto_num,
            "source": source_cidr,
            "sourceType": "CIDR_BLOCK",
            port_key: {"destinationPortRange": {"min": int(port), "max": int(port)}},
            "description": description,
        }
    if for_nsg:
        payload["direction"] = "INGRESS"
    return payload


def canonical_ingress_rule_signature(rule: Dict[str, Any]) -> Tuple[str, str, Tuple[Any, ...], str]:
    """Build an exact canonical tuple for matching Security List ingress rules during removal."""
    proto = str(rule.get("protocol") or "all").strip().lower()
    raw_src = str(rule.get("source") or "").strip()
    try:
        src_norm = str(ipaddress.ip_network(raw_src, strict=False))
    except ValueError:
        src_norm = raw_src
    tcp_opts = rule.get("tcp-options") or rule.get("tcpOptions") or {}
    udp_opts = rule.get("udp-options") or rule.get("udpOptions") or {}
    icmp_opts = rule.get("icmp-options") or rule.get("icmpOptions") or {}
    if proto == "6":
        pr = tcp_opts.get("destination-port-range") or tcp_opts.get("destinationPortRange") or {}
        port_sig: Tuple[Any, ...] = ("tcp", pr.get("min"), pr.get("max"))
    elif proto == "17":
        pr = udp_opts.get("destination-port-range") or udp_opts.get("destinationPortRange") or {}
        port_sig = ("udp", pr.get("min"), pr.get("max"))
    elif proto == "1":
        port_sig = ("icmp", icmp_opts.get("type"), icmp_opts.get("code"))
    else:
        port_sig = (proto,)
    desc = str(rule.get("description") or "").strip()
    return (proto, src_norm, port_sig, desc)


def lookup_security_rule_preset(protocol: str, port: int) -> Optional[SecurityRulePreset]:
    """Return official IANA/vendor preset matching (protocol, port), or None if custom."""
    return _PRESET_BY_PROTO_PORT.get((protocol.strip().lower(), int(port)))


def infer_default_security_rule_description(
    *,
    direction: str,
    protocol_raw: str,
    cidr: str,
    tcp_opts: Optional[Dict[str, Any]] = None,
    udp_opts: Optional[Dict[str, Any]] = None,
    icmp_opts: Optional[Dict[str, Any]] = None,
) -> Optional[str]:
    """Infer an RFC/OCI/IANA-accurate description when an OCI security rule has no description set."""
    dir_u = (direction or "INGRESS").upper()
    proto = str(protocol_raw or "all").lower()
    if dir_u == "EGRESS" and proto == "all" and cidr == IPV4_DEFAULT_ROUTE:
        return "All Outbound Traffic (Internet & VCN Egress)"
    if dir_u == "INGRESS" and proto == "1" and icmp_opts:
        icmp_type = icmp_opts.get("type")
        icmp_code = icmp_opts.get("code")
        if icmp_type == 3 and icmp_code == 4:
            return "Path MTU Discovery (ICMP Fragmentation Needed)"
        if icmp_type == 3 and icmp_code is None:
            return "Internal VCN ICMP Destination Unreachable"
        if icmp_type == 8:
            return "ICMP Ping (Echo Request)"
    if dir_u == "INGRESS" and proto in ("6", "17"):
        opts = (tcp_opts if proto == "6" else udp_opts) or {}
        pr = opts.get("destination-port-range") or opts.get("destinationPortRange") or {}
        if pr.get("min") is not None and pr.get("min") == pr.get("max"):
            preset = lookup_security_rule_preset("tcp" if proto == "6" else "udp", int(pr["min"]))
            if preset:
                return preset.description
    return None


def _rule_matches_ingress(
    rule: Dict[str, Any],
    *,
    protocol: str,
    port: int,
    cand_net: Any,
    allow_supernet: bool = True,
) -> Optional[Tuple[str, str]]:
    """Return ('exact'|'covered', matched_cidr) if one OCI ingress rule matches (protocol, port, cand_net)."""
    direction = str(rule.get("direction") or "INGRESS").upper()
    if direction != "INGRESS":
        return None
    proto_l = protocol.strip().lower()
    proto_num = "6" if proto_l == "tcp" else ("17" if proto_l == "udp" else ("1" if proto_l == "icmp" else proto_l))
    r_proto = str(rule.get("protocol") or "").strip().lower()
    if r_proto not in ("all", proto_num):
        return None
    if r_proto in ("6", "17"):
        opts = (
            (rule.get("tcp-options") or rule.get("tcpOptions") or {})
            if r_proto == "6"
            else (rule.get("udp-options") or rule.get("udpOptions") or {})
        )
        pr = opts.get("destination-port-range") or opts.get("destinationPortRange") or {}
        p_min = pr.get("min")
        p_max = pr.get("max")
        if p_min is not None and p_max is not None and not (int(p_min) <= int(port) <= int(p_max)):
            return None
    elif r_proto == "1":
        icmp_opts = rule.get("icmp-options") or rule.get("icmpOptions") or {}
        if icmp_opts.get("type") is not None and int(icmp_opts["type"]) != int(port):
            return None

    src_type = str(rule.get("source-type") or rule.get("sourceType") or "CIDR_BLOCK").upper()
    if src_type != "CIDR_BLOCK":
        return None
    raw_src = str(rule.get("source") or "").strip()
    if not raw_src:
        return None
    try:
        rule_net = ipaddress.ip_network(raw_src, strict=False)
    except ValueError:
        return None
    if cand_net.version != rule_net.version:
        return None
    if cand_net == rule_net:
        return ("exact", str(rule_net))
    if allow_supernet and cand_net.subnet_of(rule_net):
        return ("covered", str(rule_net))
    return None


def match_existing_ingress_rule(
    rules: Sequence[Dict[str, Any]],
    *,
    protocol: str,
    port: int,
    source_cidr: str,
    allow_supernet: bool = True,
) -> Optional[Tuple[str, str]]:
    """Return ('exact'|'covered', matched_cidr) if an existing ingress rule already covers (protocol, port, source_cidr)."""
    try:
        cand_net = ipaddress.ip_network(source_cidr.strip(), strict=False)
    except ValueError:
        return None

    covered_match: Optional[str] = None
    for rule in rules or ():
        hit = _rule_matches_ingress(rule, protocol=protocol, port=port, cand_net=cand_net, allow_supernet=allow_supernet)
        if hit is None:
            continue
        if hit[0] == "exact":
            return hit
        if covered_match is None:
            covered_match = hit[1]

    return ("covered", covered_match) if covered_match else None


def extract_peered_vcn_cidrs(
    net: Dict[str, Any],
    all_networks: Sequence[Dict[str, Any]] = (),
) -> List[Tuple[str, str]]:
    """Return deduplicated (peer_cidr, peer_vcn_name) pairs for active PEERED LPGs on net."""
    lpg_id_to_vcn_name: Dict[str, str] = {}
    cidr_to_vcn_name: Dict[str, str] = {}
    self_vcn = net.get("vcn") or {}
    self_vcn_id = self_vcn.get("id")
    self_cidrs = {
        str(c).strip()
        for c in (self_vcn.get("cidr-blocks") or ([self_vcn["cidr-block"]] if self_vcn.get("cidr-block") else []))
        if c
    }
    for other in all_networks or ():
        ov = other.get("vcn") or {}
        oname = str(ov.get("display-name") or "").strip()
        for lpg in other.get("local_peering_gateways") or ():
            if lpg.get("id") and oname:
                lpg_id_to_vcn_name[str(lpg["id"])] = oname
        if ov.get("id") != self_vcn_id and oname:
            for oc in ov.get("cidr-blocks") or ([ov["cidr-block"]] if ov.get("cidr-block") else []):
                if oc:
                    cidr_to_vcn_name[str(oc).strip()] = oname

    peers: List[Tuple[str, str]] = []
    seen_cidrs: set[str] = set()
    for lpg in net.get("local_peering_gateways") or ():
        if str(lpg.get("peering-status") or "").upper() != "PEERED":
            continue
        raw_cidrs = list(lpg.get("peer-advertised-cidr-details") or ())
        if not raw_cidrs and lpg.get("peer-advertised-cidr"):
            raw_cidrs = [lpg["peer-advertised-cidr"]]
        peer_id = str(lpg.get("peer-id") or "")
        lpg_name = str(lpg.get("display-name") or "peered-vcn").strip()
        for raw_c in raw_cidrs:
            cidr_s = str(raw_c or "").strip()
            if not cidr_s or cidr_s in self_cidrs or cidr_s in seen_cidrs:
                continue
            seen_cidrs.add(cidr_s)
            peer_name = lpg_id_to_vcn_name.get(peer_id) or cidr_to_vcn_name.get(cidr_s) or lpg_name
            peers.append((cidr_s, peer_name))
    return peers


def build_declarative_rule_toggle_model(
    *,
    target_type: str,
    target_name: str,
    target_vcn_cidr: str,
    target_rules: Sequence[Dict[str, Any]],
    workstation_cidr: str,
    peered_cidrs: Sequence[Tuple[str, str]] = (),
) -> Tuple[SecurityTargetScope, List[RuleToggleItem]]:
    """Build scope-framed toggle items (checked=existing, unchecked=available, disabled=out-of-scope or locked)."""
    target_scope = classify_security_target_scope(target_type, target_name)

    def _scope_default(scope: RuleScopeKind) -> str:
        if scope is RuleScopeKind.PUBLIC:
            return IPV4_DEFAULT_ROUTE
        if scope is RuleScopeKind.WORKSTATION:
            return workstation_cidr
        return target_vcn_cidr

    ingress_rules: List[Tuple[int, Dict[str, Any]]] = [
        (idx, r)
        for idx, r in enumerate(target_rules or ())
        if str(r.get("direction") or "INGRESS").upper() == "INGRESS"
    ]
    matched_indices: set[int] = set()

    allowed_items: List[RuleToggleItem] = []
    lpg_peer_items: List[RuleToggleItem] = []
    misplaced_items: List[RuleToggleItem] = []
    blocked_items: List[RuleToggleItem] = []

    for p_idx, preset in enumerate(SECURITY_RULE_PRESETS):
        def_cidr = _scope_default(preset.default_scope)
        scope_reason = evaluate_preset_scope_eligibility(preset, target_scope)
        try:
            cand_net = ipaddress.ip_network(def_cidr, strict=False)
        except ValueError:
            cand_net = None

        matched_entry: Optional[Tuple[int, Dict[str, Any]]] = None
        if cand_net is not None:
            for idx, rule in ingress_rules:
                if idx in matched_indices:
                    continue
                hit = _rule_matches_ingress(
                    rule,
                    protocol=preset.protocol,
                    port=preset.port,
                    cand_net=cand_net,
                    allow_supernet=False,
                )
                if hit is not None:
                    matched_entry = (idx, rule)
                    matched_indices.add(idx)
                    break

        port_disp = f"type={preset.port}" if preset.protocol == "icmp" else f"{preset.port:<5}"
        base_label = (
            f"[{preset.category:<5}] {preset.service_name:<30} "
            f"({preset.protocol.upper():<4} {port_disp} | {def_cidr})"
        )
        key = f"preset:{p_idx}"

        if matched_entry is not None:
            _, rule = matched_entry
            if scope_reason is None:
                allowed_items.append(
                    RuleToggleItem(
                        key=key,
                        section="allowed",
                        label=base_label,
                        protocol=preset.protocol,
                        port=preset.port,
                        source_cidr=def_cidr,
                        description=preset.description,
                        initially_checked=True,
                        disabled_reason=None,
                        existing_rule_id=rule.get("id"),
                        existing_rule=rule,
                        sensitive=preset.sensitive,
                    )
                )
            else:
                misplaced_items.append(
                    RuleToggleItem(
                        key=key,
                        section="misplaced",
                        label=f"{base_label} [{scope_reason}]",
                        protocol=preset.protocol,
                        port=preset.port,
                        source_cidr=def_cidr,
                        description=preset.description,
                        initially_checked=True,
                        disabled_reason=None,
                        existing_rule_id=rule.get("id"),
                        existing_rule=rule,
                        sensitive=preset.sensitive,
                    )
                )
        else:
            if scope_reason is None:
                allowed_items.append(
                    RuleToggleItem(
                        key=key,
                        section="allowed",
                        label=base_label,
                        protocol=preset.protocol,
                        port=preset.port,
                        source_cidr=def_cidr,
                        description=preset.description,
                        initially_checked=False,
                        disabled_reason=None,
                        sensitive=preset.sensitive,
                    )
                )
            else:
                blocked_items.append(
                    RuleToggleItem(
                        key=key,
                        section="blocked",
                        label=base_label,
                        protocol=preset.protocol,
                        port=preset.port,
                        source_cidr=def_cidr,
                        description=preset.description,
                        initially_checked=False,
                        disabled_reason=scope_reason,
                        sensitive=preset.sensitive,
                    )
                )

    # For active Local Peering Gateways, surface peered-VCN CIDR toggle rows for eligible private presets
    # (cross-VCN NSG references are unsupported in OCI, so peered VCN traffic must use peer CIDRs).
    if peered_cidrs:
        for p_idx, preset in enumerate(SECURITY_RULE_PRESETS):
            if preset.default_scope is RuleScopeKind.PUBLIC:
                continue
            if evaluate_preset_scope_eligibility(preset, target_scope) is not None:
                continue
            port_disp = f"type={preset.port}" if preset.protocol == "icmp" else f"{preset.port:<5}"
            for peer_cidr, peer_name in peered_cidrs:
                if peer_cidr == target_vcn_cidr:
                    continue
                try:
                    peer_net = ipaddress.ip_network(peer_cidr, strict=False)
                except ValueError:
                    continue
                matched_peer: Optional[Tuple[int, Dict[str, Any]]] = None
                for idx, rule in ingress_rules:
                    if idx in matched_indices:
                        continue
                    hit = _rule_matches_ingress(
                        rule,
                        protocol=preset.protocol,
                        port=preset.port,
                        cand_net=peer_net,
                        allow_supernet=False,
                    )
                    if hit is not None:
                        matched_peer = (idx, rule)
                        matched_indices.add(idx)
                        break
                clean_base = preset.description.replace(" (VCN Internal)", "")
                peer_desc = f"{clean_base} (LPG Peer: {peer_name})"
                peer_label = (
                    f"[LPG  ] {preset.service_name:<30} "
                    f"({preset.protocol.upper():<4} {port_disp} | {peer_cidr} via {peer_name})"
                )
                lpg_peer_items.append(
                    RuleToggleItem(
                        key=f"lpg:{p_idx}:{peer_cidr}",
                        section="lpg_peer",
                        label=peer_label,
                        protocol=preset.protocol,
                        port=preset.port,
                        source_cidr=peer_cidr,
                        description=peer_desc,
                        initially_checked=(matched_peer is not None),
                        disabled_reason=None,
                        existing_rule_id=matched_peer[1].get("id") if matched_peer else None,
                        existing_rule=matched_peer[1] if matched_peer else None,
                        sensitive=preset.sensitive,
                    )
                )

    custom_existing: List[RuleToggleItem] = []
    locked_baseline: List[RuleToggleItem] = []
    seen_custom_sigs: Dict[Tuple[str, str, Tuple[Any, ...], str], int] = {}
    for idx, rule in ingress_rules:
        if idx in matched_indices:
            continue
        proto, cidr, port_str, desc = format_security_rule(rule, "INGRESS")
        lock_reason = is_protected_oci_baseline_rule(rule) if target_type == "sl" else None
        if lock_reason is not None:
            locked_baseline.append(
                RuleToggleItem(
                    key=f"locked:{idx}",
                    section="locked",
                    label=f"[Lock ] {proto:<4} {port_str:<15} | {cidr:<16} | {desc}",
                    protocol=proto.lower(),
                    port=0,
                    source_cidr=cidr,
                    description=desc,
                    initially_checked=True,
                    disabled_reason=lock_reason,
                    existing_rule_id=rule.get("id"),
                    existing_rule=rule,
                )
            )
        else:
            sig = canonical_ingress_rule_signature(rule)
            seen_custom_sigs[sig] = seen_custom_sigs.get(sig, 0) + 1
            dup_tag = " [duplicate]" if seen_custom_sigs[sig] > 1 else ""
            custom_existing.append(
                RuleToggleItem(
                    key=f"existing:{idx}",
                    section="existing",
                    label=f"[Rule ] {proto:<4} {port_str:<15} | {cidr:<16} | {desc}{dup_tag}",
                    protocol=proto.lower(),
                    port=0,
                    source_cidr=cidr,
                    description=desc,
                    initially_checked=True,
                    disabled_reason=None,
                    existing_rule_id=rule.get("id"),
                    existing_rule=rule,
                )
            )

    return target_scope, [*allowed_items, *lpg_peer_items, *misplaced_items, *custom_existing, *locked_baseline, *blocked_items]


def compute_declarative_rule_diff(
    items: Sequence[RuleToggleItem],
    selected_keys: Sequence[str],
) -> Tuple[List[RuleToggleItem], List[RuleToggleItem]]:
    """Compute (to_add, to_remove) lists from initial checkbox state and user-selected keys."""
    selected_set = set(selected_keys)
    to_add: List[RuleToggleItem] = []
    to_remove: List[RuleToggleItem] = []
    for item in items:
        if item.disabled_reason is not None:
            continue
        if not item.initially_checked and item.key in selected_set:
            to_add.append(item)
        elif item.initially_checked and item.key not in selected_set:
            to_remove.append(item)
    return to_add, to_remove


def compute_nsg_vnic_assignment_diff(
    vcn_vnics: Sequence[Dict[str, Any]],
    nsg_id: str,
    selected_vnic_ids: Sequence[str],
    *,
    disabled_vnic_ids: Sequence[str] = (),
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Compute (to_attach, to_detach) VNIC records from toggled VM VNIC selections for an NSG."""
    selected_set = set(selected_vnic_ids)
    disabled_set = set(disabled_vnic_ids)
    to_attach: List[Dict[str, Any]] = []
    to_detach: List[Dict[str, Any]] = []
    for vrec in vcn_vnics or ():
        vid = str(vrec.get("vnic_id") or "")
        if not vid or vid in disabled_set:
            continue
        cur_ids = list(vrec.get("nsg_ids") or ())
        currently_attached = nsg_id in cur_ids
        want_attached = vid in selected_set
        if want_attached and not currently_attached:
            to_attach.append(vrec)
        elif not want_attached and currently_attached:
            to_detach.append(vrec)
    return to_attach, to_detach


def _rule_allows_tcp_port(rule: Dict[str, Any], port: int = 22) -> bool:
    """Return True if an OCI ingress security rule permits traffic to the specified TCP port."""
    if str(rule.get("direction") or "INGRESS").upper() != "INGRESS":
        return False
    proto = str(rule.get("protocol") or "").strip().lower()
    if proto == "all":
        return True
    if proto not in ("6", "tcp"):
        return False
    tcp_opts = rule.get("tcp-options") or rule.get("tcpOptions") or {}
    dpr = tcp_opts.get("destination-port-range") or tcp_opts.get("destinationPortRange")
    if not dpr:
        return True
    try:
        pmin = int(dpr.get("min", -1))
        pmax = int(dpr.get("max", -1))
    except (TypeError, ValueError):
        return False
    return pmin <= port <= pmax


def classify_ssh_coverage(
    rules: Sequence[Dict[str, Any]],
    *,
    vcn_cidr: str,
    workstation_cidr: Optional[str] = None,
) -> Dict[str, Any]:
    """Classify effective TCP 22 SSH reachability across direct workstation and VCN Bastion paths."""
    try:
        vcn_net: Optional[Any] = ipaddress.ip_network(vcn_cidr.strip(), strict=False) if vcn_cidr else None
    except ValueError:
        vcn_net = None
    try:
        ws_net: Optional[Any] = ipaddress.ip_network(workstation_cidr.strip(), strict=False) if workstation_cidr else None
    except ValueError:
        ws_net = None

    tcp22_cidrs: List[str] = []
    has_nsg_source_ssh = False
    has_direct_workstation_ssh = False
    has_vcn_bastion_ssh = False

    for rule in rules or ():
        if not _rule_allows_tcp_port(rule, 22):
            continue
        src_type = str(rule.get("source-type") or rule.get("sourceType") or "CIDR_BLOCK").upper()
        src = str(rule.get("source") or "").strip()
        if src_type == "NETWORK_SECURITY_GROUP":
            has_nsg_source_ssh = True
            has_vcn_bastion_ssh = True
            continue
        if not src:
            continue
        tcp22_cidrs.append(src)
        try:
            rule_net = ipaddress.ip_network(src, strict=False)
        except ValueError:
            continue
        if ws_net is not None and rule_net.version == ws_net.version and ws_net.subnet_of(rule_net):
            has_direct_workstation_ssh = True
        elif ws_net is None and not rule_net.is_private:
            has_direct_workstation_ssh = True
        if vcn_net is not None and rule_net.version == vcn_net.version and rule_net.overlaps(vcn_net):
            has_vcn_bastion_ssh = True

    return {
        "has_any_ssh": bool(tcp22_cidrs or has_nsg_source_ssh),
        "has_direct_workstation_ssh": has_direct_workstation_ssh,
        "has_vcn_bastion_ssh": has_vcn_bastion_ssh,
        "has_nsg_source_ssh": has_nsg_source_ssh,
        "tcp22_cidrs": tcp22_cidrs,
    }


def find_nsg_rule_references(
    target_nsg_id: str,
    vcn_nsgs: Sequence[Dict[str, Any]],
    nsg_rules_by_id: Dict[str, Sequence[Dict[str, Any]]],
) -> List[str]:
    """Return display names of peer NSGs in the same VCN whose rules reference target_nsg_id."""
    refs: List[str] = []
    seen: set[str] = set()
    for other in vcn_nsgs or ():
        oid = str(other.get("id") or "")
        if not oid or oid == target_nsg_id:
            continue
        oname = str(other.get("display-name") or oid)
        for rule in nsg_rules_by_id.get(oid, ()):
            src_type = str(rule.get("source-type") or rule.get("sourceType") or "").upper()
            dst_type = str(rule.get("destination-type") or rule.get("destinationType") or "").upper()
            if (src_type == "NETWORK_SECURITY_GROUP" and rule.get("source") == target_nsg_id) or (
                dst_type == "NETWORK_SECURITY_GROUP" and rule.get("destination") == target_nsg_id
            ):
                if oname not in seen:
                    seen.add(oname)
                    refs.append(oname)
                break
    return refs


def evaluate_vnic_nsg_detach_safety(
    vnic_rec: Dict[str, Any],
    detach_nsg_id: str,
    detach_nsg_name: str,
    *,
    vcn_cidr: str,
    subnet_sl_rules: Sequence[Dict[str, Any]],
    nsg_rules_by_id: Dict[str, Sequence[Dict[str, Any]]],
    vcn_nsgs: Sequence[Dict[str, Any]] = (),
    workstation_cidr: Optional[str] = None,
) -> Dict[str, Any]:
    """Evaluate 5-class unsafe-detachment guardrails before removing detach_nsg_id from a VNIC."""
    cur_nsg_ids = list(vnic_rec.get("nsg_ids") or ())
    if detach_nsg_id not in cur_nsg_ids:
        return {
            "blocked": False,
            "block_reason": None,
            "warnings": [],
            "requires_explicit_no_default": False,
        }

    remaining_nsg_ids = [nid for nid in cur_nsg_ids if nid != detach_nsg_id]
    before_rules = [*(subnet_sl_rules or ()), *(r for nid in cur_nsg_ids for r in nsg_rules_by_id.get(nid, ()))]
    after_rules = [*(subnet_sl_rules or ()), *(r for nid in remaining_nsg_ids for r in nsg_rules_by_id.get(nid, ()))]
    before_ssh = classify_ssh_coverage(before_rules, vcn_cidr=vcn_cidr, workstation_cidr=workstation_cidr)
    after_ssh = classify_ssh_coverage(after_rules, vcn_cidr=vcn_cidr, workstation_cidr=workstation_cidr)
    vm_name = str(vnic_rec.get("instance_name") or vnic_rec.get("vnic_id") or "-")

    # Class 1 Hard Block: Total SSH + OCI Bastion lockout (effective union drops to 0 TCP 22 rules)
    if before_ssh["has_any_ssh"] and not after_ssh["has_any_ssh"]:
        return {
            "blocked": True,
            "block_reason": "sole SSH/Bastion path (0 TCP 22 rules left)",
            "warnings": [],
            "requires_explicit_no_default": True,
        }

    warnings: List[str] = []
    # Class 1 Soft Guard: Direct workstation SSH or VCN-internal Bastion path reduced while another TCP 22 path remains
    if before_ssh["has_direct_workstation_ssh"] and not after_ssh["has_direct_workstation_ssh"]:
        if after_ssh["has_vcn_bastion_ssh"]:
            warnings.append(
                f"Direct SSH Notice: Detaching '{vm_name}' from '{detach_nsg_name}' removes direct workstation SSH "
                "(VCN-internal TCP 22 remains for OCI Bastion)."
            )
        else:
            rem_desc = ", ".join(after_ssh["tcp22_cidrs"]) or "another TCP 22 source"
            warnings.append(
                f"Direct SSH Notice: Detaching '{vm_name}' from '{detach_nsg_name}' removes direct workstation SSH "
                f"and local-VCN Bastion TCP 22 (only {rem_desc} remains)."
            )
    elif before_ssh["has_vcn_bastion_ssh"] and not after_ssh["has_vcn_bastion_ssh"]:
        warnings.append(
            f"Bastion SSH Notice: Detaching '{vm_name}' from '{detach_nsg_name}' removes VCN-internal TCP 22 "
            "used by OCI Bastion Managed SSH."
        )

    # Class 3 Soft Guard: Detaching the last NSG drops the active VNIC to 0/5 NSGs
    if len(remaining_nsg_ids) == 0:
        warnings.append(
            f"Last-NSG Notice: Detaching '{detach_nsg_name}' leaves '{vm_name}' with 0/5 NSGs "
            "(relying solely on subnet Security Lists without NSG micro-segmentation)."
        )

    # Class 4 Soft Guard: Same-VCN NSG-to-NSG rule reference breakage
    ref_nsgs = find_nsg_rule_references(detach_nsg_id, vcn_nsgs, nsg_rules_by_id)
    if ref_nsgs:
        warnings.append(
            f"NSG Reference Notice: '{detach_nsg_name}' is referenced by rules in {', '.join(ref_nsgs)}. "
            f"Detaching '{vm_name}' interrupts inter-tier traffic relying on that reference."
        )

    # Class 5: Any detachment from an active VNIC requires explicit opt-in default=False (y/N)
    return {
        "blocked": False,
        "block_reason": None,
        "warnings": warnings,
        "requires_explicit_no_default": True,
    }


def evaluate_nsg_assignment_eligibility(
    nsg_id: str,
    nsg_name: str,
    *,
    vcn_cidr: str,
    vcn_vnics: Sequence[Dict[str, Any]],
    subnet_sl_rules_by_subnet: Dict[str, Sequence[Dict[str, Any]]],
    nsg_rules_by_id: Dict[str, Sequence[Dict[str, Any]]],
    vcn_nsgs: Sequence[Dict[str, Any]] = (),
    workstation_cidr: Optional[str] = None,
) -> Dict[str, Any]:
    """Pre-evaluate VNIC attach/detach mutability for an NSG so non-mutable NSGs disable proactively."""
    vnic_states: Dict[str, Dict[str, Any]] = {}
    locked_ssh_vms: List[str] = []
    capped_vms: List[str] = []
    mutable_count = 0

    for vr in vcn_vnics or ():
        vid = str(vr.get("vnic_id") or "")
        if not vid:
            continue
        cur_ids = list(vr.get("nsg_ids") or ())
        attached = nsg_id in cur_ids
        dis_reason: Optional[str] = None
        verdict: Optional[Dict[str, Any]] = None
        if attached:
            sub_sl_rules = subnet_sl_rules_by_subnet.get(str(vr.get("subnet_id") or ""), ())
            verdict = evaluate_vnic_nsg_detach_safety(
                vr,
                nsg_id,
                nsg_name,
                vcn_cidr=vcn_cidr,
                subnet_sl_rules=sub_sl_rules,
                nsg_rules_by_id=nsg_rules_by_id,
                vcn_nsgs=vcn_nsgs,
                workstation_cidr=workstation_cidr,
            )
            if verdict["blocked"]:
                dis_reason = verdict["block_reason"]
                locked_ssh_vms.append(str(vr.get("instance_name") or vid))
        elif len(cur_ids) >= 5:
            dis_reason = "OCI max 5/5 NSGs reached"
            capped_vms.append(str(vr.get("instance_name") or vid))

        if dis_reason is None:
            mutable_count += 1
        vnic_states[vid] = {
            "attached": attached,
            "disabled_reason": dis_reason,
            "verdict": verdict,
        }

    nsg_disabled_reason: Optional[str] = None
    if not vcn_vnics:
        nsg_disabled_reason = "no active VMs in VCN"
    elif mutable_count == 0:
        if locked_ssh_vms and not capped_vms:
            nsg_disabled_reason = "locked: sole SSH/Bastion path on all VMs"
        elif capped_vms and not locked_ssh_vms:
            nsg_disabled_reason = "all unattached VMs at 5/5 NSG cap"
        else:
            nsg_disabled_reason = "all VMs locked or at 5/5 NSG cap"

    return {
        "mutable_count": mutable_count,
        "total_vnics": len(vnic_states),
        "vnic_states": vnic_states,
        "locked_ssh_vms": locked_ssh_vms,
        "capped_vms": capped_vms,
        "nsg_disabled_reason": nsg_disabled_reason,
    }


def _simulate_post_toggle_rules(
    current_target_rules: Sequence[Dict[str, Any]],
    *,
    to_remove: Sequence[RuleToggleItem],
    to_add: Sequence[RuleToggleItem] = (),
    target_type: str = "nsg",
) -> List[Dict[str, Any]]:
    """Simulate effective ingress rules on a target NSG or Security List after applying a toggle diff."""
    remove_ids = {it.existing_rule_id for it in to_remove if it.existing_rule_id}
    drop_counts: Counter[Tuple[str, str, Tuple[Any, ...], str]] = Counter(
        canonical_ingress_rule_signature(it.existing_rule)
        for it in to_remove
        if it.existing_rule is not None and not it.existing_rule_id
    )
    kept: List[Dict[str, Any]] = []
    for r in current_target_rules or ():
        if str(r.get("direction") or "INGRESS").upper() != "INGRESS":
            continue
        rid = r.get("id")
        if rid and rid in remove_ids:
            continue
        if not rid:
            sig = canonical_ingress_rule_signature(r)
            if drop_counts[sig] > 0:
                drop_counts[sig] -= 1
                continue
        kept.append(r)
    for it in to_add:
        kept.append(
            build_oci_ingress_rule_payload(
                it.protocol,
                it.port,
                it.source_cidr,
                it.description,
                for_nsg=(target_type == "nsg"),
            )
        )
    return kept


def evaluate_rule_removal_safety(
    target_type: str,
    target_id: str,
    target_label: str,
    target_vcn_cidr: str,
    current_target_rules: Sequence[Dict[str, Any]],
    *,
    to_remove: Sequence[RuleToggleItem],
    to_add: Sequence[RuleToggleItem] = (),
    attached_vnics: Sequence[Dict[str, Any]],
    subnet_sl_ids_by_subnet: Dict[str, Sequence[str]],
    sl_ingress_by_id: Dict[str, Sequence[Dict[str, Any]]],
    nsg_rules_by_id: Dict[str, Sequence[Dict[str, Any]]],
    workstation_cidr: Optional[str] = None,
) -> Dict[str, Any]:
    """Evaluate Class 1 and Class 5 safety guardrails when removing rules from an NSG or Security List."""
    if not to_remove:
        return {
            "blocked": False,
            "block_message": None,
            "warnings": [],
            "requires_explicit_no_default": False,
        }

    post_target_rules = _simulate_post_toggle_rules(
        current_target_rules, to_remove=to_remove, to_add=to_add, target_type=target_type
    )
    locked_out_vms: List[str] = []
    warnings: List[str] = []

    for vrec in attached_vnics or ():
        vm_name = str(vrec.get("instance_name") or vrec.get("vnic_id") or "-")
        sub_id = str(vrec.get("subnet_id") or "")
        sub_sl_ids = list(subnet_sl_ids_by_subnet.get(sub_id, ()))
        vnic_nsg_ids = list(vrec.get("nsg_ids") or ())
        if target_type == "nsg":
            sub_sl_rules = [r for sid in sub_sl_ids for r in sl_ingress_by_id.get(sid, ())]
            other_nsg_rules = [r for nid in vnic_nsg_ids if nid != target_id for r in nsg_rules_by_id.get(nid, ())]
            before_rules = [*(current_target_rules or ()), *sub_sl_rules, *other_nsg_rules]
            after_rules = [*post_target_rules, *sub_sl_rules, *other_nsg_rules]
        else:
            other_sl_rules = [r for sid in sub_sl_ids if sid != target_id for r in sl_ingress_by_id.get(sid, ())]
            vnic_nsg_rules = [r for nid in vnic_nsg_ids for r in nsg_rules_by_id.get(nid, ())]
            before_rules = [*(current_target_rules or ()), *other_sl_rules, *vnic_nsg_rules]
            after_rules = [*post_target_rules, *other_sl_rules, *vnic_nsg_rules]

        before_ssh = classify_ssh_coverage(before_rules, vcn_cidr=target_vcn_cidr, workstation_cidr=workstation_cidr)
        after_ssh = classify_ssh_coverage(after_rules, vcn_cidr=target_vcn_cidr, workstation_cidr=workstation_cidr)

        if before_ssh["has_any_ssh"] and not after_ssh["has_any_ssh"]:
            if vm_name not in locked_out_vms:
                locked_out_vms.append(vm_name)
            continue

        if before_ssh["has_direct_workstation_ssh"] and not after_ssh["has_direct_workstation_ssh"]:
            if after_ssh["has_vcn_bastion_ssh"]:
                warnings.append(
                    f"Direct SSH Notice: Removing TCP 22 rule(s) from '{target_label}' drops direct workstation SSH "
                    f"for '{vm_name}' (VCN-internal TCP 22 remains for OCI Bastion)."
                )
            else:
                warnings.append(
                    f"Direct SSH Notice: Removing TCP 22 rule(s) from '{target_label}' drops direct workstation SSH "
                    f"and local-VCN Bastion TCP 22 for '{vm_name}'."
                )
        elif before_ssh["has_vcn_bastion_ssh"] and not after_ssh["has_vcn_bastion_ssh"]:
            warnings.append(
                f"Bastion SSH Notice: Removing VCN-internal TCP 22 rule(s) from '{target_label}' blocks OCI Bastion "
                f"Managed SSH for '{vm_name}'."
            )

    if locked_out_vms:
        return {
            "blocked": True,
            "block_message": (
                f"Rule removal blocked by safety policy: removing the selected TCP 22 rule(s) from '{target_label}' "
                f"would leave 0 TCP 22 SSH/Bastion rules on active VM(s): {', '.join(locked_out_vms)}. "
                "Add or attach another TCP 22 path first. Zero firewall rules changed."
            ),
            "warnings": [],
            "requires_explicit_no_default": True,
        }

    return {
        "blocked": False,
        "block_message": None,
        "warnings": list(dict.fromkeys(warnings)),
        "requires_explicit_no_default": True,
    }


def apply_sole_ssh_toggle_locks(
    items: Sequence[RuleToggleItem],
    *,
    target_type: str,
    target_id: str,
    target_label: str,
    target_vcn_cidr: str,
    current_target_rules: Sequence[Dict[str, Any]],
    attached_vnics: Sequence[Dict[str, Any]],
    subnet_sl_ids_by_subnet: Dict[str, Sequence[str]],
    sl_ingress_by_id: Dict[str, Sequence[Dict[str, Any]]],
    nsg_rules_by_id: Dict[str, Sequence[Dict[str, Any]]],
    workstation_cidr: Optional[str] = None,
) -> List[RuleToggleItem]:
    """Pre-lock checked TCP 22 items that form the sole SSH/Bastion path when no unchecked TCP 22 replacement exists."""
    if not attached_vnics:
        return list(items)
    has_unchecked_tcp22 = any(
        (not it.initially_checked)
        and it.disabled_reason is None
        and it.protocol == "tcp"
        and it.port == 22
        for it in items
    )
    if has_unchecked_tcp22:
        return list(items)

    updated: List[RuleToggleItem] = []
    for it in items:
        if (
            it.initially_checked
            and it.disabled_reason is None
            and it.existing_rule is not None
            and _rule_allows_tcp_port(it.existing_rule, 22)
        ):
            verdict = evaluate_rule_removal_safety(
                target_type=target_type,
                target_id=target_id,
                target_label=target_label,
                target_vcn_cidr=target_vcn_cidr,
                current_target_rules=current_target_rules,
                to_remove=[it],
                to_add=[],
                attached_vnics=attached_vnics,
                subnet_sl_ids_by_subnet=subnet_sl_ids_by_subnet,
                sl_ingress_by_id=sl_ingress_by_id,
                nsg_rules_by_id=nsg_rules_by_id,
                workstation_cidr=workstation_cidr,
            )
            if verdict["blocked"]:
                lock_msg = (
                    "sole SSH/Bastion path (attach SSH NSG first)"
                    if target_type == "sl"
                    else "sole SSH/Bastion path (0 TCP 22 rules left)"
                )
                updated.append(replace(it, disabled_reason=lock_msg))
                continue
        updated.append(it)
    return updated


def classify_volume_deletion_eligibility(
    volumes: Sequence[VolumeRecord],
) -> Tuple[List[VolumeRecord], List[Tuple[VolumeRecord, Optional[str]]]]:
    """Separate deletable orphan volumes from attached volumes disabled by deletion safety policy."""
    orphans: List[VolumeRecord] = []
    attached: List[Tuple[VolumeRecord, Optional[str]]] = []
    for vol in volumes or ():
        if str(vol.state or "").upper() == "TERMINATED":
            continue
        if vol.attachment == "ATTACHED" or vol.owner_instance_id:
            owner = vol.owner_instance_name or vol.owner_instance_id or "active VM"
            hint = "terminate VM first" if vol.volume_type == "BOOT" else "detach from VM first"
            attached.append((vol, f"attached to {owner} ({hint})"))
        else:
            orphans.append(vol)
    orphans.sort(key=lambda v: (v.volume_type, v.ad, v.name.lower()))
    attached.sort(key=lambda pair: (pair[0].volume_type, pair[0].ad, pair[0].name.lower()))
    ordered: List[Tuple[VolumeRecord, Optional[str]]] = [(v, None) for v in orphans] + attached
    return orphans, ordered


def evaluate_block_volume_attach_state(
    volumes: Sequence[VolumeRecord],
    instances: Sequence[ComputeInstance],
) -> Dict[str, Any]:
    """Evaluate block volume attach/detach eligibility including OCI same-AD placement constraints."""
    active_vms = [i for i in (instances or ()) if i.state not in ("TERMINATED", "TERMINATING")]
    vms_by_ad: Dict[str, List[ComputeInstance]] = {}
    for vm in active_vms:
        vms_by_ad.setdefault(vm.availability_domain, []).append(vm)

    detached_blocks: List[VolumeRecord] = []
    attachable_blocks: List[VolumeRecord] = []
    attached_blocks: List[VolumeRecord] = []
    for vol in volumes or ():
        if vol.volume_type != "BLOCK" or str(vol.state or "").upper() == "TERMINATED":
            continue
        if vol.attachment == "ATTACHED" or vol.owner_instance_id:
            attached_blocks.append(vol)
        else:
            detached_blocks.append(vol)
            if vms_by_ad.get(vol.ad):
                attachable_blocks.append(vol)

    attach_disabled: Optional[str] = None
    if not detached_blocks:
        attach_disabled = "no detached block volumes found"
    elif not active_vms:
        attach_disabled = "no active VMs found"
    elif not attachable_blocks:
        attach_disabled = "no active VM in same AD as detached block volumes"

    detach_disabled: Optional[str] = None if attached_blocks else "no attached block volumes found"
    return {
        "active_vms": active_vms,
        "vms_by_ad": vms_by_ad,
        "detached_blocks": detached_blocks,
        "attachable_blocks": attachable_blocks,
        "attached_blocks": attached_blocks,
        "attach_disabled_reason": attach_disabled,
        "detach_disabled_reason": detach_disabled,
    }


def evaluate_workstation_ssh_sync(
    ssh_nsgs: Sequence[Tuple[str, Dict[str, Any]]],
    nsg_rules_by_id: Dict[str, Sequence[Dict[str, Any]]],
    expected_cidr: Optional[str],
) -> Dict[str, Any]:
    """Compare pinned workstation SSH CIDRs in nsg-ssh-admin NSGs against the expected /32 CIDR."""
    expected_norm: Optional[str] = None
    if expected_cidr:
        try:
            expected_norm = str(ipaddress.ip_network(expected_cidr.strip(), strict=False))
        except ValueError:
            expected_norm = expected_cidr.strip()

    synced_nsgs: List[Tuple[str, Dict[str, Any]]] = []
    drifted_nsgs: List[Tuple[str, Dict[str, Any], List[str]]] = []

    for vcn_name, nsg in ssh_nsgs:
        rules = nsg_rules_by_id.get(nsg.get("id", ""), ())
        # Collect TCP/22 ingress rules tagged as workstation SSH (fallback to /32 TCP/22 rules)
        tagged_cidrs: List[str] = []
        slash32_cidrs: List[str] = []
        for r in rules:
            if str(r.get("direction") or "INGRESS").upper() != "INGRESS":
                continue
            if str(r.get("protocol") or "").strip().lower() != "6":
                continue
            tcp_opts = r.get("tcp-options") or r.get("tcpOptions") or {}
            pr = tcp_opts.get("destination-port-range") or tcp_opts.get("destinationPortRange") or {}
            if pr.get("min") != 22 or pr.get("max") != 22:
                continue
            src = str(r.get("source") or "").strip()
            if not src:
                continue
            desc = str(r.get("description") or "").lower()
            if "workstation ssh" in desc:
                tagged_cidrs.append(src)
            elif src.endswith("/32"):
                slash32_cidrs.append(src)

        current_cidrs = list(dict.fromkeys(tagged_cidrs or slash32_cidrs))
        norm_current: List[str] = []
        for c in current_cidrs:
            try:
                norm_current.append(str(ipaddress.ip_network(c, strict=False)))
            except ValueError:
                norm_current.append(c)

        if expected_norm and norm_current and all(c == expected_norm for c in norm_current):
            synced_nsgs.append((vcn_name, nsg))
        else:
            drifted_nsgs.append((vcn_name, nsg, current_cidrs))

    return {
        "has_ssh_nsgs": bool(ssh_nsgs),
        "expected_cidr": expected_norm,
        "is_synced": bool(ssh_nsgs and expected_norm and not drifted_nsgs),
        "synced_nsgs": synced_nsgs,
        "drifted_nsgs": drifted_nsgs,
    }


# =============================================================================
# LAYER 1 - FROZEN DOMAIN DATACLASSES AND TYPED EXCEPTIONS (ZERO I/O)
# =============================================================================


# [Typed Exception Hierarchy]
#
# Distinguishes user cancellations, headless argument omissions, transient
# OCI host-capacity errors, permanent API errors, timeouts, and config defects
# so callers never retry permanent failures or crash on cancelled prompts.
class UserCancelled(Exception):
    """Raised when an interactive user selects Cancel or presses Ctrl+C."""


class MissingArgumentError(ValueError):
    """Raised when headless mode lacks a required command-line argument."""


class OciError(RuntimeError):
    """Base exception for all OCI CLI subprocess and configuration failures."""

    def __init__(
        self,
        args: List[str],
        returncode: int,
        stderr: str,
        stdout: str = "",
    ) -> None:
        self.args_list = args
        self.returncode = returncode
        self.stderr = stderr.strip()
        self.stdout = stdout.strip()
        summary = self.stderr or self.stdout or f"oci exited with code {returncode}"
        super().__init__(summary)


class OciTransientCapacityError(OciError):
    """Raised on retryable OCI capacity, throttling, or transient server errors."""


class OciPermanentApiError(OciError):
    """Raised on non-retryable OCI parameter, authorization, quota, or conflict errors."""


class OciTimeoutError(OciError):
    """Raised when an OCI CLI subprocess exceeds its configured timeout."""


class OciConfigError(OciError):
    """Raised when the OCI binary, local config, key file, or JSON output is invalid."""


# Backward-compatible alias for tests or callers referencing OciCliError
OciCliError = OciError


def _default_config_path() -> Path:
    """Resolve OCI config file from OCI_CLI_CONFIG_FILE or standard user home."""
    env_cfg = os.environ.get("OCI_CLI_CONFIG_FILE")
    if env_cfg:
        return Path(env_cfg).expanduser()
    return Path.home() / ".oci" / "config"


def _default_profile_name() -> str:
    """Resolve OCI profile name from OCI_CLI_PROFILE or standard DEFAULT section."""
    return os.environ.get("OCI_CLI_PROFILE") or "DEFAULT"


def _default_region_override() -> Optional[str]:
    """Resolve optional OCI region override from OCI_CLI_REGION."""
    return os.environ.get("OCI_CLI_REGION") or None


# [Frozen Domain Models]
#
# Immutable domain records parsed once at the gateway boundary so pickers,
# policy checks, and Rich tables never index unvalidated raw JSON dicts.
@dataclass(frozen=True)
class CompartmentRef:
    """Represent an OCI tenancy or active child compartment."""

    id: str
    name: str
    is_root: bool = False


@dataclass(frozen=True)
class ComputeInstance:
    """Represent an enriched OCI compute instance with VNIC and storage bindings."""

    id: str
    display_name: str
    state: str
    shape: str
    ocpus: Optional[float]
    memory_gb: Optional[float]
    availability_domain: str
    compartment_id: str
    fault_domain: str = ""
    public_ips: Tuple[str, ...] = ()
    private_ips: Tuple[str, ...] = ()
    subnet_ids: Tuple[str, ...] = ()
    subnet_names: Tuple[str, ...] = ()
    vcn_names: Tuple[str, ...] = ()
    primary_vnic_id: str = ""
    nsg_ids: Tuple[str, ...] = ()
    nsg_names: Tuple[str, ...] = ()
    image_id: str = ""
    image_name: str = "Unknown"
    boot_volume_gb: Optional[int] = None
    block_volume_gb: int = 0
    attached_volume_ids: Tuple[str, ...] = ()
    time_created: str = ""

    @property
    def primary_public_ip(self) -> Optional[str]:
        """Return primary public IPv4 address if assigned."""
        return self.public_ips[0] if self.public_ips else None

    @property
    def primary_private_ip(self) -> Optional[str]:
        """Return primary private IPv4 address if assigned."""
        return self.private_ips[0] if self.private_ips else None

    @property
    def primary_subnet_id(self) -> Optional[str]:
        """Return primary subnet OCID if assigned."""
        return self.subnet_ids[0] if self.subnet_ids else None

    def to_dict(self) -> Dict[str, Any]:
        """Serialize instance record to a JSON-compatible dictionary."""
        return {
            "id": self.id,
            "display_name": self.display_name,
            "state": self.state,
            "shape": self.shape,
            "ocpus": self.ocpus,
            "memory_gb": self.memory_gb,
            "availability_domain": self.availability_domain,
            "fault_domain": self.fault_domain,
            "compartment_id": self.compartment_id,
            "public_ips": list(self.public_ips),
            "private_ips": list(self.private_ips),
            "subnet_ids": list(self.subnet_ids),
            "subnet_names": list(self.subnet_names),
            "vcn_names": list(self.vcn_names),
            "primary_vnic_id": self.primary_vnic_id,
            "nsg_ids": list(self.nsg_ids),
            "nsg_names": list(self.nsg_names),
            "image_id": self.image_id,
            "image_name": self.image_name,
            "boot_volume_gb": self.boot_volume_gb,
            "block_volume_gb": self.block_volume_gb,
            "attached_volume_ids": list(self.attached_volume_ids),
            "time_created": self.time_created,
        }


@dataclass(frozen=True)
class VcnSummary:
    """Represent a Virtual Cloud Network with CIDR blocks and dependency counts."""

    id: str
    display_name: str
    compartment_id: str
    cidr_blocks: Tuple[str, ...]
    dns_label: str = ""
    state: str = "AVAILABLE"
    subnet_count: int = 0
    attached_instance_count: int = 0


@dataclass(frozen=True)
class VolumeRecord:
    """Represent a boot or block volume and its attachment ownership."""

    id: str
    volume_type: str
    name: str
    size_gb: int
    vpu: Optional[int]
    state: str
    owner_instance_id: Optional[str]
    owner_instance_name: Optional[str]
    attachment: str
    ad: str
    compartment_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """Serialize volume record to a JSON-compatible dictionary."""
        return {
            "type": self.volume_type,
            "name": self.name,
            "size_gb": self.size_gb,
            "vpu": self.vpu,
            "state": self.state,
            "owner_instance_id": self.owner_instance_id,
            "owner_instance_name": self.owner_instance_name,
            "attachment": self.attachment,
            "ad": self.ad,
            "id": self.id,
            "compartment_id": self.compartment_id,
        }


@dataclass(frozen=True)
class SkuUsageRow:
    """Represent one formatted monthly OCI billing SKU line item."""

    month: str
    sku_part: str
    sku_name: str
    quantity: float
    raw_unit: str
    compact_unit: str
    quota_pace: str
    cost: float
    currency: str


@dataclass(frozen=True)
class QuotaSnapshot:
    """Capture live account tier, quota utilization, and budget guard status."""

    plan_type: str
    upgrade_state: str
    vcn_count_active: int
    vcn_limit: int
    amd_micro_active: int
    amd_micro_limit: int
    arm_ocpus_active: float
    arm_ram_active: float
    storage_used_gb: int
    storage_free_limit_gb: int
    has_budget_alert: bool
    min_budget_amount: Optional[float]
    total_cost: float
    currency: str


@dataclass(frozen=True)
class VcnSlotSpec:
    """Define a guided Always Free VCN slot blueprint."""

    slot_index: int
    compartment_name: str
    vcn_name: str
    cidr: str
    subnet_name: str
    subnet_cidr: str
    dns_label: str
    os_family: str
    purpose: str


@dataclass(frozen=True)
class VmSlotSpec:
    """Define a guided Always Free VM learning and pipeline slot blueprint."""

    slot_index: int
    display_name: str
    vcn_name: str
    subnet_name: str
    shape: str
    os_family: str
    preferred_versions: Tuple[str, ...]
    image_variant: str
    ssh_user: str
    default_boot_gb: int
    purpose: str


@dataclass(frozen=True)
class VmLaunchPlan:
    """Capture validated parameters for launching an OCI compute instance."""

    display_name: str
    compartment_id: str
    availability_domain: str
    subnet_id: str
    vcn_name: str
    shape: str
    shape_meta: Dict[str, Any]
    ocpus: Optional[float]
    memory_gb: Optional[float]
    boot_gb: Optional[int]
    image_id: str
    image_name: str
    os_family: str
    ssh_user: str
    ssh_pub_key: Optional[Path]
    generate_new_key: bool
    secondary_pub_key: Optional[Path]
    pv_encryption: bool
    assign_public_ip: bool
    nsg_ids: Tuple[str, ...] = ()
    retry_capacity: bool = False
    retry_interval: int = 60
    candidate_ads: Tuple[str, ...] = ()
    skipped_zero_ads: Tuple[str, ...] = ()
    ad_order_label: str = ""
    fault_domain: Optional[str] = None
    fault_domain_explicit: bool = False
    wait_running: bool = True


@dataclass(frozen=True)
class LocalKeyRecord:
    """Represent a local SSH key classified by scope and live VM IP sync state."""

    private_path: Path
    public_path: Optional[Path]
    scope: str
    parsed_user: Optional[str]
    parsed_ip: Optional[str]
    has_pub: bool
    sync_status: str
    matched_vm_name: Optional[str] = None


@dataclass
class OciEnvironmentStatus:
    """Represent local OCI CLI readiness, config integrity, and IAM verification."""

    oci_bin: Optional[Path] = None
    oci_version: Optional[str] = None
    config_file: Path = field(default_factory=_default_config_path)
    profile: str = field(default_factory=_default_profile_name)
    config_exists: bool = False
    profile_exists: bool = False
    key_file_path: Optional[Path] = None
    key_file_exists: bool = False
    security_token_file: Optional[Path] = None
    is_security_token: bool = False
    tenancy_ocid: Optional[str] = None
    user_ocid: Optional[str] = None
    fingerprint: Optional[str] = None
    region: Optional[str] = None
    auth_verified: bool = False
    home_region: Optional[str] = None
    subscribed_regions: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def is_ready(self) -> bool:
        """Return True when CLI binary, config, credential file, and IAM auth are valid."""
        return bool(
            self.oci_bin
            and self.config_exists
            and self.profile_exists
            and self.key_file_exists
            and self.auth_verified
        )

    @property
    def exit_code(self) -> int:
        """Return structured status code aligned with scripts/vm-oci.bat."""
        if not self.oci_bin:
            return 3
        if not self.is_ready:
            return 2
        return 0


# =============================================================================
# LAYER 2 - EXTERNAL GATEWAYS (OciCliClient FACADE + LocalCredentialStore REPO)
# =============================================================================


def _safe_call(fn: Callable[[], T], default: T) -> T:
    """Invoke a callable and return default if OciError is raised."""
    try:
        return fn()
    except OciError:
        return default


def kebab_to_camel(key: str) -> str:
    """Convert OCI JSON response kebab-case keys to camelCase for PUT payloads."""
    parts = key.split("-")
    return parts[0] + "".join(p.capitalize() for p in parts[1:])


def convert_keys_to_camel(obj: Any) -> Any:
    """Recursively convert dictionary keys from kebab-case to camelCase, skipping None."""
    if isinstance(obj, list):
        return [convert_keys_to_camel(item) for item in obj]
    if isinstance(obj, dict):
        converted: Dict[str, Any] = {}
        for k, v in obj.items():
            if v is None:
                continue
            converted[kebab_to_camel(k)] = convert_keys_to_camel(v)
        return converted
    return obj


def subtract_calendar_months(dt: datetime.datetime, months: int) -> datetime.datetime:
    """Compute the first UTC day of the calendar month N months back accurately."""
    months = max(1, int(months))
    total_months = (dt.year * 12 + (dt.month - 1)) - (months - 1)
    year = total_months // 12
    month = (total_months % 12) + 1
    return datetime.datetime(year, month, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)


def classify_oci_error(args: List[str], returncode: int, stderr: str, stdout: str = "") -> OciError:
    """Classify non-zero OCI subprocess output into transient capacity or permanent error."""
    # [1] Facade Exception Classifier: separate retryable capacity errors from permanent errors
    combined = f"{stderr}\n{stdout}".lower()
    transient_markers = (
        "out of host capacity",
        "out of capacity",
        "toomanyrequests",
        "internalerror",
        "serviceunavailable",
        '"status": 429',
        '"status": 500',
        '"status": 503',
    )
    if any(marker in combined for marker in transient_markers):
        return OciTransientCapacityError(args, returncode, stderr, stdout)
    return OciPermanentApiError(args, returncode, stderr, stdout)


# [OCI CLI Facade]
#
# Encapsulates OCI CLI binary discovery, interpolation-safe INI parsing,
# automatic security-token auth, classified subprocess errors, and parallel
# tenancy read/write operations behind one testable facade.
class OciCliClient:
    """Facade wrapping local OCI CLI execution, diagnostics, and resource operations."""

    def __init__(
        self,
        config_file: Optional[Path] = None,
        profile: Optional[str] = None,
        region_override: Optional[str] = None,
        max_workers: int = 8,
    ) -> None:
        self.config_file: Path = (config_file or _default_config_path()).expanduser()
        self.profile: str = profile or _default_profile_name()
        self.region_override: Optional[str] = region_override or _default_region_override()
        self.max_workers: int = max_workers
        self.env_status: Optional[OciEnvironmentStatus] = None
        self._cached_audit: Optional[Dict[str, Any]] = None
        self._cached_audit_months: int = 0
        self._root_compartment_name: Optional[str] = None

    def invalidate_audit_cache(self) -> None:
        """Clear cached tenancy audit snapshot after any mutating cloud action."""
        self._cached_audit = None
        self._cached_audit_months = 0

    def get_cached_audit(self, *, months: int = 1, force_refresh: bool = False) -> Dict[str, Any]:
        """Return cached tenancy audit snapshot or refresh live from OCI when stale."""
        # [5] Facade Session Cache: avoid repeating multi-wave OCI audits across interactive menu loops
        if not force_refresh and self._cached_audit is not None and self._cached_audit_months >= months:
            return self._cached_audit
        data = self.collect_full_tenancy_audit(months=months)
        self._cached_audit = data
        self._cached_audit_months = months
        return data

    @staticmethod
    def resolve_oci_binary() -> Optional[Path]:
        """Locate the oci CLI executable dynamically from OCI_CLI_BIN or PATH."""
        env_bin = os.environ.get("OCI_CLI_BIN")
        if env_bin:
            p = Path(env_bin).expanduser()
            if p.is_file():
                return p
        found = shutil.which("oci") or shutil.which("oci.exe")
        if found:
            return Path(found)
        return None

    def diagnose(self, *, check_live_auth: bool = True) -> OciEnvironmentStatus:
        """Inspect OCI CLI binary, config file integrity, token auth, and live IAM."""
        # [2] Facade Config Inspection: use interpolation=None and detect security_token_file
        status = OciEnvironmentStatus(config_file=self.config_file, profile=self.profile)
        status.oci_bin = self.resolve_oci_binary()
        if not status.oci_bin:
            status.errors.append(
                "OCI CLI executable ('oci') was not found on PATH. Run scripts\\vm-oci.bat to install via winget."
            )
            self.env_status = status
            return status

        try:
            ver_proc = subprocess.run(
                [str(status.oci_bin), "--version"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
            )
            if ver_proc.returncode == 0:
                status.oci_version = ver_proc.stdout.strip().splitlines()[0]
        except Exception:
            status.oci_version = None

        if not self.config_file.is_file():
            status.errors.append(
                f"OCI config file not found at {self.config_file}. Run scripts\\vm-oci.bat to bootstrap IAM."
            )
            self.env_status = status
            return status
        status.config_exists = True

        parser = configparser.ConfigParser(interpolation=None)
        try:
            parser.read(self.config_file, encoding="utf-8")
        except Exception as exc:
            status.errors.append(f"Failed to parse {self.config_file}: {exc}")
            self.env_status = status
            return status

        profile_map: Optional[Dict[str, str]] = None
        if self.profile == "DEFAULT":
            if parser.defaults():
                profile_map = dict(parser.defaults())
        elif parser.has_section(self.profile):
            profile_map = dict(parser[self.profile])

        if not profile_map:
            status.errors.append(f"Profile [{self.profile}] was not found in {self.config_file}.")
            self.env_status = status
            return status
        status.profile_exists = True

        status.tenancy_ocid = profile_map.get("tenancy")
        status.user_ocid = profile_map.get("user")
        status.fingerprint = profile_map.get("fingerprint")
        status.region = self.region_override or profile_map.get("region")
        raw_key = profile_map.get("key_file", "").strip()
        raw_token = profile_map.get("security_token_file", "").strip()

        if raw_token:
            token_path = Path(os.path.expanduser(raw_token))
            status.security_token_file = token_path
            status.is_security_token = True
            if not token_path.is_file():
                status.errors.append(
                    f"Configured security_token_file does not exist on disk: {token_path}. "
                    "Re-run 'oci session authenticate'."
                )

        required_fields = ["key_file"] if status.is_security_token else ["tenancy", "user", "fingerprint", "key_file"]
        missing_fields = [k for k in required_fields if not profile_map.get(k)]
        if not status.region:
            missing_fields.append("region")
        if missing_fields:
            status.errors.append(
                f"Profile [{self.profile}] is missing required field(s): {', '.join(missing_fields)}."
            )

        if raw_key:
            key_path = Path(os.path.expanduser(raw_key))
            status.key_file_path = key_path
            if key_path.is_file():
                status.key_file_exists = True
            else:
                status.errors.append(
                    f"Configured key_file does not exist on disk: {key_path}. "
                    "Move or repair config before re-running oci setup bootstrap."
                )

        self.env_status = status
        if not check_live_auth or not status.key_file_exists or missing_fields or status.errors:
            return status

        try:
            resp = self.run_json(["iam", "region-subscription", "list"], timeout=35)
            subs = resp.get("data", []) if isinstance(resp, dict) else []
            status.subscribed_regions = [item.get("region-name", "") for item in subs if item.get("region-name")]
            for item in subs:
                if item.get("is-home-region"):
                    status.home_region = item.get("region-name")
                    break
            if not status.tenancy_ocid and subs:
                # Security-token profiles can still infer tenancy from config or compartments later
                status.tenancy_ocid = profile_map.get("tenancy")
            status.auth_verified = True
        except OciError as exc:
            status.errors.append(f"Live IAM verification failed: {exc}")

        self.env_status = status
        return status

    def _base_cmd(self) -> List[str]:
        """Build the base oci executable invocation with global config/profile/region/auth flags."""
        if not self.env_status or not self.env_status.oci_bin:
            oci_bin = self.resolve_oci_binary()
            if not oci_bin:
                raise OciConfigError([], 3, "OCI CLI binary not found.")
        else:
            oci_bin = self.env_status.oci_bin

        cmd = [
            str(oci_bin),
            "--config-file",
            str(self.config_file),
            "--profile",
            self.profile,
        ]
        if self.region_override:
            cmd.extend(["--region", self.region_override])
        if self.env_status and self.env_status.is_security_token:
            cmd.extend(["--auth", "security_token"])
        return cmd

    def run_json(self, args: List[str], *, timeout: int = 120) -> Any:
        """Execute an oci CLI command with --output json and return parsed JSON."""
        # [3] Facade Subprocess Boundary: map timeout, non-zero exit, and bad JSON to typed OciError
        cmd = [*self._base_cmd(), *args, "--output", "json"]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise OciTimeoutError(args, 124, f"OCI CLI timed out after {timeout}s: {' '.join(args)}") from exc
        except OSError as exc:
            raise OciConfigError(args, 3, f"Failed to execute OCI CLI: {exc}") from exc

        if proc.returncode != 0:
            raise classify_oci_error(args, proc.returncode, proc.stderr, proc.stdout)
        text = proc.stdout.strip()
        if not text:
            return {}
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise OciConfigError(args, 1, f"Failed to decode OCI JSON output: {exc}", proc.stdout) from exc

    def run_json_with_temp_files(
        self,
        args_builder: Callable[[Dict[str, Path]], List[str]],
        payloads: Dict[str, Any],
        *,
        timeout: int = 180,
    ) -> Any:
        """Write complex JSON payloads to temp files, execute oci, and clean up safely."""
        # [4] Facade Payload Isolation: keep complex JSON in file:// paths for cross-shell safety
        with tempfile.TemporaryDirectory(prefix="oci_cli_payload_") as tmp_dir:
            paths: Dict[str, Path] = {}
            for key, value in payloads.items():
                target = Path(tmp_dir) / f"{key}.json"
                target.write_text(json.dumps(value, indent=2), encoding="utf-8")
                paths[key] = target
            args = args_builder(paths)
            return self.run_json(args, timeout=timeout)

    def run_parallel(self, tasks: List[Tuple[str, Callable[[], Any]]]) -> Dict[str, Any]:
        """Execute independent read-only OCI tasks concurrently and map results by key."""
        if not tasks:
            return {}
        results: Dict[str, Any] = {}
        workers = min(self.max_workers, max(1, len(tasks)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            future_map = {pool.submit(fn): key for key, fn in tasks}
            for fut in as_completed(future_map):
                key = future_map[fut]
                results[key] = fut.result()
        return results

    @property
    def tenancy_ocid(self) -> str:
        """Return active tenancy OCID after environment validation."""
        if not self.env_status or not self.env_status.tenancy_ocid:
            raise OciConfigError([], 2, "Tenancy OCID unavailable - run diagnose() first.")
        return self.env_status.tenancy_ocid

    @property
    def user_ocid(self) -> str:
        """Return active IAM user OCID after environment validation."""
        if not self.env_status or not self.env_status.user_ocid:
            raise OciConfigError([], 2, "User OCID unavailable - run diagnose() first.")
        return self.env_status.user_ocid

    @property
    def home_region(self) -> Optional[str]:
        """Return dynamically discovered tenancy home region."""
        if not self.env_status:
            return None
        return self.env_status.home_region or self.env_status.region

    @property
    def active_fingerprint(self) -> str:
        """Return active API signing key fingerprint from config."""
        if not self.env_status or not self.env_status.fingerprint:
            return ""
        return self.env_status.fingerprint

    def get_root_compartment_name(self) -> str:
        """Resolve real OCI root compartment (tenancy) name dynamically, falling back to 'root'."""
        if self._root_compartment_name:
            return self._root_compartment_name
        tid = self.env_status.tenancy_ocid if (self.env_status and self.env_status.tenancy_ocid) else ""
        if tid:
            resp = _safe_call(
                lambda: self.run_json(["iam", "tenancy", "get", "--tenancy-id", tid], timeout=25),
                default={},
            )
            live_name = str((resp.get("data") or {}).get("name") or "").strip()
            if live_name:
                self._root_compartment_name = live_name
                return live_name
        return "root"

    def list_all_compartments(self) -> List[CompartmentRef]:
        """Return root compartment (resolved dynamically by tenancy name) plus all ACTIVE sub-compartments."""
        root_name = self.get_root_compartment_name()
        compartments = [CompartmentRef(id=self.tenancy_ocid, name=root_name, is_root=True)]
        resp = _safe_call(
            lambda: self.run_json(
                [
                    "iam",
                    "compartment",
                    "list",
                    "--compartment-id",
                    self.tenancy_ocid,
                    "--compartment-id-in-subtree",
                    "true",
                    "--all",
                ]
            ),
            default={},
        )
        for comp in resp.get("data", []):
            if comp.get("lifecycle-state") == "ACTIVE":
                compartments.append(
                    CompartmentRef(
                        id=comp["id"],
                        name=comp.get("name", comp["id"]),
                        is_root=False,
                    )
                )
        return compartments

    def ensure_compartment(self, name: str, description: str) -> CompartmentRef:
        """Return existing ACTIVE child compartment by name or create it under tenancy root."""
        for comp in self.list_all_compartments():
            if not comp.is_root and comp.name.lower() == name.lower():
                return comp
        resp = self.run_json(
            [
                "iam",
                "compartment",
                "create",
                "--compartment-id",
                self.tenancy_ocid,
                "--name",
                name,
                "--description",
                description,
                "--wait-for-state",
                "ACTIVE",
            ],
            timeout=180,
        )
        data = resp.get("data", {})
        return CompartmentRef(id=data["id"], name=data.get("name", name), is_root=False)

    def list_availability_domains(self, compartment_id: Optional[str] = None) -> List[str]:
        """Return Availability Domain names for the target compartment."""
        cid = compartment_id or self.tenancy_ocid
        resp = self.run_json(["iam", "availability-domain", "list", "--compartment-id", cid])
        return [ad["name"] for ad in resp.get("data", []) if ad.get("name")]

    def list_fault_domains(self, compartment_id: str, availability_domain: str) -> List[str]:
        """Return Fault Domain names dynamically for one Availability Domain."""
        if not availability_domain:
            return []
        rows = _safe_call(
            lambda: self.run_json(
                [
                    "iam",
                    "fault-domain",
                    "list",
                    "--compartment-id",
                    compartment_id,
                    "--availability-domain",
                    availability_domain,
                    "--all",
                ]
            ).get("data", []),
            default=[],
        )
        return [str(r["name"]) for r in rows if r.get("name")]

    def list_shapes_deduped(
        self,
        compartment_id: Optional[str] = None,
        availability_domain: Optional[str] = None,
    ) -> Dict[str, Dict[str, Any]]:
        """Discover all compute shapes available in the compartment with live metadata."""
        cid = compartment_id or self.tenancy_ocid
        args = ["compute", "shape", "list", "--compartment-id", cid, "--all"]
        if availability_domain:
            args.extend(["--availability-domain", availability_domain])
        rows = self.run_json(args).get("data", [])
        shapes: Dict[str, Dict[str, Any]] = {}
        for row in rows:
            name = row.get("shape")
            if name and name not in shapes:
                shapes[name] = row
        return shapes

    def list_images_for_shape(
        self,
        compartment_id: str,
        shape: str,
        *,
        operating_system: Optional[str] = None,
        operating_system_version: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Discover compatible OS images for a compute shape sorted newest first."""
        args = [
            "compute",
            "image",
            "list",
            "--compartment-id",
            compartment_id,
            "--shape",
            shape,
            "--sort-by",
            "TIMECREATED",
            "--sort-order",
            "DESC",
            "--all",
        ]
        if operating_system:
            args.extend(["--operating-system", operating_system])
        if operating_system_version:
            args.extend(["--operating-system-version", operating_system_version])
        return self.run_json(args).get("data", [])

    def get_vcn_limit(self) -> Optional[int]:
        """Query live regional vcn-count service limit from OCI Limits API."""
        rows = _safe_call(
            lambda: self.run_json(
                [
                    "limits",
                    "value",
                    "list",
                    "--compartment-id",
                    self.tenancy_ocid,
                    "--service-name",
                    "vcn",
                    "--name",
                    "vcn-count",
                ]
            ).get("data", []),
            default=[],
        )
        for row in rows:
            if row.get("name") == "vcn-count" and row.get("value") is not None:
                return int(row["value"])
        return None

    def get_live_quota_and_billing(self, *, months: int = 1) -> Dict[str, Any]:
        """Fetch live storage/compute/VCN limits, shapes, subscription plan, budgets, and cost."""
        now_utc = datetime.datetime.now(datetime.timezone.utc)
        start_dt = subtract_calendar_months(now_utc, months)
        end_dt = (now_utc + datetime.timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
        start_iso = start_dt.strftime("%Y-%m-%dT00:00:00Z")
        end_iso = end_dt.strftime("%Y-%m-%dT00:00:00Z")

        tasks: List[Tuple[str, Callable[[], Any]]] = [
            (
                "block_limits",
                lambda: _safe_call(
                    lambda: self.run_json(
                        [
                            "limits",
                            "value",
                            "list",
                            "--compartment-id",
                            self.tenancy_ocid,
                            "--service-name",
                            "block-storage",
                            "--all",
                        ]
                    ).get("data", []),
                    default=[],
                ),
            ),
            (
                "compute_limits",
                lambda: _safe_call(
                    lambda: self.run_json(
                        [
                            "limits",
                            "value",
                            "list",
                            "--compartment-id",
                            self.tenancy_ocid,
                            "--service-name",
                            "compute",
                            "--all",
                        ]
                    ).get("data", []),
                    default=[],
                ),
            ),
            ("vcn_limit", lambda: self.get_vcn_limit()),
            (
                "shapes",
                lambda: _safe_call(lambda: self.list_shapes_deduped(self.tenancy_ocid), default={}),
            ),
            (
                "budgets",
                lambda: _safe_call(
                    lambda: self.run_json(
                        ["budgets", "budget", "budget", "list", "--compartment-id", self.tenancy_ocid]
                    ).get("data", []),
                    default=[],
                ),
            ),
            (
                "cost",
                lambda: _safe_call(
                    lambda: self.run_json(
                        [
                            "usage-api",
                            "usage-summary",
                            "request-summarized-usages",
                            "--tenant-id",
                            self.tenancy_ocid,
                            "--time-usage-started",
                            start_iso,
                            "--time-usage-ended",
                            end_iso,
                            "--granularity",
                            "MONTHLY",
                            "--query-type",
                            "COST",
                            "--group-by",
                            '["skuPartNumber","skuName","unit"]',
                        ]
                    )
                    .get("data", {})
                    .get("items", []),
                    default=[],
                ),
            ),
        ]

        if self.home_region:
            hr = self.home_region
            tasks.append(
                (
                    "subscriptions",
                    lambda r=hr: _safe_call(
                        lambda: self.run_json(
                            [
                                "osp-gateway",
                                "subscription-service",
                                "subscription",
                                "list",
                                "--compartment-id",
                                self.tenancy_ocid,
                                "--osp-home-region",
                                r,
                            ]
                        )
                        .get("data", {})
                        .get("items", []),
                        default=[],
                    ),
                )
            )

        fetched = self.run_parallel(tasks)
        block_limits = fetched.get("block_limits", [])
        compute_limits = fetched.get("compute_limits", [])
        vcn_limit = fetched.get("vcn_limit")
        shapes = fetched.get("shapes", {})
        subs = fetched.get("subscriptions", [])
        budgets = fetched.get("budgets", [])
        cost_items = fetched.get("cost", [])

        free_storage_gb: Optional[int] = None
        free_backup_count: Optional[int] = None
        paid_storage_per_ad_gb: Optional[int] = None
        for row in block_limits:
            name = row.get("name")
            val = row.get("value")
            if val is None:
                continue
            if name == "total-free-storage-gb-regional":
                free_storage_gb = int(val)
            elif name == "total-free-storage-gb" and free_storage_gb is None:
                free_storage_gb = int(val)
            elif name == "free-backup-count":
                free_backup_count = int(val)
            elif name == "total-storage-gb" and paid_storage_per_ad_gb is None:
                paid_storage_per_ad_gb = int(val)

        compute_limit_index: Dict[str, List[Dict[str, Any]]] = {}
        for row in compute_limits:
            lname = row.get("name")
            if lname:
                compute_limit_index.setdefault(lname, []).append(row)

        primary_sub = subs[0] if subs else {}
        plan_type = primary_sub.get("plan-type") or "UNKNOWN"
        upgrade_state = primary_sub.get("upgrade-state") or ""
        total_cost = sum(float(it.get("computed-amount") or 0.0) for it in cost_items)
        currency = next(
            (it.get("currency") for it in cost_items if it.get("currency")),
            primary_sub.get("currency-code") or "USD",
        )

        return {
            "now_utc": now_utc.isoformat(),
            "window_start": start_iso,
            "window_end": end_iso,
            "plan_type": plan_type,
            "upgrade_state": upgrade_state,
            "vcn_limit": vcn_limit,
            "free_storage_gb": free_storage_gb,
            "free_backup_count": free_backup_count,
            "paid_storage_per_ad_gb": paid_storage_per_ad_gb,
            "compute_limit_index": compute_limit_index,
            "shapes": shapes,
            "budgets": budgets,
            "cost_items": cost_items,
            "total_cost": total_cost,
            "currency": currency,
        }

    def collect_full_tenancy_audit(
        self,
        *,
        compartment_id: Optional[str] = None,
        months: int = 1,
        include_terminated: bool = False,
    ) -> Dict[str, Any]:
        """Collect complete tenancy graph linking compute, VCN/subnets/NSGs/LPGs, storage, quotas, billing, and keys."""
        wave1 = self.run_parallel(
            [
                (
                    "compartments",
                    lambda: (
                        [CompartmentRef(id=compartment_id, name=compartment_id, is_root=False)]
                        if compartment_id
                        else self.list_all_compartments()
                    ),
                ),
                ("ads", lambda: self.list_availability_domains()),
                ("qb", lambda: self.get_live_quota_and_billing(months=months)),
                (
                    "api_keys",
                    lambda: _safe_call(
                        lambda: self.run_json(["iam", "user", "api-key", "list", "--user-id", self.user_ocid]).get(
                            "data", []
                        ),
                        default=[],
                    )
                    if self.env_status and self.env_status.user_ocid
                    else [],
                ),
            ]
        )
        compartments: List[CompartmentRef] = wave1["compartments"]
        comp_ids = [c.id for c in compartments]
        ads: List[str] = wave1["ads"]
        qb: Dict[str, Any] = wave1["qb"]
        api_keys: List[Dict[str, Any]] = wave1["api_keys"]

        wave2_tasks: List[Tuple[str, Callable[[], Any]]] = []
        for cid in comp_ids:
            wave2_tasks.append(
                (
                    f"inst:{cid}",
                    lambda c=cid: _safe_call(
                        lambda: self.run_json(["compute", "instance", "list", "--compartment-id", c, "--all"]).get(
                            "data", []
                        ),
                        default=[],
                    ),
                )
            )
            wave2_tasks.append(
                (
                    f"vcn:{cid}",
                    lambda c=cid: _safe_call(
                        lambda: self.run_json(["network", "vcn", "list", "--compartment-id", c, "--all"]).get(
                            "data", []
                        ),
                        default=[],
                    ),
                )
            )
            for ad in ads:
                wave2_tasks.append(
                    (
                        f"bv:{cid}:{ad}",
                        lambda c=cid, a=ad: _safe_call(
                            lambda: self.run_json(
                                ["bv", "boot-volume", "list", "--compartment-id", c, "--availability-domain", a, "--all"]
                            ).get("data", []),
                            default=[],
                        ),
                    )
                )
                wave2_tasks.append(
                    (
                        f"bva:{cid}:{ad}",
                        lambda c=cid, a=ad: _safe_call(
                            lambda: self.run_json(
                                [
                                    "compute",
                                    "boot-volume-attachment",
                                    "list",
                                    "--compartment-id",
                                    c,
                                    "--availability-domain",
                                    a,
                                    "--all",
                                ]
                            ).get("data", []),
                            default=[],
                        ),
                    )
                )
                wave2_tasks.append(
                    (
                        f"vol:{cid}:{ad}",
                        lambda c=cid, a=ad: _safe_call(
                            lambda: self.run_json(
                                ["bv", "volume", "list", "--compartment-id", c, "--availability-domain", a, "--all"]
                            ).get("data", []),
                            default=[],
                        ),
                    )
                )
                wave2_tasks.append(
                    (
                        f"va:{cid}:{ad}",
                        lambda c=cid, a=ad: _safe_call(
                            lambda: self.run_json(
                                [
                                    "compute",
                                    "volume-attachment",
                                    "list",
                                    "--compartment-id",
                                    c,
                                    "--availability-domain",
                                    a,
                                    "--all",
                                ]
                            ).get("data", []),
                            default=[],
                        ),
                    )
                )
        wave2 = self.run_parallel(wave2_tasks)

        raw_insts: List[Dict[str, Any]] = []
        raw_vcns: List[Dict[str, Any]] = []
        for cid in comp_ids:
            for inst in wave2.get(f"inst:{cid}", []):
                if not include_terminated and inst.get("lifecycle-state") == "TERMINATED":
                    continue
                raw_insts.append(inst)
            raw_vcns.extend(wave2.get(f"vcn:{cid}", []))

        wave3_tasks: List[Tuple[str, Callable[[], Any]]] = []
        image_ids: set[str] = set()
        for inst in raw_insts:
            iid = inst["id"]
            if inst.get("lifecycle-state") != "TERMINATED":
                wave3_tasks.append(
                    (
                        f"vnic:{iid}",
                        lambda x=iid: _safe_call(
                            lambda: self.run_json(["compute", "instance", "list-vnics", "--instance-id", x]).get(
                                "data", []
                            ),
                            default=[],
                        ),
                    )
                )
            if inst.get("image-id"):
                image_ids.add(inst["image-id"])

        for img_id in sorted(image_ids):
            wave3_tasks.append(
                (
                    f"img:{img_id}",
                    lambda im=img_id: _safe_call(
                        lambda: self.run_json(["compute", "image", "get", "--image-id", im])
                        .get("data", {})
                        .get("display-name", "Unknown"),
                        default="Unknown",
                    ),
                )
            )

        for v in raw_vcns:
            vid = v["id"]
            cid = v["compartment-id"]
            for res_key, subcmd in (
                ("subnets", ["network", "subnet", "list"]),
                ("igws", ["network", "internet-gateway", "list"]),
                ("nats", ["network", "nat-gateway", "list"]),
                ("sgws", ["network", "service-gateway", "list"]),
                ("lpgs", ["network", "local-peering-gateway", "list"]),
                ("rts", ["network", "route-table", "list"]),
                ("sls", ["network", "security-list", "list"]),
                ("nsgs", ["network", "nsg", "list"]),
            ):
                wave3_tasks.append(
                    (
                        f"{res_key}:{vid}",
                        lambda sc=subcmd, c=cid, x=vid: _safe_call(
                            lambda: self.run_json([*sc, "--compartment-id", c, "--vcn-id", x, "--all"]).get("data", []),
                            default=[],
                        ),
                    )
                )
        wave3 = self.run_parallel(wave3_tasks)

        # Fetch NSG rules in parallel so audit displays NSG SSH/ingress rules cleanly
        nsg_rule_tasks: List[Tuple[str, Callable[[], Any]]] = []
        for v in raw_vcns:
            for nsg in wave3.get(f"nsgs:{v['id']}", []):
                nid = nsg["id"]
                nsg_rule_tasks.append(
                    (
                        nid,
                        lambda x=nid: _safe_call(
                            lambda: self.run_json(["network", "nsg", "rules", "list", "--nsg-id", x, "--all"]).get(
                                "data", []
                            ),
                            default=[],
                        ),
                    )
                )
        nsg_rules_by_id = self.run_parallel(nsg_rule_tasks)

        inst_name_by_id: Dict[str, str] = {i["id"]: i.get("display-name", i["id"]) for i in raw_insts}
        vcn_by_id: Dict[str, Dict[str, Any]] = {v["id"]: v for v in raw_vcns}
        subnet_by_id: Dict[str, Dict[str, Any]] = {}
        nsg_name_by_id: Dict[str, str] = {}
        for v in raw_vcns:
            for s in wave3.get(f"subnets:{v['id']}", []):
                subnet_by_id[s["id"]] = s
            for n in wave3.get(f"nsgs:{v['id']}", []):
                nsg_name_by_id[n["id"]] = n.get("display-name", n["id"])

        volumes: List[VolumeRecord] = []
        vols_by_instance: Dict[str, List[VolumeRecord]] = {}
        for cid in comp_ids:
            for ad in ads:
                bv_owner: Dict[str, str] = {}
                for att in wave2.get(f"bva:{cid}:{ad}", []):
                    if att.get("lifecycle-state") == "ATTACHED":
                        bv_owner[att.get("boot-volume-id", "")] = att.get("instance-id", "")
                for bv in wave2.get(f"bv:{cid}:{ad}", []):
                    if bv.get("lifecycle-state") == "TERMINATED":
                        continue
                    owner_id = bv_owner.get(bv["id"])
                    entry = VolumeRecord(
                        id=bv["id"],
                        volume_type="BOOT",
                        name=bv.get("display-name", "-"),
                        size_gb=int(bv.get("size-in-gbs") or 0),
                        vpu=bv.get("vpus-per-gb"),
                        state=bv.get("lifecycle-state", "-"),
                        owner_instance_id=owner_id,
                        owner_instance_name=inst_name_by_id.get(owner_id, owner_id) if owner_id else None,
                        attachment="ATTACHED" if owner_id else "UNUSED (ORPHAN)",
                        ad=ad,
                        compartment_id=cid,
                    )
                    volumes.append(entry)
                    if owner_id:
                        vols_by_instance.setdefault(owner_id, []).append(entry)

                vol_owner: Dict[str, str] = {}
                for att in wave2.get(f"va:{cid}:{ad}", []):
                    if att.get("lifecycle-state") == "ATTACHED":
                        vol_owner[att.get("volume-id", "")] = att.get("instance-id", "")
                for vol in wave2.get(f"vol:{cid}:{ad}", []):
                    if vol.get("lifecycle-state") == "TERMINATED":
                        continue
                    owner_id = vol_owner.get(vol["id"])
                    entry = VolumeRecord(
                        id=vol["id"],
                        volume_type="BLOCK",
                        name=vol.get("display-name", "-"),
                        size_gb=int(vol.get("size-in-gbs") or 0),
                        vpu=vol.get("vpus-per-gb"),
                        state=vol.get("lifecycle-state", "-"),
                        owner_instance_id=owner_id,
                        owner_instance_name=inst_name_by_id.get(owner_id, owner_id) if owner_id else None,
                        attachment="ATTACHED" if owner_id else "UNUSED (ORPHAN)",
                        ad=ad,
                        compartment_id=cid,
                    )
                    volumes.append(entry)
                    if owner_id:
                        vols_by_instance.setdefault(owner_id, []).append(entry)

        instances: List[ComputeInstance] = []
        instances_by_subnet: Dict[str, List[ComputeInstance]] = {}
        vnics_by_vcn_id: Dict[str, List[Dict[str, Any]]] = {}
        vnics_by_nsg_id: Dict[str, List[Dict[str, Any]]] = {}
        for inst in raw_insts:
            iid = inst["id"]
            iname = inst.get("display-name", "")
            istate = inst.get("lifecycle-state", "")
            vnics = wave3.get(f"vnic:{iid}", [])
            pub_ips = tuple(v["public-ip"] for v in vnics if v.get("public-ip"))
            priv_ips = tuple(v["private-ip"] for v in vnics if v.get("private-ip"))
            subnet_ids = tuple(v["subnet-id"] for v in vnics if v.get("subnet-id"))
            primary_vnic = next((v for v in vnics if v.get("is-primary")), vnics[0] if vnics else None)
            primary_vnic_id = str(primary_vnic.get("id") or "") if primary_vnic else ""
            inst_nsg_ids: List[str] = []
            inst_nsg_names: List[str] = []
            for v_obj in vnics:
                v_sid = str(v_obj.get("subnet-id") or "")
                v_sub = subnet_by_id.get(v_sid)
                v_vid = str(v_sub.get("vcn-id") or "") if v_sub else ""
                v_sname = str(v_sub.get("display-name") or v_sid) if v_sub else v_sid
                v_nsg_ids = list(v_obj.get("nsg-ids") or [])
                v_nsg_names = [nsg_name_by_id.get(nid, nid) for nid in v_nsg_ids]
                for nid, nname in zip(v_nsg_ids, v_nsg_names):
                    if nid not in inst_nsg_ids:
                        inst_nsg_ids.append(nid)
                        inst_nsg_names.append(nname)
                vnic_rec: Dict[str, Any] = {
                    "vnic_id": str(v_obj.get("id") or ""),
                    "is_primary": bool(v_obj.get("is-primary", False)),
                    "display_name": str(v_obj.get("display-name") or ""),
                    "private_ip": str(v_obj.get("private-ip") or "-"),
                    "public_ip": str(v_obj.get("public-ip") or "-"),
                    "subnet_id": v_sid,
                    "subnet_name": v_sname,
                    "nsg_ids": v_nsg_ids,
                    "nsg_names": v_nsg_names,
                    "instance_id": iid,
                    "instance_name": iname or iid,
                    "instance_state": istate,
                }
                if v_vid:
                    vnics_by_vcn_id.setdefault(v_vid, []).append(vnic_rec)
                for nid in v_nsg_ids:
                    vnics_by_nsg_id.setdefault(nid, []).append(vnic_rec)
            vcn_labels: List[str] = []
            subnet_labels: List[str] = []
            for sid in subnet_ids:
                sub = subnet_by_id.get(sid)
                if sub:
                    subnet_labels.append(sub.get("display-name", sid))
                    vcn = vcn_by_id.get(sub.get("vcn-id", ""))
                    if vcn and vcn.get("display-name") not in vcn_labels:
                        vcn_labels.append(vcn.get("display-name", sub.get("vcn-id", "")))

            sc = inst.get("shape-config") or {}
            img_id = inst.get("image-id", "")
            attached_vols = vols_by_instance.get(iid, [])
            boot_gb = sum(v.size_gb for v in attached_vols if v.volume_type == "BOOT") or None
            block_gb = sum(v.size_gb for v in attached_vols if v.volume_type == "BLOCK")

            rec = ComputeInstance(
                id=iid,
                display_name=iname,
                state=istate,
                shape=inst.get("shape", ""),
                ocpus=float(sc["ocpus"]) if sc.get("ocpus") is not None else None,
                memory_gb=float(sc["memory-in-gbs"]) if sc.get("memory-in-gbs") is not None else None,
                availability_domain=inst.get("availability-domain", ""),
                fault_domain=inst.get("fault-domain", ""),
                compartment_id=inst.get("compartment-id", ""),
                public_ips=pub_ips,
                private_ips=priv_ips,
                subnet_ids=subnet_ids,
                subnet_names=tuple(subnet_labels),
                vcn_names=tuple(vcn_labels),
                primary_vnic_id=primary_vnic_id,
                nsg_ids=tuple(inst_nsg_ids),
                nsg_names=tuple(inst_nsg_names),
                image_id=img_id,
                image_name=wave3.get(f"img:{img_id}", "Unknown"),
                boot_volume_gb=boot_gb,
                block_volume_gb=block_gb,
                attached_volume_ids=tuple(v.id for v in attached_vols),
                time_created=inst.get("time-created", ""),
            )
            instances.append(rec)
            for sid in subnet_ids:
                instances_by_subnet.setdefault(sid, []).append(rec)
        instances.sort(key=lambda r: (r.state != "RUNNING", r.display_name.lower()))

        networks: List[Dict[str, Any]] = []
        vcn_summaries: List[VcnSummary] = []
        for v in raw_vcns:
            vid = v["id"]
            subnets = wave3.get(f"subnets:{vid}", [])
            rts = wave3.get(f"rts:{vid}", [])
            sls = wave3.get(f"sls:{vid}", [])
            nsgs = wave3.get(f"nsgs:{vid}", [])
            igws = wave3.get(f"igws:{vid}", [])
            nats = wave3.get(f"nats:{vid}", [])
            sgws = wave3.get(f"sgws:{vid}", [])
            lpgs = wave3.get(f"lpgs:{vid}", [])

            rt_name_by_id = {r["id"]: r.get("display-name", r["id"]) for r in rts}
            sl_name_by_id = {s["id"]: s.get("display-name", s["id"]) for s in sls}
            gw_name_by_id: Dict[str, str] = {}
            for g in [*igws, *nats, *sgws, *lpgs]:
                gw_name_by_id[g["id"]] = g.get("display-name", g["id"])

            subnets_by_rt: Dict[str, List[str]] = {}
            subnets_by_sl: Dict[str, List[str]] = {}
            instances_by_sl: Dict[str, List[str]] = {}
            enriched_subnets: List[Dict[str, Any]] = []
            vcn_inst_count = 0

            for s in subnets:
                sid = s["id"]
                sname = s.get("display-name", sid)
                rt_id = s.get("route-table-id", "")
                sl_ids = s.get("security-list-ids") or []
                attached_insts = instances_by_subnet.get(sid, [])
                vcn_inst_count += len(attached_insts)

                if rt_id:
                    subnets_by_rt.setdefault(rt_id, []).append(sname)
                for sl_id in sl_ids:
                    subnets_by_sl.setdefault(sl_id, []).append(sname)
                    for inst_rec in attached_insts:
                        instances_by_sl.setdefault(sl_id, []).append(inst_rec.display_name)

                enriched_subnets.append(
                    {
                        "subnet": s,
                        "route_table_name": rt_name_by_id.get(rt_id, rt_id),
                        "security_list_names": [sl_name_by_id.get(x, x) for x in sl_ids],
                        "attached_instances": [x.to_dict() for x in attached_insts],
                    }
                )

            cidrs = tuple(v.get("cidr-blocks") or ([v["cidr-block"]] if v.get("cidr-block") else []))
            vcn_summaries.append(
                VcnSummary(
                    id=vid,
                    display_name=v.get("display-name", vid),
                    compartment_id=v.get("compartment-id", ""),
                    cidr_blocks=cidrs,
                    dns_label=v.get("dns-label") or "",
                    state=v.get("lifecycle-state") or "AVAILABLE",
                    subnet_count=len(subnets),
                    attached_instance_count=vcn_inst_count,
                )
            )
            networks.append(
                {
                    "vcn": v,
                    "attached_instance_count": vcn_inst_count,
                    "subnets": enriched_subnets,
                    "internet_gateways": igws,
                    "nat_gateways": nats,
                    "service_gateways": sgws,
                    "local_peering_gateways": lpgs,
                    "vnics": vnics_by_vcn_id.get(vid, []),
                    "nsgs": nsgs,
                    "nsg_rules": {n["id"]: nsg_rules_by_id.get(n["id"], []) for n in nsgs},
                    "nsg_vnics": {n["id"]: vnics_by_nsg_id.get(n["id"], []) for n in nsgs},
                    "gateway_names": gw_name_by_id,
                    "route_tables": [
                        {"route_table": rt, "attached_subnets": subnets_by_rt.get(rt["id"], [])}
                        for rt in rts
                    ],
                    "security_lists": [
                        {
                            "security_list": sl,
                            "attached_subnets": subnets_by_sl.get(sl["id"], []),
                            "protected_instances": sorted(set(instances_by_sl.get(sl["id"], []))),
                        }
                        for sl in sls
                    ],
                }
            )

        # Exclude TERMINATED and STOPPED instances from live active SKU consumption pace
        shape_usage: Dict[str, Dict[str, Any]] = {}
        for inst in instances:
            if inst.state in ("TERMINATED", "STOPPED", "STOPPING", "TERMINATING"):
                continue
            sname = inst.shape
            entry = shape_usage.setdefault(
                sname,
                {"shape": sname, "count": 0, "total_ocpus": 0.0, "total_ram_gb": 0.0},
            )
            entry["count"] += 1
            entry["total_ocpus"] += float(inst.ocpus or 0.0)
            entry["total_ram_gb"] += float(inst.memory_gb or 0.0)

        for sname, entry in shape_usage.items():
            live_info = resolve_shape_live_limits(sname, qb.get("shapes", {}), qb.get("compute_limit_index", {}))
            entry.update(live_info)

        total_boot_gb = sum(v.size_gb for v in volumes if v.volume_type == "BOOT")
        total_block_gb = sum(v.size_gb for v in volumes if v.volume_type == "BLOCK")
        total_storage_gb = total_boot_gb + total_block_gb
        orphans = [v for v in volumes if v.attachment != "ATTACHED"]

        audit_result = {
            "tenancy_ocid": self.tenancy_ocid,
            "region": self.env_status.region if self.env_status else None,
            "home_region": self.home_region,
            "compartments": [{"id": c.id, "name": c.name, "is_root": c.is_root} for c in compartments],
            "availability_domains": ads,
            "instances": instances,
            "vcn_summaries": vcn_summaries,
            "networks": networks,
            "volumes": volumes,
            "storage_summary": {
                "boot_volume_count": sum(1 for v in volumes if v.volume_type == "BOOT"),
                "boot_volume_gb": total_boot_gb,
                "block_volume_count": sum(1 for v in volumes if v.volume_type == "BLOCK"),
                "block_volume_gb": total_block_gb,
                "total_gb": total_storage_gb,
                "orphan_count": len(orphans),
                "free_storage_limit_gb": qb.get("free_storage_gb"),
                "free_backup_count": qb.get("free_backup_count"),
                "paid_storage_per_ad_gb": qb.get("paid_storage_per_ad_gb"),
            },
            "shape_usage": shape_usage,
            "quota_billing": qb,
            "api_keys": api_keys,
        }
        if compartment_id is None and not include_terminated:
            self._cached_audit = audit_result
            self._cached_audit_months = months
        return audit_result

    def list_instances_typed(
        self,
        *,
        include_terminated: bool = False,
        include_images_and_boot: bool = False,
    ) -> List[ComputeInstance]:
        """List compute instances across all active compartments as frozen dataclasses."""
        cids = [c.id for c in self.list_all_compartments()]
        comp_results = self.run_parallel(
            [
                (
                    cid,
                    lambda c=cid: _safe_call(
                        lambda: self.run_json(["compute", "instance", "list", "--compartment-id", c, "--all"]).get(
                            "data", []
                        ),
                        default=[],
                    ),
                )
                for cid in cids
            ]
        )
        raw_insts: List[Dict[str, Any]] = []
        for cid in cids:
            for inst in comp_results.get(cid, []):
                if not include_terminated and inst.get("lifecycle-state") == "TERMINATED":
                    continue
                raw_insts.append(inst)

        if not raw_insts:
            return []

        tasks: List[Tuple[str, Callable[[], Any]]] = []
        image_ids: set[str] = set()
        for inst in raw_insts:
            iid = inst["id"]
            if inst.get("lifecycle-state") != "TERMINATED":
                tasks.append(
                    (
                        f"vnic:{iid}",
                        lambda x=iid: _safe_call(
                            lambda: self.run_json(["compute", "instance", "list-vnics", "--instance-id", x]).get(
                                "data", []
                            ),
                            default=[],
                        ),
                    )
                )
            if include_images_and_boot and inst.get("image-id"):
                image_ids.add(inst["image-id"])
        for img_id in sorted(image_ids):
            tasks.append(
                (
                    f"img:{img_id}",
                    lambda im=img_id: _safe_call(
                        lambda: self.run_json(["compute", "image", "get", "--image-id", im])
                        .get("data", {})
                        .get("display-name", "Unknown"),
                        default="Unknown",
                    ),
                )
            )
        enrichment = self.run_parallel(tasks)

        typed: List[ComputeInstance] = []
        for inst in raw_insts:
            iid = inst["id"]
            vnics = enrichment.get(f"vnic:{iid}", [])
            sc = inst.get("shape-config") or {}
            img_id = inst.get("image-id", "")
            typed.append(
                ComputeInstance(
                    id=iid,
                    display_name=inst.get("display-name", ""),
                    state=inst.get("lifecycle-state", ""),
                    shape=inst.get("shape", ""),
                    ocpus=float(sc["ocpus"]) if sc.get("ocpus") is not None else None,
                    memory_gb=float(sc["memory-in-gbs"]) if sc.get("memory-in-gbs") is not None else None,
                    availability_domain=inst.get("availability-domain", ""),
                    fault_domain=inst.get("fault-domain", ""),
                    compartment_id=inst.get("compartment-id", ""),
                    public_ips=tuple(v["public-ip"] for v in vnics if v.get("public-ip")),
                    private_ips=tuple(v["private-ip"] for v in vnics if v.get("private-ip")),
                    subnet_ids=tuple(v["subnet-id"] for v in vnics if v.get("subnet-id")),
                    image_id=img_id,
                    image_name=enrichment.get(f"img:{img_id}", "-") if include_images_and_boot else "-",
                    time_created=inst.get("time-created", ""),
                )
            )
        typed.sort(key=lambda r: (r.state != "RUNNING", r.display_name.lower()))
        return typed

    def get_instance_plugin_status(self, compartment_id: str, instance_id: str, plugin_name: str = "Bastion") -> str:
        """Query Oracle Cloud Agent plugin status (RUNNING, STOPPED, NOT_SUPPORTED, UNKNOWN)."""
        rows = _safe_call(
            lambda: self.run_json(
                [
                    "instance-agent",
                    "plugin",
                    "list",
                    "--compartment-id",
                    compartment_id,
                    "--instanceagent-id",
                    instance_id,
                ]
            ).get("data", []),
            default=[],
        )
        for row in rows:
            if (row.get("name") or "").lower() == plugin_name.lower():
                return str(row.get("status") or "UNKNOWN")
        return "UNKNOWN"

    def enable_agent_plugin(self, instance_id: str, plugin_name: str = "Bastion") -> None:
        """Enable an Oracle Cloud Agent plugin on an existing compute instance via API."""
        payload = {
            "isManagementDisabled": False,
            "areAllPluginsDisabled": False,
            "pluginsConfig": [{"name": plugin_name, "desiredState": "ENABLED"}],
        }
        self.run_json_with_temp_files(
            lambda p: [
                "compute",
                "instance",
                "update",
                "--instance-id",
                instance_id,
                "--agent-config",
                f"file://{p['agent'].as_posix()}",
                "--force",
            ],
            {"agent": payload},
            timeout=90,
        )

    def list_bastions_in_compartments(self, compartment_ids: Sequence[str]) -> List[Dict[str, Any]]:
        """List active OCI Bastions across target compartments."""
        tasks = [
            (
                cid,
                lambda c=cid: _safe_call(
                    lambda: self.run_json(
                        ["bastion", "bastion", "list", "--compartment-id", c, "--all"]
                    ).get("data", []),
                    default=[],
                ),
            )
            for cid in compartment_ids
        ]
        res = self.run_parallel(tasks)
        out: List[Dict[str, Any]] = []
        for cid in compartment_ids:
            for item in res.get(cid, []):
                if item.get("lifecycle-state") not in ("DELETED", "DELETING"):
                    out.append(item)
        return out

    def create_bastion(
        self,
        *,
        compartment_id: str,
        target_subnet_id: str,
        name: str,
        client_cidrs: Sequence[str],
        max_session_ttl: int = 10800,
    ) -> Dict[str, Any]:
        """Provision a free ($0.00) standard OCI Bastion scoped to client CIDR allowlists."""
        return self.run_json_with_temp_files(
            lambda p: [
                "bastion",
                "bastion",
                "create",
                "--bastion-type",
                "standard",
                "--compartment-id",
                compartment_id,
                "--target-subnet-id",
                target_subnet_id,
                "--name",
                name,
                "--client-cidr-list",
                f"file://{p['cidrs'].as_posix()}",
                "--max-session-ttl",
                str(max_session_ttl),
                "--wait-for-state",
                "SUCCEEDED",
            ],
            {"cidrs": list(client_cidrs)},
            timeout=300,
        )

    def update_bastion_client_cidrs(self, bastion_id: str, client_cidrs: Sequence[str]) -> Dict[str, Any]:
        """Update client CIDR allowlist on an existing active OCI Bastion."""
        return self.run_json_with_temp_files(
            lambda p: [
                "bastion",
                "bastion",
                "update",
                "--bastion-id",
                bastion_id,
                "--client-cidr-list",
                f"file://{p['cidrs'].as_posix()}",
                "--force",
                "--wait-for-state",
                "SUCCEEDED",
            ],
            {"cidrs": list(client_cidrs)},
            timeout=300,
        )

    def list_bastion_sessions(self, bastion_id: str) -> List[Dict[str, Any]]:
        """List active sessions belonging to an OCI Bastion."""
        return _safe_call(
            lambda: self.run_json(["bastion", "session", "list", "--bastion-id", bastion_id, "--all"]).get("data", []),
            default=[],
        )

    def create_managed_ssh_session(
        self,
        *,
        bastion_id: str,
        instance_id: str,
        target_os_username: str,
        target_private_ip: str,
        ssh_pub_key_path: Path,
        session_ttl: int = 1800,
        display_name: str = "oci-enroll-session",
    ) -> Dict[str, Any]:
        """Create a time-limited OCI Bastion Managed SSH session for an instance."""
        return self.run_json(
            [
                "bastion",
                "session",
                "create-managed-ssh",
                "--bastion-id",
                bastion_id,
                "--target-resource-id",
                instance_id,
                "--target-os-username",
                target_os_username,
                "--target-private-ip",
                target_private_ip,
                "--target-port",
                "22",
                "--key-type",
                "PUB",
                "--ssh-public-key-file",
                str(ssh_pub_key_path),
                "--session-ttl",
                str(session_ttl),
                "--display-name",
                display_name,
                "--wait-for-state",
                "SUCCEEDED",
            ],
            timeout=240,
        )

    def get_bastion_session(self, session_id: str) -> Dict[str, Any]:
        """Fetch OCI Bastion session details including SSH metadata."""
        return self.run_json(["bastion", "session", "get", "--session-id", session_id]).get("data", {})

    def delete_bastion_session(self, session_id: str) -> None:
        """Delete an OCI Bastion session cleanly."""
        self.run_json(["bastion", "session", "delete", "--session-id", session_id, "--force"])

    def delete_bastion(self, bastion_id: str) -> None:
        """Delete an OCI Bastion resource and wait for completion."""
        self.run_json(
            [
                "bastion",
                "bastion",
                "delete",
                "--bastion-id",
                bastion_id,
                "--force",
                "--wait-for-state",
                "SUCCEEDED",
            ],
            timeout=300,
        )

    def terminate_instance(self, instance_id: str, *, preserve_boot_volume: bool) -> Dict[str, Any]:
        """Terminate a compute instance and wait for its OCI work request to reach SUCCEEDED."""
        # OCI CLI compute instance terminate waits on work-request states (ACCEPTED|IN_PROGRESS|FAILED|SUCCEEDED)
        resp = self.run_json(
            [
                "compute",
                "instance",
                "terminate",
                "--instance-id",
                instance_id,
                "--preserve-boot-volume",
                "true" if preserve_boot_volume else "false",
                "--force",
                "--wait-for-state",
                "SUCCEEDED",
                "--wait-for-state",
                "FAILED",
                "--wait-interval-seconds",
                "5",
            ],
            timeout=360,
        )
        data = resp.get("data", {}) if isinstance(resp, dict) else {}
        if str(data.get("status") or "").upper() == "FAILED":
            raise OciPermanentApiError(
                ["compute", "instance", "terminate"],
                1,
                f"OCI terminate work request FAILED for instance {instance_id}.",
            )
        return data

    def get_instance_boot_volume(self, compartment_id: str, ad: str, instance_id: str) -> Optional[Dict[str, Any]]:
        """Resolve attached boot volume JSON object for one compute instance."""
        atts = _safe_call(
            lambda: self.run_json(
                [
                    "compute",
                    "boot-volume-attachment",
                    "list",
                    "--compartment-id",
                    compartment_id,
                    "--availability-domain",
                    ad,
                    "--instance-id",
                    instance_id,
                ]
            ).get("data", []),
            default=[],
        )
        attached = [a for a in atts if a.get("lifecycle-state") == "ATTACHED"]
        if not attached:
            return None
        bv_id = attached[0].get("boot-volume-id")
        if not bv_id:
            return None
        return _safe_call(
            lambda: self.run_json(["bv", "boot-volume", "get", "--boot-volume-id", bv_id]).get("data"),
            default=None,
        )

    @staticmethod
    def detect_workstation_public_ip(timeout: int = 5) -> Optional[str]:
        """Detect the workstation's current public IPv4 address for /32 SSH rules."""
        for url in PUBLIC_IP_ECHO_URLS:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "oci-local-manager/2.0"})
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    candidate = resp.read().decode("utf-8", errors="ignore").strip()
                ipaddress.IPv4Address(candidate)
                return candidate
            except Exception:
                continue
        return None


# [Local Credential Repository]
#
# Centralizes ~/.ssh and ~/.oci file operations, deterministic vm-oci-...
# naming compatible with scripts/ehub.py, rollback-safe key creation,
# bidirectional live-VM sync checks, and Archive/Delete/Keep cleanup.
class LocalCredentialStore:
    """Repository managing local ~/.ssh and ~/.oci credential synchronization."""

    def __init__(
        self,
        ssh_dir: Optional[Path] = None,
        oci_dir: Optional[Path] = None,
    ) -> None:
        self.ssh_dir: Path = (ssh_dir or (Path.home() / ".ssh")).expanduser()
        self.oci_dir: Path = (oci_dir or (Path.home() / ".oci")).expanduser()

    @staticmethod
    def infer_arch_token(shape_name: str, shape_meta: Optional[Dict[str, Any]] = None) -> str:
        """Derive 'arm' or 'amd' architecture token dynamically from shape metadata or name."""
        proc = str((shape_meta or {}).get("processor-description") or "").lower()
        low = shape_name.lower()
        if "ampere" in proc or "arm" in proc or "aarch64" in proc or ".a1." in low or ".a2." in low:
            return "arm"
        return "amd"

    @staticmethod
    def infer_shape_token(shape_name: str) -> str:
        """Extract short family token (e2, a1, e4, e5) dynamically from an OCI shape name."""
        parts = [p.lower() for p in shape_name.split(".")]
        for token in parts:
            if token in ("vm", "bm", "standard", "denseio", "gpu", "hpc", "optimized", "flex", "micro"):
                continue
            if token.isdigit():
                continue
            return re.sub(r"[^a-z0-9]", "", token) or "vm"
        return "vm"

    @staticmethod
    def infer_ssh_user(os_name_or_image: str) -> str:
        """Map OCI OS platform name to the real Linux SSH username (opc or ubuntu)."""
        low = os_name_or_image.lower()
        if "ubuntu" in low:
            return "ubuntu"
        return "opc"

    @classmethod
    def format_vm_key_stem(
        cls,
        *,
        shape_name: str,
        os_family: str,
        public_ip: Optional[str] = None,
        shape_meta: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Build deterministic ehub.py-compatible VM SSH key filename stem."""
        # [1] Repository Naming Contract: public VMs get @<ip>, private-only VMs omit @ for ehub.py
        arch = cls.infer_arch_token(shape_name, shape_meta)
        shape_tok = cls.infer_shape_token(shape_name)
        user = cls.infer_ssh_user(os_family)
        if user not in VALID_SSH_USERS:
            user = "opc"
        base = f"vm-oci-{arch}-{shape_tok}-{user}"
        if public_ip:
            return f"{base}@{public_ip}"
        return base

    @staticmethod
    def parse_vm_key_filename(filename: str) -> Tuple[bool, Optional[str], Optional[str]]:
        """Parse a vm-oci-* key filename into (is_managed, ssh_user, public_ip)."""
        if not filename.startswith("vm-oci-"):
            return False, None, None
        stem = filename
        for ext in (".key", ".pem", ".pub"):
            if stem.endswith(ext):
                stem = stem[: -len(ext)]
                break
        ip_part: Optional[str] = None
        user_part = stem
        if "@" in stem:
            user_part, ip_part = stem.split("@", 1)
            ip_part = ip_part.strip() or None
        tokens = user_part.split("-")
        user = tokens[-1] if tokens and tokens[-1] in VALID_SSH_USERS else None
        return True, user, ip_part

    def discover_ssh_key_pairs(self) -> List[Tuple[Path, Optional[Path]]]:
        """Discover all private/public SSH key pairs inside ~/.ssh dynamically."""
        if not self.ssh_dir.is_dir():
            return []
        pairs: List[Tuple[Path, Optional[Path]]] = []
        seen_priv: set[Path] = set()
        for f in sorted(self.ssh_dir.iterdir()):
            if not f.is_file() or f.name in SSH_NON_KEY_FILES or f.name.endswith(".bak"):
                continue
            if f.name.endswith(".pub"):
                continue
            pub_suffix = f.with_suffix(".pub")
            pub_append = Path(f"{f}.pub")
            pub = pub_suffix if pub_suffix.is_file() else (pub_append if pub_append.is_file() else None)
            if pub is not None or f.suffix in (".key", ".pem") or f.name.startswith("id_"):
                pairs.append((f, pub))
                seen_priv.add(f)

        for pub in sorted(self.ssh_dir.glob("*.pub")):
            if not pub.is_file():
                continue
            matched = any(p == pub for _, p in pairs)
            if not matched and pub.with_suffix("") not in seen_priv:
                pairs.append((pub, pub))
        return pairs

    def audit_ssh_keys(
        self,
        live_instances: Optional[Sequence[ComputeInstance]] = None,
    ) -> Tuple[List[LocalKeyRecord], List[ComputeInstance]]:
        """Classify local ~/.ssh keys and detect live running VMs missing local keys."""
        # [2] Repository Bidirectional Sync: match local vm-oci-* keys and running VMs in both directions
        ip_to_vm: Dict[str, ComputeInstance] = {}
        running_vms: List[ComputeInstance] = []
        if live_instances is not None:
            for inst in live_instances:
                if inst.state == "RUNNING":
                    running_vms.append(inst)
                if inst.state != "TERMINATED":
                    for ip in inst.public_ips:
                        ip_to_vm[ip] = inst

        matched_ips: set[str] = set()
        records: List[LocalKeyRecord] = []
        for priv, pub in self.discover_ssh_key_pairs():
            is_managed, parsed_user, parsed_ip = self.parse_vm_key_filename(priv.name)
            scope = "OCI Managed (vm-oci-*)" if is_managed else "External / Other"
            has_pub = pub is not None and pub.is_file()
            sync_status = "External"
            matched_name: Optional[str] = None
            if is_managed:
                if live_instances is None:
                    sync_status = "UNCHECKED (offline)"
                elif parsed_ip and parsed_ip in ip_to_vm:
                    vm = ip_to_vm[parsed_ip]
                    matched_ips.add(parsed_ip)
                    matched_name = vm.display_name
                    sync_status = f"SYNCED ({vm.display_name})"
                elif parsed_ip:
                    sync_status = "ORPHAN (no active VM IP)"
                else:
                    sync_status = "PRIVATE / NO-IP"
            records.append(
                LocalKeyRecord(
                    private_path=priv,
                    public_path=pub,
                    scope=scope,
                    parsed_user=parsed_user,
                    parsed_ip=parsed_ip,
                    has_pub=has_pub,
                    sync_status=sync_status,
                    matched_vm_name=matched_name,
                )
            )

        missing_local_vms = [
            vm for vm in running_vms if vm.primary_public_ip and vm.primary_public_ip not in matched_ips
        ]
        return records, missing_local_vms

    def generate_temp_ssh_keypair(self, comment: str = "oci-vm") -> Tuple[Path, Path]:
        """Generate a 4096-bit RSA keypair in a temporary directory for rollback-safe launch."""
        # [3] Repository Rollback Safety: generate keypair in temp location until OCI launch succeeds
        tmp_dir = Path(tempfile.mkdtemp(prefix="oci_ssh_gen_"))
        priv = tmp_dir / "pending.key"
        pub = tmp_dir / "pending.key.pub"
        proc = subprocess.run(
            ["ssh-keygen", "-t", "rsa", "-b", "4096", "-N", "", "-C", comment, "-f", str(priv)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        if proc.returncode != 0 or not pub.is_file():
            shutil.rmtree(tmp_dir, ignore_errors=True)
            raise OciConfigError(["ssh-keygen"], proc.returncode, proc.stderr, proc.stdout)
        return priv, pub

    def finalize_vm_keypair(
        self,
        temp_priv: Path,
        temp_pub: Path,
        *,
        stem: str,
    ) -> Tuple[Path, Path]:
        """Move a generated temporary keypair into ~/.ssh/<stem>.key and .pub cleanly."""
        self.ssh_dir.mkdir(parents=True, exist_ok=True)
        dest_priv = self.ssh_dir / f"{stem}.key"
        dest_pub = self.ssh_dir / f"{stem}.pub"
        if dest_priv.exists() or dest_pub.exists():
            ts = datetime.datetime.now().strftime("%Y%m%d%H%M%S")
            dest_priv = self.ssh_dir / f"{stem}-{ts}.key"
            dest_pub = self.ssh_dir / f"{stem}-{ts}.pub"
        shutil.move(str(temp_priv), str(dest_priv))
        shutil.move(str(temp_pub), str(dest_pub))
        shutil.rmtree(temp_priv.parent, ignore_errors=True)
        try:
            os.chmod(dest_priv, 0o600)
        except OSError:
            pass
        return dest_priv, dest_pub

    @staticmethod
    def cleanup_temp_keypair(temp_priv: Optional[Path]) -> None:
        """Remove temporary generated keypair directory cleanly on aborted or failed launch."""
        if temp_priv and temp_priv.parent.exists() and "oci_ssh_gen_" in temp_priv.parent.name:
            shutil.rmtree(temp_priv.parent, ignore_errors=True)

    @staticmethod
    def write_combined_authorized_keys(primary_pub: Path, secondary_pub: Optional[Path], target_dir: Path) -> Path:
        """Combine primary and optional secondary .pub keys into one newline-separated file."""
        lines = [primary_pub.read_text(encoding="utf-8").strip()]
        if secondary_pub and secondary_pub.is_file():
            sec = secondary_pub.read_text(encoding="utf-8").strip()
            if sec and sec not in lines:
                lines.append(sec)
        combined = target_dir / "authorized_keys.pub"
        combined.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return combined

    def find_keys_matching_ip(self, public_ip: str) -> List[Path]:
        """Find all ~/.ssh/vm-oci-*@<public-ip>.* files matching one IPv4 address."""
        if not self.ssh_dir.is_dir() or not public_ip:
            return []
        matches: List[Path] = []
        needle = f"@{public_ip}"
        for f in sorted(self.ssh_dir.iterdir()):
            if f.is_file() and f.name.startswith("vm-oci-") and needle in f.name:
                matches.append(f)
        return matches

    def rename_vm_keys_for_ip(self, old_ip: str, new_ip: str) -> List[Tuple[Path, Path]]:
        """Rename matching ~/.ssh/vm-oci-*@<old-ip>.* files to <new-ip> after VCN migration."""
        renamed: List[Tuple[Path, Path]] = []
        for path in self.find_keys_matching_ip(old_ip):
            new_name = path.name.replace(f"@{old_ip}", f"@{new_ip}")
            target = path.with_name(new_name)
            shutil.move(str(path), str(target))
            renamed.append((path, target))
        return renamed

    def archive_files(self, paths: Sequence[Path], base_dir: Path) -> Path:
        """Move files safely into <base_dir>/.archive/<timestamp>/."""
        ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        archive_dir = base_dir / ".archive" / ts
        archive_dir.mkdir(parents=True, exist_ok=True)
        for p in paths:
            if p.is_file():
                shutil.move(str(p), str(archive_dir / p.name))
        return archive_dir

    @staticmethod
    def delete_files(paths: Sequence[Path]) -> List[Path]:
        """Permanently unlink existing files and return removed paths."""
        removed: List[Path] = []
        for p in paths:
            if p.is_file():
                p.unlink()
                removed.append(p)
        return removed

    def purge_known_host(self, host_ip: str) -> bool:
        """Remove a stale host key entry from ~/.ssh/known_hosts via ssh-keygen -R."""
        known_hosts = self.ssh_dir / "known_hosts"
        if not known_hosts.is_file() or not host_ip:
            return False
        try:
            proc = subprocess.run(
                ["ssh-keygen", "-R", host_ip, "-f", str(known_hosts)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
            return proc.returncode == 0
        except Exception:
            return False

    def scan_oci_dir_hygiene(self, active_key_path: Optional[Path]) -> Dict[str, List[Path]]:
        """Classify local ~/.oci files into active key, paired public key, backups, and unreferenced .pem files."""
        result: Dict[str, List[Path]] = {"active": [], "active_public": [], "backups": [], "unreferenced_pems": []}
        if not self.oci_dir.is_dir():
            return result
        active_resolved = active_key_path.resolve() if active_key_path and active_key_path.exists() else None
        active_pub_resolved: Optional[Path] = None
        if active_resolved is not None:
            cand_pub = active_resolved.with_name(f"{active_resolved.stem}_public.pem")
            if cand_pub.exists():
                active_pub_resolved = cand_pub.resolve()
        for p in sorted(self.oci_dir.rglob("*")):
            if not p.is_file() or ".archive" in p.parts:
                continue
            if p.name.endswith(".bak"):
                result["backups"].append(p)
            elif p.suffix == ".pem":
                p_res = p.resolve()
                if active_resolved and p_res == active_resolved:
                    result["active"].append(p)
                elif active_pub_resolved and p_res == active_pub_resolved:
                    result["active_public"].append(p)
                else:
                    result["unreferenced_pems"].append(p)
        return result

    @staticmethod
    def compute_pem_md5_fingerprint(pem_path: Path) -> Optional[str]:
        """Compute colon-separated MD5 fingerprint matching OCI IAM API key fingerprints."""
        # Try openssl rsa/pkey DER MD5 fingerprint cleanly without third-party crypto deps
        for cmd in (
            ["openssl", "pkey", "-in", str(pem_path), "-pubout", "-outform", "DER"],
            ["openssl", "pkey", "-pubin", "-in", str(pem_path), "-outform", "DER"],
        ):
            try:
                proc = subprocess.run(cmd, capture_output=True, timeout=10)
                if proc.returncode == 0 and proc.stdout:
                    digest = hashlib.md5(proc.stdout).hexdigest()
                    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))
            except Exception:
                continue
        return None

    def find_oci_pems_by_fingerprint(
        self,
        fingerprint: str,
        *,
        exclude_path: Optional[Path] = None,
    ) -> List[Path]:
        """Locate local ~/.oci .pem files matching a deleted IAM fingerprint, excluding active key."""
        target_fp = fingerprint.strip().lower()
        if not target_fp or not self.oci_dir.is_dir():
            return []
        excl = exclude_path.resolve() if exclude_path and exclude_path.exists() else None
        matched: List[Path] = []
        for p in sorted(self.oci_dir.rglob("*.pem")):
            if not p.is_file() or ".archive" in p.parts:
                continue
            if excl and p.resolve() == excl:
                continue
            fp = self.compute_pem_md5_fingerprint(p)
            if fp and fp.lower() == target_fp:
                matched.append(p)
        return matched


# =============================================================================
# LAYER 3 - APPLICATION SERVICES AND PRESENTATION
# (InteractivePrompter, AlwaysFreePolicyEngine + ShapeLaunchStrategy, RichPresenter)
# =============================================================================


# [Interactive Prompter Adapter]
#
# Wraps questionary behind a strict typed adapter using _CANCEL_SENTINEL so
# Cancel and Ctrl+C always raise UserCancelled rather than returning "Cancel",
# validates all numeric and network inputs inline, and guards headless mode.
class InteractivePrompter:
    """Adapter insulating all commands from raw questionary sentinel pitfalls."""

    def __init__(self, *, is_interactive: Optional[bool] = None) -> None:
        if is_interactive is None:
            self.is_interactive = bool(sys.stdin.isatty() and sys.stdout.isatty())
        else:
            self.is_interactive = is_interactive

    def _require_interactive(self, field_hint: str) -> None:
        if not self.is_interactive:
            raise MissingArgumentError(f"Missing required argument in non-interactive mode: {field_hint}")

    def select_one(
        self,
        prompt: str,
        options: Sequence[Tuple[str, T]],
        *,
        allow_cancel: bool = True,
        default_index: int = 0,
        field_hint: str = "selection",
        disabled_reasons: Optional[Sequence[Optional[str]]] = None,
    ) -> T:
        """Display a typed single-select menu with optional disabled items and safe default cursor."""
        # [1] Adapter: wrap questionary choices with _CANCEL_SENTINEL instead of value=None
        self._require_interactive(field_hint)
        if not options:
            raise UserCancelled("No options available.")
        choices: List[Any] = []
        for idx, (label, val) in enumerate(options):
            reason = disabled_reasons[idx] if (disabled_reasons is not None and idx < len(disabled_reasons)) else None
            choices.append(questionary.Choice(title=label, value=val, disabled=reason))
        if allow_cancel:
            choices.append(questionary.Choice(title="Cancel", value=_CANCEL_SENTINEL))
        preferred = choices[default_index] if 0 <= default_index < len(options) else choices[0]
        if preferred.disabled:
            default_choice = next((c for c in choices if not c.disabled), None)
        else:
            default_choice = preferred
        if default_choice is None:
            raise UserCancelled("No selectable options available.")
        answer = questionary.select(prompt, choices=choices, default=default_choice).ask()
        if answer is None or answer is _CANCEL_SENTINEL:
            raise UserCancelled()
        return answer

    def select_many(
        self,
        prompt: str,
        choices: Sequence[Any],
        *,
        field_hint: str = "selection",
        instruction: str = "(Space to toggle, Enter to confirm, Ctrl+C to cancel)",
    ) -> List[Any]:
        """Display a multi-select checkbox menu and raise UserCancelled on Ctrl+C."""
        self._require_interactive(field_hint)
        selectable = [c for c in choices if isinstance(c, questionary.Choice) and not c.disabled]
        if not selectable:
            raise UserCancelled("No selectable options available.")
        answer = questionary.checkbox(
            prompt,
            choices=list(choices),
            instruction=instruction,
        ).ask()
        if answer is None:
            raise UserCancelled()
        return list(answer)

    def confirm(
        self,
        prompt: str,
        *,
        default: bool = False,
        field_hint: str = "--yes",
    ) -> bool:
        """Display a yes/no confirmation prompt and raise UserCancelled on Ctrl+C."""
        # [2] Adapter: normalize Ctrl+C (None) into UserCancelled cleanly
        self._require_interactive(field_hint)
        answer = questionary.confirm(prompt, default=default).ask()
        if answer is None:
            raise UserCancelled()
        return bool(answer)

    def text_validated(
        self,
        prompt: str,
        validator: Callable[[str], Any],
        *,
        default: str = "",
        field_hint: str = "input",
    ) -> str:
        """Prompt for text with inline validation so invalid inputs never raise uncaught casts."""
        # [3] Adapter: enforce validation inside questionary loop before returning string
        self._require_interactive(field_hint)
        answer = questionary.text(prompt, default=default, validate=validator).ask()
        if answer is None:
            raise UserCancelled()
        return answer.strip()

    def require_typed_confirmation(self, prompt: str, expected: str) -> bool:
        """Require the user to type an exact resource name before destructive deletion."""
        self._require_interactive("--yes")
        typed = questionary.text(prompt).ask()
        if typed is None:
            raise UserCancelled()
        return typed.strip() == expected


# [Dynamic Shape Launch Strategy]
#
# Builds oci compute instance launch flags from live OCI shape metadata
# (is-flexible, ocpu-options, memory-options) with zero hardcoded CPU/RAM caps.
class ShapeLaunchStrategy(ABC):
    """Abstract strategy for constructing oci compute instance launch arguments."""

    def __init__(self, shape_meta: Dict[str, Any]) -> None:
        self.shape_meta = shape_meta
        self.shape_name: str = str(shape_meta.get("shape", ""))
        self.is_flexible: bool = bool(shape_meta.get("is-flexible", False))

    def _base_args(
        self,
        *,
        compartment_id: str,
        availability_domain: str,
        display_name: str,
        subnet_id: str,
        pv_encryption: bool,
        assign_public_ip: bool = True,
        image_id: Optional[str] = None,
        source_boot_volume_id: Optional[str] = None,
        ssh_pub_key_path: Optional[Path] = None,
        boot_gb: Optional[int] = None,
        nsg_ids_file: Optional[Path] = None,
        fault_domain: Optional[str] = None,
    ) -> List[str]:
        args = [
            "compute",
            "instance",
            "launch",
            "--compartment-id",
            compartment_id,
            "--availability-domain",
            availability_domain,
            "--display-name",
            display_name,
            "--shape",
            self.shape_name,
            "--subnet-id",
            subnet_id,
            "--assign-public-ip",
            "true" if assign_public_ip else "false",
        ]
        if fault_domain:
            args.extend(["--fault-domain", fault_domain])
        if source_boot_volume_id:
            args.extend(["--source-boot-volume-id", source_boot_volume_id])
        elif image_id:
            args.extend(["--image-id", image_id])
        if ssh_pub_key_path is not None:
            args.extend(["--ssh-authorized-keys-file", str(ssh_pub_key_path)])
        if boot_gb is not None and not source_boot_volume_id:
            args.extend(["--boot-volume-size-in-gbs", str(boot_gb)])
        if pv_encryption:
            args.extend(["--is-pv-encryption-in-transit-enabled", "true"])
        if nsg_ids_file is not None:
            args.extend(["--nsg-ids", f"file://{nsg_ids_file.as_posix()}"])
        return args

    @abstractmethod
    def build_launch_args(
        self,
        *,
        compartment_id: str,
        availability_domain: str,
        display_name: str,
        subnet_id: str,
        pv_encryption: bool,
        assign_public_ip: bool = True,
        image_id: Optional[str] = None,
        source_boot_volume_id: Optional[str] = None,
        ssh_pub_key_path: Optional[Path] = None,
        boot_gb: Optional[int] = None,
        ocpus: Optional[float] = None,
        memory_gb: Optional[float] = None,
        shape_config_file: Optional[Path] = None,
        nsg_ids_file: Optional[Path] = None,
        fault_domain: Optional[str] = None,
    ) -> Tuple[List[str], Optional[Dict[str, Any]]]:
        """Return CLI launch arguments and optional shape-config JSON payload."""


class FlexibleShapeLaunchStrategy(ShapeLaunchStrategy):
    """Launch strategy for flexible OCI compute shapes requiring --shape-config."""

    def default_ocpus(self) -> float:
        ocpu_opts = self.shape_meta.get("ocpu-options") or {}
        val = self.shape_meta.get("ocpus") or ocpu_opts.get("min") or 1.0
        return float(val)

    def default_memory_gb(self, ocpus: float) -> float:
        mem_opts = self.shape_meta.get("memory-options") or {}
        per_ocpu = mem_opts.get("default-per-ocpu-in-g-bs") or mem_opts.get("default-per-ocpu-in-gbs")
        if per_ocpu:
            return float(per_ocpu) * ocpus
        if self.shape_meta.get("memory-in-gbs"):
            return float(self.shape_meta["memory-in-gbs"])
        return float(mem_opts.get("min-in-g-bs") or mem_opts.get("min-in-gbs") or 1.0)

    def build_launch_args(
        self,
        *,
        compartment_id: str,
        availability_domain: str,
        display_name: str,
        subnet_id: str,
        pv_encryption: bool,
        assign_public_ip: bool = True,
        image_id: Optional[str] = None,
        source_boot_volume_id: Optional[str] = None,
        ssh_pub_key_path: Optional[Path] = None,
        boot_gb: Optional[int] = None,
        ocpus: Optional[float] = None,
        memory_gb: Optional[float] = None,
        shape_config_file: Optional[Path] = None,
        nsg_ids_file: Optional[Path] = None,
        fault_domain: Optional[str] = None,
    ) -> Tuple[List[str], Optional[Dict[str, Any]]]:
        # [1] Strategy: attach dynamic shape-config payload for flexible shapes
        args = self._base_args(
            compartment_id=compartment_id,
            availability_domain=availability_domain,
            display_name=display_name,
            subnet_id=subnet_id,
            pv_encryption=pv_encryption,
            assign_public_ip=assign_public_ip,
            image_id=image_id,
            source_boot_volume_id=source_boot_volume_id,
            ssh_pub_key_path=ssh_pub_key_path,
            boot_gb=boot_gb,
            nsg_ids_file=nsg_ids_file,
            fault_domain=fault_domain,
        )
        eff_ocpus = float(ocpus) if ocpus is not None else self.default_ocpus()
        eff_mem = float(memory_gb) if memory_gb is not None else self.default_memory_gb(eff_ocpus)
        payload = {"ocpus": eff_ocpus, "memoryInGBs": eff_mem}
        if shape_config_file is not None:
            args.extend(["--shape-config", f"file://{shape_config_file.as_posix()}"])
        return args, payload


class FixedShapeLaunchStrategy(ShapeLaunchStrategy):
    """Launch strategy for fixed OCI compute shapes that omit --shape-config."""

    def build_launch_args(
        self,
        *,
        compartment_id: str,
        availability_domain: str,
        display_name: str,
        subnet_id: str,
        pv_encryption: bool,
        assign_public_ip: bool = True,
        image_id: Optional[str] = None,
        source_boot_volume_id: Optional[str] = None,
        ssh_pub_key_path: Optional[Path] = None,
        boot_gb: Optional[int] = None,
        ocpus: Optional[float] = None,
        memory_gb: Optional[float] = None,
        shape_config_file: Optional[Path] = None,
        nsg_ids_file: Optional[Path] = None,
        fault_domain: Optional[str] = None,
    ) -> Tuple[List[str], Optional[Dict[str, Any]]]:
        # [2] Strategy: omit --shape-config because CPU and RAM are shape-fixed
        args = self._base_args(
            compartment_id=compartment_id,
            availability_domain=availability_domain,
            display_name=display_name,
            subnet_id=subnet_id,
            pv_encryption=pv_encryption,
            assign_public_ip=assign_public_ip,
            image_id=image_id,
            source_boot_volume_id=source_boot_volume_id,
            ssh_pub_key_path=ssh_pub_key_path,
            boot_gb=boot_gb,
            nsg_ids_file=nsg_ids_file,
            fault_domain=fault_domain,
        )
        return args, None


def create_shape_strategy(shape_meta: Dict[str, Any]) -> ShapeLaunchStrategy:
    """Factory returning the appropriate launch strategy from live shape metadata."""
    if shape_meta.get("is-flexible"):
        return FlexibleShapeLaunchStrategy(shape_meta)
    return FixedShapeLaunchStrategy(shape_meta)


# [Always Free Policy Engine]
#
# Pure zero-I/O rule engine computing tier-adaptive defaults, guided 2-VCN /
# 4-VM slot occupancy, CIDR overlap validation, DNS/boot validators, image
# variant deduplication, and quota framing tags for deterministic testing.
class AlwaysFreePolicyEngine:
    """Pure policy engine governing tier-adaptive quotas, slots, and validators."""

    VCN_SLOTS: Tuple[VcnSlotSpec, ...] = (
        VcnSlotSpec(
            slot_index=1,
            compartment_name="cmp-prod",
            vcn_name="vcn-prod",
            cidr="10.0.0.0/16",
            subnet_name="snet-prod",
            subnet_cidr="10.0.0.0/24",
            dns_label="vcnprod",
            os_family="Oracle Linux",
            purpose="Production Oracle Linux apps, edge, and databases",
        ),
        VcnSlotSpec(
            slot_index=2,
            compartment_name="cmp-nonprod",
            vcn_name="vcn-nonprod",
            cidr="10.1.0.0/16",
            subnet_name="snet-nonprod",
            subnet_cidr="10.1.0.0/24",
            dns_label="vcnnonprod",
            os_family="Canonical Ubuntu",
            purpose="Non-Production Ubuntu Jenkins CI/CD, builds, and sandbox",
        ),
    )

    VM_SLOTS: Tuple[VmSlotSpec, ...] = (
        VmSlotSpec(
            slot_index=1,
            display_name="amd-e2-oracle",
            vcn_name="vcn-prod",
            subnet_name="snet-prod",
            shape="VM.Standard.E2.1.Micro",
            os_family="Oracle Linux",
            preferred_versions=("9",),
            image_variant="Minimal",
            ssh_user="opc",
            default_boot_gb=47,
            purpose="Prod lightweight RHEL edge host (Oracle Linux 9 Minimal)",
        ),
        VmSlotSpec(
            slot_index=2,
            display_name="arm-a1-oracle",
            vcn_name="vcn-prod",
            subnet_name="snet-prod",
            shape="VM.Standard.A1.Flex",
            os_family="Oracle Linux",
            preferred_versions=("9", "10"),
            image_variant="Standard",
            ssh_user="opc",
            default_boot_gb=47,
            purpose="Prod enterprise RHEL containers and databases",
        ),
        VmSlotSpec(
            slot_index=3,
            display_name="amd-e2-ubuntu",
            vcn_name="vcn-nonprod",
            subnet_name="snet-nonprod",
            shape="VM.Standard.E2.1.Micro",
            os_family="Canonical Ubuntu",
            preferred_versions=("26.04", "24.04"),
            image_variant="Minimal",
            ssh_user="ubuntu",
            default_boot_gb=47,
            purpose="Non-Prod lightweight dev/test sandbox (Minimal Ubuntu)",
        ),
        VmSlotSpec(
            slot_index=4,
            display_name="arm-a1-ubuntu",
            vcn_name="vcn-nonprod",
            subnet_name="snet-nonprod",
            shape="VM.Standard.A1.Flex",
            os_family="Canonical Ubuntu",
            preferred_versions=("24.04", "26.04"),
            image_variant="Standard",
            ssh_user="ubuntu",
            default_boot_gb=47,
            purpose="Non-Prod Jenkins Controller and native arm64 builds",
        ),
    )

    @staticmethod
    def normalize_tier(plan_type: Optional[str]) -> str:
        """Normalize OCI subscription plan-type into FREE_TIER, PAYG, or UNKNOWN."""
        raw = (plan_type or "").strip().upper()
        if raw == "PAYG":
            return "PAYG"
        if raw in ("FREE_TIER", "ALWAYS_FREE"):
            return "FREE_TIER"
        return "UNKNOWN"

    @classmethod
    def build_quota_snapshot(cls, audit: Dict[str, Any]) -> QuotaSnapshot:
        """Derive a pure QuotaSnapshot from an audit dictionary."""
        qb = audit.get("quota_billing", {})
        tier = cls.normalize_tier(qb.get("plan_type"))
        vcn_summaries: Sequence[VcnSummary] = audit.get("vcn_summaries", ())
        instances: Sequence[ComputeInstance] = audit.get("instances", ())
        storage_summary = audit.get("storage_summary", {})
        budgets = qb.get("budgets") or []

        active_budgets = [
            float(b["amount"])
            for b in budgets
            if b.get("lifecycle-state") == "ACTIVE" and b.get("amount") is not None
        ]
        min_budget = min(active_budgets) if active_budgets else None
        has_guard_budget = min_budget is not None and min_budget <= 1.0

        amd_active = 0
        arm_ocpus = 0.0
        arm_ram = 0.0
        for inst in instances:
            if inst.state == "TERMINATED":
                continue
            low_shape = inst.shape.lower()
            if "e2.1.micro" in low_shape:
                amd_active += 1
            elif ".a1." in low_shape:
                arm_ocpus += float(inst.ocpus or 0.0)
                arm_ram += float(inst.memory_gb or 0.0)

        live_vcn_limit = qb.get("vcn_limit")
        if live_vcn_limit is not None:
            vcn_limit = int(live_vcn_limit)
        elif tier == "PAYG":
            vcn_limit = 10
        else:
            vcn_limit = 2

        return QuotaSnapshot(
            plan_type=tier,
            upgrade_state=str(qb.get("upgrade_state") or ""),
            vcn_count_active=len(vcn_summaries),
            vcn_limit=vcn_limit,
            amd_micro_active=amd_active,
            amd_micro_limit=2,
            arm_ocpus_active=arm_ocpus,
            arm_ram_active=arm_ram,
            storage_used_gb=int(storage_summary.get("total_gb") or 0),
            storage_free_limit_gb=int(storage_summary.get("free_storage_limit_gb") or 200),
            has_budget_alert=has_guard_budget,
            min_budget_amount=min_budget,
            total_cost=float(qb.get("total_cost") or 0.0),
            currency=str(qb.get("currency") or "USD"),
        )

    @staticmethod
    def recommended_arm_sizing(snapshot: QuotaSnapshot) -> Tuple[float, float]:
        """Return (ocpus, ram_gb) per A1.Flex slot honoring Option C1 budget guard."""
        # [1] Policy Engine: grant 2c/12 GB on PAYG only when a <= $1.00 budget alert is active
        if snapshot.plan_type == "PAYG" and snapshot.has_budget_alert:
            return 2.0, 12.0
        return 1.0, 6.0

    @staticmethod
    def evaluate_quota_tag(
        snapshot: QuotaSnapshot,
        *,
        add_vcn: int = 0,
        add_amd_micro: int = 0,
        add_arm_ocpus: float = 0.0,
        add_arm_ram: float = 0.0,
        add_storage_gb: int = 0,
        is_paid_shape: bool = False,
    ) -> Tuple[str, str, str]:
        """Evaluate planned delta and return (tag_text, rich_style, detail_summary)."""
        # [2] Policy Engine: classify free base vs PAYG $0.00 range vs paid ceiling deterministically
        proj_vcn = snapshot.vcn_count_active + add_vcn
        proj_micro = snapshot.amd_micro_active + add_amd_micro
        proj_arm_c = snapshot.arm_ocpus_active + add_arm_ocpus
        proj_arm_m = snapshot.arm_ram_active + add_arm_ram
        proj_gb = snapshot.storage_used_gb + add_storage_gb

        if is_paid_shape:
            return (
                "[ABOVE FREE CEILING - PAID ALLOCATION]",
                "bold red",
                "Selected compute shape is outside Always Free shapes and incurs paid billing.",
            )

        if snapshot.plan_type != "PAYG":
            if (
                proj_vcn > snapshot.vcn_limit
                or proj_micro > snapshot.amd_micro_limit
                or proj_arm_c > 2.0
                or proj_arm_m > 12.0
                or proj_gb > snapshot.storage_free_limit_gb
            ):
                return (
                    "[AT FREE CAP - BLOCKED BY TIER]",
                    "bold red",
                    f"Projected usage (VCN {proj_vcn}/{snapshot.vcn_limit}, Micro {proj_micro}/2, "
                    f"Arm {proj_arm_c:g}c/{proj_arm_m:g}GB, Storage {proj_gb}/{snapshot.storage_free_limit_gb}GB) "
                    "exceeds strict FREE_TIER limits.",
                )
            return (
                "[WITHIN FREE QUOTA]",
                "bold green",
                f"Fits strictly within Always Free limits ({proj_gb}/{snapshot.storage_free_limit_gb} GB storage).",
            )

        # Upgraded PAYG tier evaluation
        if (
            proj_micro > snapshot.amd_micro_limit
            or proj_arm_c > 4.0
            or proj_arm_m > 24.0
            or proj_gb > snapshot.storage_free_limit_gb
        ):
            return (
                "[ABOVE FREE CEILING - PAID ALLOCATION]",
                "bold red",
                f"Exceeds $0.00 ceiling (Micro {proj_micro}/2, Arm {proj_arm_c:g}c/{proj_arm_m:g}GB, "
                f"Storage {proj_gb}/{snapshot.storage_free_limit_gb}GB) - live PAYG charges apply.",
            )
        if proj_arm_c > 2.0 or proj_arm_m > 12.0:
            guard_note = (
                f"Budget alert ACTIVE (${snapshot.min_budget_amount:.2f})."
                if snapshot.has_budget_alert and snapshot.min_budget_amount is not None
                else "WARNING: no <= $1.00 monthly budget alert detected."
            )
            return (
                "[WITHIN PAYG $0.00 RANGE]",
                "bold cyan",
                f"Uses {proj_arm_c:g}/4 Arm OCPUs and {proj_arm_m:g}/24 GB (above documented 2c/12GB base). {guard_note}",
            )
        return (
            "[WITHIN FREE QUOTA]",
            "bold green",
            f"Fits strictly inside documented Always Free base ({proj_gb}/{snapshot.storage_free_limit_gb} GB storage).",
        )

    @staticmethod
    def find_cidr_overlaps(candidate_cidr: str, existing_vcns: Sequence[VcnSummary]) -> List[Tuple[str, str]]:
        """Return all existing (vcn_name, cidr) pairs overlapping candidate_cidr."""
        cand_net = ipaddress.ip_network(candidate_cidr, strict=False)
        overlaps: List[Tuple[str, str]] = []
        for vcn in existing_vcns:
            for existing in vcn.cidr_blocks:
                try:
                    ex_net = ipaddress.ip_network(existing, strict=False)
                    if cand_net.overlaps(ex_net):
                        overlaps.append((vcn.display_name, existing))
                except ValueError:
                    continue
        return overlaps

    @classmethod
    def suggest_next_free_cidr(cls, existing_vcns: Sequence[VcnSummary]) -> str:
        """Suggest the lowest non-overlapping 10.N.0.0/16 CIDR block."""
        for octet in range(0, 255):
            cand = f"10.{octet}.0.0/16"
            if not cls.find_cidr_overlaps(cand, existing_vcns):
                return cand
        return "172.16.0.0/16"

    @classmethod
    def compute_vcn_slot_statuses(
        cls,
        existing_vcns: Sequence[VcnSummary],
    ) -> List[Tuple[VcnSlotSpec, Optional[VcnSummary]]]:
        """Match guided VCN slots against live VCNs by display name."""
        by_name = {v.display_name.lower(): v for v in existing_vcns}
        return [(slot, by_name.get(slot.vcn_name.lower())) for slot in cls.VCN_SLOTS]

    @classmethod
    def compute_vm_slot_statuses(
        cls,
        existing_instances: Sequence[ComputeInstance],
    ) -> List[Tuple[VmSlotSpec, Optional[ComputeInstance]]]:
        """Match guided 4-VM slots against active (non-terminated) instances."""
        active = [i for i in existing_instances if i.state != "TERMINATED"]
        by_name = {i.display_name.lower(): i for i in active}
        return [(slot, by_name.get(slot.display_name.lower())) for slot in cls.VM_SLOTS]

    @staticmethod
    def classify_image_variant(display_name: str) -> str:
        """Classify an OCI platform image display name into its edition variant."""
        low = display_name.lower()
        if "minimal" in low:
            return "Minimal"
        if "stig" in low:
            return "STIG"
        if "autonomous" in low:
            return "Autonomous"
        if "gpu" in low:
            return "GPU"
        if "developer" in low:
            return "Developer"
        return "Standard"

    @classmethod
    def dedupe_images_by_variant(cls, images: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Keep the newest image per (operating-system, version, variant) so Minimal images stay visible."""
        deduped: List[Dict[str, Any]] = []
        seen: set[Tuple[str, str, str]] = set()
        for img in images:
            os_name = str(img.get("operating-system") or "")
            os_ver = str(img.get("operating-system-version") or "")
            variant = cls.classify_image_variant(str(img.get("display-name") or ""))
            key = (os_name, os_ver, variant)
            if key not in seen:
                seen.add(key)
                enriched = dict(img)
                enriched["_variant"] = variant
                deduped.append(enriched)
        return deduped

    @staticmethod
    def validate_dns_label(label: str) -> Any:
        """Validate OCI VCN/subnet DNS label (1 to 15 lowercase alphanumeric chars starting with letter)."""
        val = label.strip().lower()
        if not val:
            return "DNS label is required."
        if len(val) > 15 or not re.fullmatch(r"[a-z][a-z0-9]{0,14}", val):
            return "Must be 1-15 lowercase alphanumeric characters starting with a letter."
        return True

    @staticmethod
    def validate_cidr(value: str) -> Any:
        """Validate IPv4 CIDR notation for firewall rules, subnets, or allowlists (/0 to /32)."""
        try:
            ipaddress.IPv4Network(value.strip(), strict=False)
            return True
        except ValueError:
            return "Enter a valid IPv4 CIDR block (example: 10.0.0.0/16, 203.0.113.10/32, or 0.0.0.0/0)."

    @staticmethod
    def validate_vcn_cidr(value: str) -> Any:
        """Validate OCI VCN IPv4 CIDR block (/16 to /30 per OCI Networking spec)."""
        try:
            net = ipaddress.IPv4Network(value.strip(), strict=False)
            if net.prefixlen < 16 or net.prefixlen > 30:
                return "OCI VCN CIDR prefix length must be between /16 and /30."
            return True
        except ValueError:
            return "Enter a valid OCI VCN CIDR block (example: 10.0.0.0/16)."

    @staticmethod
    def validate_port(value: str) -> Any:
        """Validate TCP/UDP port number (1 to 65535)."""
        try:
            p = int(value.strip())
            if 1 <= p <= 65535:
                return True
        except ValueError:
            pass
        return "Enter a valid integer port between 1 and 65535."

    @staticmethod
    def validate_positive_float(value: str, *, min_val: float = 0.1, max_val: float = 4096.0) -> Any:
        """Validate a positive numeric value inside [min_val, max_val]."""
        try:
            f = float(value.strip())
            if min_val <= f <= max_val:
                return True
        except ValueError:
            pass
        return f"Enter a number between {min_val:g} and {max_val:g}."

    @staticmethod
    def format_ad_short(ad: str) -> str:
        """Strip tenancy-specific AD prefix (example: dPFL:US-ASHBURN-AD-3 -> US-ASHBURN-AD-3)."""
        raw = (ad or "").strip()
        if ":" in raw:
            return raw.split(":", 1)[1]
        return raw or "-"

    @staticmethod
    def format_fd_short(fd: str) -> str:
        """Compact OCI fault domain label (example: FAULT-DOMAIN-2 -> FD-2)."""
        raw = (fd or "").strip().upper()
        if raw.startswith("FAULT-DOMAIN-"):
            return f"FD-{raw.removeprefix('FAULT-DOMAIN-')}"
        return raw

    @staticmethod
    def is_nonprod_placement(*, vcn_name: str = "", display_name: str = "", os_family: str = "") -> bool:
        """Determine whether a VM belongs to Non-Prod (FD-3 / last-first fallback) vs Prod (FD-1 / first-first)."""
        combined = f"{vcn_name} {display_name}".lower()
        if any(tok in combined for tok in ("nonprod", "non-prod", "dev", "staging", "sandbox")):
            return True
        if "prod" in combined:
            return False
        return "ubuntu" in (os_family or "").lower()

    @classmethod
    def resolve_fleet_anchor_ad(
        cls,
        all_ads: Sequence[str],
        shapes_catalog: Dict[str, Dict[str, Any]],
        compute_limit_index: Dict[str, List[Dict[str, Any]]],
    ) -> Optional[str]:
        """Discover the single Always Free E2.1.Micro eligible AD dynamically as the common fleet AD anchor."""
        # [3] Policy Engine E2 Fleet Anchor: co-locate all 4 VMs in the OCI-assigned E2 AD for lowest latency,
        # Oracle bestpracticescompute.htm Scenario 2 pairing, and $0.00 single-AD boot/block volume portability.
        ads_list = [ad for ad in all_ads if ad]
        if not ads_list:
            return None
        e2_shape = "VM.Standard.E2.1.Micro"
        e2_meta = shapes_catalog.get(e2_shape) or {
            "shape": e2_shape,
            "quota-names": ["standard-e2-micro-core-count"],
        }
        e2_elig, e2_skip = cls.resolve_ordered_candidate_ads(
            e2_shape, e2_meta, ads_list, compute_limit_index, prefer_last=False
        )
        if e2_elig and (e2_skip or len(ads_list) == 1):
            return e2_elig[0]
        return None

    @staticmethod
    def resolve_ordered_candidate_ads(
        shape_name: str,
        shape_meta: Dict[str, Any],
        all_ads: Sequence[str],
        compute_limit_index: Dict[str, List[Dict[str, Any]]],
        *,
        prefer_last: bool = False,
        anchor_ad: Optional[str] = None,
        explicit_ad: Optional[str] = None,
    ) -> Tuple[List[str], List[str]]:
        """Filter out zero-quota ADs using live OCI limits and prioritize the E2 fleet anchor AD when eligible."""
        # [3] Policy Engine AD Placement: skip 0-quota ADs dynamically and promote fleet anchor AD first
        if explicit_ad:
            return [explicit_ad], []
        ads_list = [ad for ad in all_ads if ad]
        if not ads_list:
            return [], []

        quota_names = [q for q in (shape_meta.get("quota-names") or []) if "regional" not in q.lower()]
        ad_sets: List[set[str]] = []
        for qname in quota_names:
            rows = compute_limit_index.get(qname, [])
            ad_rows = [
                r
                for r in rows
                if r.get("scope-type") == "AD"
                and r.get("availability-domain")
                and r.get("value") is not None
            ]
            if ad_rows:
                ad_sets.append({str(r["availability-domain"]) for r in ad_rows if int(r["value"]) > 0})

        if ad_sets:
            positive_ads = set.intersection(*ad_sets)
            eligible = [ad for ad in ads_list if ad in positive_ads]
            skipped = [ad for ad in ads_list if ad not in positive_ads]
        else:
            eligible = list(ads_list)
            skipped = []

        if prefer_last:
            eligible.reverse()
        if anchor_ad and anchor_ad in eligible:
            eligible = [anchor_ad] + [ad for ad in eligible if ad != anchor_ad]
        return eligible, skipped

    @staticmethod
    def select_fault_domain(
        fault_domains: Sequence[str],
        *,
        prefer_last: bool = False,
        explicit_fd: Optional[str] = None,
    ) -> Optional[str]:
        """Select first Fault Domain (FD-1) for Prod or last Fault Domain (FD-3) for Non-Prod."""
        # [4] Policy Engine FD Placement: isolate Prod (FD-1) vs Non-Prod (FD-3) inside the shared fleet AD
        if explicit_fd:
            return explicit_fd.strip()
        fds = [fd for fd in fault_domains if fd]
        if not fds:
            return "FAULT-DOMAIN-3" if prefer_last else "FAULT-DOMAIN-1"
        return fds[-1] if prefer_last else fds[0]

    @classmethod
    def expected_slot_fault_domain(cls, slot: VmSlotSpec) -> str:
        """Return target Fault Domain for a guided VM slot (FD-1 for Prod, FD-3 for Non-Prod)."""
        prefer_last = cls.is_nonprod_placement(
            vcn_name=slot.vcn_name, display_name=slot.display_name, os_family=slot.os_family
        )
        return "FAULT-DOMAIN-3" if prefer_last else "FAULT-DOMAIN-1"

    @classmethod
    def evaluate_vcn_slot_compliance(
        cls,
        slot: VcnSlotSpec,
        existing: Optional[VcnSummary],
        comp_name_by_id: Dict[str, str],
    ) -> Tuple[ComplianceStatus, str]:
        """Classify a guided VCN slot using ComplianceStatus enum (OK, OPEN, VIOLATION)."""
        if existing is None:
            return ComplianceStatus.OPEN, "Staged for Create VCN"
        actual_comp = comp_name_by_id.get(existing.compartment_id, "")
        if actual_comp and actual_comp.lower() != slot.compartment_name.lower():
            return ComplianceStatus.VIOLATION, f"Compartment {actual_comp} != {slot.compartment_name}"
        return ComplianceStatus.OK, "Compliant"

    @classmethod
    def evaluate_vm_slot_compliance(
        cls,
        slot: VmSlotSpec,
        existing: Optional[ComputeInstance],
        *,
        all_ads: Sequence[str],
        shapes_catalog: Dict[str, Dict[str, Any]],
        compute_limit_index: Dict[str, List[Dict[str, Any]]],
    ) -> Tuple[ComplianceStatus, str]:
        """Classify a guided VM slot using ComplianceStatus enum (OK, OPEN, VIOLATION)."""
        # [5] Policy Engine Workflow Compliance: check VCN, shape, E2-anchored AD, and Prod/Non-Prod FD
        if existing is None:
            return ComplianceStatus.OPEN, "Staged for Create VM"
        reasons: List[str] = []
        if not any(v.lower() == slot.vcn_name.lower() for v in existing.vcn_names):
            cur_vcn = ", ".join(existing.vcn_names) or "unknown-vcn"
            reasons.append(f"VCN {cur_vcn} != {slot.vcn_name}")
        if existing.shape != slot.shape:
            reasons.append(f"Shape {existing.shape} != {slot.shape}")
        if all_ads:
            prefer_last = cls.is_nonprod_placement(
                vcn_name=slot.vcn_name, display_name=slot.display_name, os_family=slot.os_family
            )
            anchor_ad = cls.resolve_fleet_anchor_ad(all_ads, shapes_catalog, compute_limit_index)
            shape_meta = shapes_catalog.get(slot.shape) or {"shape": slot.shape}
            eligible_ads, _ = cls.resolve_ordered_candidate_ads(
                slot.shape,
                shape_meta,
                all_ads,
                compute_limit_index,
                prefer_last=prefer_last,
                anchor_ad=anchor_ad,
            )
            if eligible_ads and existing.availability_domain and existing.availability_domain != eligible_ads[0]:
                cur_ad = cls.format_ad_short(existing.availability_domain)
                exp_ad = cls.format_ad_short(eligible_ads[0])
                reasons.append(f"AD {cur_ad} != {exp_ad}")
        exp_fd = cls.expected_slot_fault_domain(slot)
        if existing.fault_domain and existing.fault_domain.upper() != exp_fd:
            reasons.append(f"FD {cls.format_fd_short(existing.fault_domain)} != {cls.format_fd_short(exp_fd)}")
        if reasons:
            return ComplianceStatus.VIOLATION, ", ".join(reasons)
        return ComplianceStatus.OK, "Compliant"

    @staticmethod
    def evaluate_extra_vcn_compliance(
        vcn: VcnSummary,
        *,
        snapshot: QuotaSnapshot,
        is_in_root: bool,
    ) -> Tuple[ComplianceStatus, str]:
        """Classify non-guided VCNs: flag root-compartment or over-cap Free Tier as VIOLATION, PAYG extras as CUSTOM."""
        if is_in_root:
            return ComplianceStatus.VIOLATION, "In root compartment, outside 2-VCN plan"
        if snapshot.plan_type != "PAYG" and snapshot.vcn_count_active > snapshot.vcn_limit:
            return ComplianceStatus.VIOLATION, "Exceeds FREE_TIER VCN limit"
        if snapshot.plan_type == "PAYG":
            return ComplianceStatus.CUSTOM, "Custom PAYG VCN ($0.00 within limit)"
        return ComplianceStatus.CUSTOM, "Custom child-compartment VCN"

    @staticmethod
    def evaluate_extra_vm_compliance(
        inst: ComputeInstance,
        *,
        snapshot: QuotaSnapshot,
        shapes_catalog: Dict[str, Dict[str, Any]],
        is_in_root: bool,
    ) -> Tuple[ComplianceStatus, str]:
        """Classify non-guided VMs: distinguish willing-to-pay PAYG workloads (CUSTOM) from policy VIOLATION."""
        billing_type = str((shapes_catalog.get(inst.shape) or {}).get("billing-type") or "").upper()
        if is_in_root:
            return ComplianceStatus.VIOLATION, "In root compartment, outside 4-VM plan"
        if snapshot.plan_type == "PAYG":
            if billing_type == "PAID" or snapshot.storage_used_gb > snapshot.storage_free_limit_gb:
                return ComplianceStatus.CUSTOM, "Custom / paid PAYG workload"
            return ComplianceStatus.CUSTOM, "Custom PAYG workload (outside 4-VM plan)"
        if billing_type == "PAID" or snapshot.storage_used_gb > snapshot.storage_free_limit_gb:
            return ComplianceStatus.VIOLATION, "Exceeds FREE_TIER cap"
        return ComplianceStatus.CUSTOM, "Custom VM outside framed 4-VM plan"

    @classmethod
    def build_workflow_table_rows(
        cls,
        audit: Dict[str, Any],
        *,
        snapshot: QuotaSnapshot,
        max_extra_rows: int = MAX_DASHBOARD_EXTRA_ROWS,
    ) -> Tuple[List[WorkflowTableRow], List[WorkflowTableRow]]:
        """Build separated, deterministically ordered VCN and VM rows with bounded overflow summaries."""
        vcns: Sequence[VcnSummary] = audit.get("vcn_summaries", ())
        instances: Sequence[ComputeInstance] = audit.get("instances", ())
        all_ads: Sequence[str] = audit.get("availability_domains", ())
        qb = audit.get("quota_billing", {})
        shapes_catalog: Dict[str, Dict[str, Any]] = qb.get("shapes", {})
        compute_limit_index: Dict[str, List[Dict[str, Any]]] = qb.get("compute_limit_index", {})

        comp_name_by_id: Dict[str, str] = {}
        root_comp_ids: set[str] = set()
        if audit.get("tenancy_ocid"):
            root_comp_ids.add(str(audit["tenancy_ocid"]))
        for c in audit.get("compartments", ()):
            cid = str(c.get("id") or "")
            cname = str(c.get("name") or "")
            if cid:
                if cname:
                    comp_name_by_id[cid] = cname
                if c.get("is_root"):
                    root_comp_ids.add(cid)

        vcn_rows: List[WorkflowTableRow] = []
        vcn_statuses = cls.compute_vcn_slot_statuses(vcns)
        guided_vcn_names = {s.vcn_name.lower() for s in cls.VCN_SLOTS}
        for slot, existing in vcn_statuses:
            status, detail = cls.evaluate_vcn_slot_compliance(slot, existing, comp_name_by_id)
            target_str = f"{slot.compartment_name}/{slot.vcn_name} ({slot.os_family})"
            if existing:
                live_cidr = ", ".join(existing.cidr_blocks) or slot.cidr
                comp_lbl = comp_name_by_id.get(existing.compartment_id, "root" if existing.compartment_id in root_comp_ids else "unknown")
                actual_str = f"{comp_lbl}/{existing.display_name} ({live_cidr}, {existing.attached_instance_count} VMs)"
            else:
                actual_str = "[dim](not created)[/dim]"
            vcn_rows.append(
                WorkflowTableRow(
                    kind=WorkflowRowKind.GUIDED_VCN,
                    slot_label=f"VCN {slot.slot_index}",
                    framed_target=target_str,
                    actual_state=actual_str,
                    status=status,
                    detail=detail,
                )
            )

        extra_vcns = sorted(
            (v for v in vcns if v.display_name.lower() not in guided_vcn_names),
            key=lambda v: (v.display_name.lower(), v.id),
        )
        for idx, v in enumerate(extra_vcns[:max_extra_rows], start=1):
            is_in_root = v.compartment_id in root_comp_ids
            status, detail = cls.evaluate_extra_vcn_compliance(v, snapshot=snapshot, is_in_root=is_in_root)
            live_cidr = ", ".join(v.cidr_blocks) or "-"
            comp_lbl = comp_name_by_id.get(v.compartment_id, "root" if is_in_root else "unknown")
            vcn_rows.append(
                WorkflowTableRow(
                    kind=WorkflowRowKind.EXTRA_VCN,
                    slot_label=f"Extra VCN {idx}",
                    framed_target="[dim](custom / outside 2-VCN plan)[/dim]",
                    actual_state=f"{comp_lbl}/{v.display_name} ({live_cidr}, {v.attached_instance_count} VMs)",
                    status=status,
                    detail=detail,
                )
            )
        if len(extra_vcns) > max_extra_rows:
            omitted = len(extra_vcns) - max_extra_rows
            vcn_rows.append(
                WorkflowTableRow(
                    kind=WorkflowRowKind.SUMMARY,
                    slot_label=f"Extra VCN (+{omitted})",
                    framed_target="[dim](additional custom VCNs)[/dim]",
                    actual_state=f"[dim]{len(extra_vcns)} total extra VCNs ({omitted} not shown)[/dim]",
                    status=ComplianceStatus.CUSTOM,
                    detail="Run [R] Audit tenancy for full list",
                )
            )

        vm_rows: List[WorkflowTableRow] = []
        arm_c, arm_m = cls.recommended_arm_sizing(snapshot)
        vm_statuses = cls.compute_vm_slot_statuses(instances)
        guided_vm_names = {s.display_name.lower() for s in cls.VM_SLOTS}
        for slot, existing in vm_statuses:
            status, detail = cls.evaluate_vm_slot_compliance(
                slot,
                existing,
                all_ads=all_ads,
                shapes_catalog=shapes_catalog,
                compute_limit_index=compute_limit_index,
            )
            sizing = f"{arm_c:g}c/{arm_m:g}GB" if "A1" in slot.shape else "1/8c/1GB"
            shape_short = slot.shape.replace("VM.Standard.", "")
            exp_fd = cls.format_fd_short(cls.expected_slot_fault_domain(slot))
            target_str = (
                f"{slot.display_name} ({slot.vcn_name} / {exp_fd} | {shape_short} {sizing} | "
                f"{slot.os_family} {slot.image_variant})"
            )
            if existing:
                cur_vcn = ", ".join(existing.vcn_names) or "-"
                cur_ad = cls.format_ad_short(existing.availability_domain)
                cur_fd = cls.format_fd_short(existing.fault_domain)
                dom_str = f"{cur_ad}/{cur_fd}" if cur_fd else cur_ad
                actual_str = f"{cur_vcn} | {dom_str} | {existing.state}"
            else:
                actual_str = "[dim](not created)[/dim]"
            vm_rows.append(
                WorkflowTableRow(
                    kind=WorkflowRowKind.GUIDED_VM,
                    slot_label=f"VM {slot.slot_index}",
                    framed_target=target_str,
                    actual_state=actual_str,
                    status=status,
                    detail=detail,
                )
            )

        extra_vms = sorted(
            (i for i in instances if i.state != "TERMINATED" and i.display_name.lower() not in guided_vm_names),
            key=lambda i: (i.display_name.lower(), i.id),
        )
        for idx, inst in enumerate(extra_vms[:max_extra_rows], start=1):
            is_in_root = inst.compartment_id in root_comp_ids
            status, detail = cls.evaluate_extra_vm_compliance(
                inst,
                snapshot=snapshot,
                shapes_catalog=shapes_catalog,
                is_in_root=is_in_root,
            )
            cur_vcn = ", ".join(inst.vcn_names) or "-"
            cur_ad = cls.format_ad_short(inst.availability_domain)
            cur_fd = cls.format_fd_short(inst.fault_domain)
            dom_str = f"{cur_ad}/{cur_fd}" if cur_fd else cur_ad
            vm_rows.append(
                WorkflowTableRow(
                    kind=WorkflowRowKind.EXTRA_VM,
                    slot_label=f"Extra VM {idx}",
                    framed_target="[dim](custom / outside 4-VM plan)[/dim]",
                    actual_state=f"{inst.display_name} ({cur_vcn} | {dom_str} | {inst.shape})",
                    status=status,
                    detail=detail,
                )
            )
        if len(extra_vms) > max_extra_rows:
            omitted = len(extra_vms) - max_extra_rows
            vm_rows.append(
                WorkflowTableRow(
                    kind=WorkflowRowKind.SUMMARY,
                    slot_label=f"Extra VM (+{omitted})",
                    framed_target="[dim](additional custom VMs)[/dim]",
                    actual_state=f"[dim]{len(extra_vms)} total extra VMs ({omitted} not shown)[/dim]",
                    status=ComplianceStatus.CUSTOM,
                    detail="Run [R] Audit tenancy for full list",
                )
            )

        return vcn_rows, vm_rows

    @staticmethod
    def validate_boot_gb(value: str) -> Any:
        """Validate OCI boot volume size (blank/47 for image default, or 50 to 16384 GB custom)."""
        stripped = value.strip()
        if not stripped:
            return True
        try:
            gb = int(stripped)
            if gb == 47 or (50 <= gb <= 16384):
                return True
        except ValueError:
            pass
        return "Enter 47 (default image floor) or a custom size between 50 and 16384 GB."


def resolve_shape_live_limits(
    shape_name: str,
    shapes_catalog: Dict[str, Dict[str, Any]],
    compute_limit_index: Dict[str, List[Dict[str, Any]]],
) -> Dict[str, Any]:
    """Resolve live OCI billing-type and per-AD/total core and memory limits from API metadata."""
    meta = shapes_catalog.get(shape_name) or {}
    billing_type = meta.get("billing-type") or "UNKNOWN"
    quota_names = meta.get("quota-names") or []

    core_total: Optional[int] = None
    core_per_ad: Optional[int] = None
    core_ad_count = 0
    mem_total: Optional[int] = None
    mem_per_ad: Optional[int] = None
    raw_limits: Dict[str, int] = {}

    for qname in quota_names:
        if "regional" in qname:
            continue
        rows = compute_limit_index.get(qname, [])
        if not rows:
            continue
        ad_rows = [r for r in rows if r.get("scope-type") == "AD" and r.get("value") is not None]
        if ad_rows:
            vals = [int(r["value"]) for r in ad_rows]
            total = sum(vals)
            nonzero = [v for v in vals if v > 0]
            raw_limits[qname] = total
            if "memory" in qname:
                mem_total = total
                mem_per_ad = nonzero[0] if nonzero else 0
            elif "core" in qname or "count" in qname:
                core_total = total
                core_per_ad = nonzero[0] if nonzero else 0
                core_ad_count = len(nonzero)
        else:
            vals = [int(r["value"]) for r in rows if r.get("value") is not None]
            if vals:
                raw_limits[qname] = vals[0]

    return {
        "billing_type": billing_type,
        "is_flexible": bool(meta.get("is-flexible", False)),
        "core_limit_total": core_total,
        "core_limit_per_ad": core_per_ad,
        "core_active_ads": core_ad_count,
        "mem_limit_total": mem_total,
        "mem_limit_per_ad": mem_per_ad,
        "raw_limits": raw_limits,
    }


def suggest_subnet_cidr(vcn_cidr: str) -> str:
    """Derive a valid /24 initial subnet CIDR dynamically from a VCN CIDR."""
    try:
        net = ipaddress.IPv4Network(vcn_cidr, strict=False)
        target_prefix = min(24, net.max_prefixlen)
        if net.prefixlen < target_prefix:
            return str(next(net.subnets(new_prefix=target_prefix)))
        return str(net)
    except ValueError:
        return ""


def compute_image_min_boot_gb(image_obj: Dict[str, Any]) -> Optional[int]:
    """Compute minimum boot volume size in GB dynamically from OCI image size-in-mbs."""
    size_mb = image_obj.get("size-in-mbs")
    if size_mb is None:
        return None
    try:
        return max(1, math.ceil(float(size_mb) / 1024.0))
    except (TypeError, ValueError):
        return None


def format_security_rule(rule: Dict[str, Any], direction: str) -> Tuple[str, str, str, str]:
    """Decode an OCI Security List or NSG rule JSON object into readable columns with RFC/IANA fallbacks."""
    proto_raw = str(rule.get("protocol", "all"))
    proto = PROTOCOL_LABELS.get(proto_raw, f"Proto({proto_raw})")
    cidr = rule.get("source") if direction == "INGRESS" else rule.get("destination")
    cidr = cidr or "-"
    port_str = "All"
    tcp_opts = rule.get("tcp-options") or {}
    udp_opts = rule.get("udp-options") or {}
    icmp_opts = rule.get("icmp-options") or {}

    if tcp_opts.get("destination-port-range"):
        pr = tcp_opts["destination-port-range"]
        port_str = f"{pr['min']}" if pr["min"] == pr["max"] else f"{pr['min']}-{pr['max']}"
    elif udp_opts.get("destination-port-range"):
        pr = udp_opts["destination-port-range"]
        port_str = f"{pr['min']}" if pr["min"] == pr["max"] else f"{pr['min']}-{pr['max']}"
    elif icmp_opts:
        t = icmp_opts.get("type", "*")
        c = icmp_opts.get("code", "*")
        port_str = f"type={t}, code={c}"

    explicit_desc = str(rule.get("description") or "").strip()
    state_lbl = "Stateless" if rule.get("is-stateless") else "Stateful"
    if explicit_desc:
        desc = explicit_desc
    else:
        inferred = infer_default_security_rule_description(
            direction=direction,
            protocol_raw=proto_raw,
            cidr=cidr,
            tcp_opts=tcp_opts,
            udp_opts=udp_opts,
            icmp_opts=icmp_opts,
        )
        desc = f"{inferred} [{state_lbl}]" if inferred else state_lbl
    return proto, cidr, port_str, desc


# [Presenter Separation]
#
# Isolates all Rich tables, spinners (strictly on stderr), unit compaction,
# and quota banners in one presenter so --json stdout stays pure and billing
# tables never suffer mid-word wraps.
class UnitFormatter:
    """Compact long OCI billing unit labels for fixed-width aligned tables."""

    UNIT_MAP: Dict[str, str] = {
        "ocpu per hour": "OCPU-hr",
        "ocpu hours": "OCPU-hr",
        "gigabyte per hour": "GB-hr",
        "gigabyte hours": "GB-hr",
        "gb months": "GB-mo",
        "gigabyte months": "GB-mo",
        "million datapoints": "M-pts",
        "requests": "Req",
        "10,000 requests": "10k-Req",
        "gigabytes": "GB",
    }

    @classmethod
    def compact(cls, raw_unit: str) -> str:
        """Map verbose OCI SKU unit names to compact non-wrapping labels."""
        # [1] Presenter Unit Compaction: prevent narrow columns from breaking words like Datapoint/s
        key = (raw_unit or "").strip().lower()
        return cls.UNIT_MAP.get(key, raw_unit.strip() or "-")


def describe_sku_quota_and_pace(
    item: Dict[str, Any],
    *,
    storage_summary: Dict[str, Any],
    shape_usage: Dict[str, Dict[str, Any]],
    plan_type: Optional[str],
    now_utc: datetime.datetime,
) -> str:
    """Compute concise quota allowance or projected month-end pace dynamically from OCI data."""
    sku_name = (item.get("sku-name") or "").lower()
    unit = (item.get("unit") or "").lower()
    qty = float(item.get("computed-quantity") or 0.0)
    started_str = (item.get("time-usage-started") or "")[:10]

    try:
        y, m, _ = (int(p) for p in started_str.split("-"))
        days_in_month = calendar.monthrange(y, m)[1]
    except Exception:
        y, m = now_utc.year, now_utc.month
        days_in_month = calendar.monthrange(y, m)[1]
    hours_in_month = days_in_month * 24.0

    is_current_month = y == now_utc.year and m == now_utc.month
    if is_current_month:
        month_start = datetime.datetime(y, m, 1, tzinfo=datetime.timezone.utc)
        elapsed_hrs = max(1.0, (now_utc - month_start).total_seconds() / 3600.0)
        month_frac = min(1.0, elapsed_hrs / hours_in_month)
    else:
        month_frac = 1.0

    free_storage_gb = storage_summary.get("free_storage_limit_gb")
    total_storage_gb = storage_summary.get("total_gb", 0)
    if "block volume" in sku_name and "free" in sku_name and free_storage_gb:
        pct_mtd = (qty / float(free_storage_gb)) * 100.0
        return f"Free {free_storage_gb} GB-mo ({pct_mtd:.1f}% MTD, {total_storage_gb}/{free_storage_gb} GB)"

    for sname, sinfo in shape_usage.items():
        parts = [p.lower() for p in sname.split(".")]
        is_micro = "micro" in parts and "micro" in sku_name
        family_tokens = [p for p in parts if p not in ("vm", "bm", "standard", "flex", "micro") and not p.isdigit()]
        family_match = bool(family_tokens) and all(tok in sku_name for tok in family_tokens)

        if is_micro and sinfo.get("billing_type") == "ALWAYS_FREE":
            limit_vms = sinfo.get("core_limit_total")
            if limit_vms:
                max_hrs = limit_vms * hours_in_month
                pct = (qty / max_hrs) * 100.0
                return f"Free {max_hrs:,.0f} hrs ({pct:.1f}% MTD, {sinfo['count']}/{limit_vms} VMs)"

        if family_match and not is_micro:
            if "memory" in sku_name or "gigabyte" in unit:
                active_ram = sinfo.get("total_ram_gb", 0.0)
                pace = active_ram * hours_in_month if is_current_month else qty
                mem_cap = sinfo.get("mem_limit_total")
                if plan_type != "PAYG" and mem_cap:
                    cap_hrs = mem_cap * hours_in_month
                    pct = (qty / cap_hrs) * 100.0
                    return f"Free {cap_hrs:,.0f} GB-hr ({pct:.1f}% MTD, {active_ram:g}/{mem_cap} GB)"
                return (
                    f"Pace ~{pace:,.0f}/mo ({active_ram:g} GB, PAYG max {mem_cap:,})"
                    if mem_cap
                    else f"Pace ~{pace:,.0f}/mo ({active_ram:g} GB)"
                )
            if "ocpu" in unit or "standard" in sku_name:
                active_ocpus = sinfo.get("total_ocpus", 0.0)
                pace = active_ocpus * hours_in_month if is_current_month else qty
                core_cap = sinfo.get("core_limit_total")
                if plan_type != "PAYG" and core_cap:
                    cap_hrs = core_cap * hours_in_month
                    pct = (qty / cap_hrs) * 100.0
                    return f"Free {cap_hrs:,.0f} OCPU-hr ({pct:.1f}% MTD, {active_ocpus:g}/{core_cap} OCPUs)"
                return (
                    f"Pace ~{pace:,.0f}/mo ({active_ocpus:g} OCPUs, PAYG max {core_cap:,})"
                    if core_cap
                    else f"Pace ~{pace:,.0f}/mo ({active_ocpus:g} OCPUs)"
                )

    if is_current_month and month_frac > 0:
        projected = qty / month_frac
        return f"Pace ~{projected:,.2f}/mo (metered)"
    return "Completed month (metered)"


class RichPresenter:
    """Dedicated Rich presentation layer separating stdout tables from stderr spinners."""

    def __init__(
        self,
        stdout_console: Optional[Console] = None,
        stderr_console: Optional[Console] = None,
    ) -> None:
        # [2] Presenter Stream Separation: keep spinners on stderr so --json stdout remains clean
        self.out = stdout_console or Console()
        self.err = stderr_console or Console(stderr=True)

    def status(self, message: str):
        """Return a Rich spinner context manager bound to stderr."""
        return self.err.status(message)

    def info(self, message: str) -> None:
        self.out.print(f"[cyan]{message}[/cyan]")

    def warn(self, message: str) -> None:
        self.out.print(f"[yellow]{message}[/yellow]")

    def ok(self, message: str) -> None:
        self.out.print(f"[bold green]{message}[/bold green]")

    def error_panel(self, title: str, message: str) -> None:
        self.out.print(Panel(message, title=title, border_style="red"))

    def render_env_status(self, status: OciEnvironmentStatus) -> None:
        """Render pre-flight diagnostic table with full untruncated paths and fingerprints."""
        table = Table(title="OCI Environment Pre-Flight Check", box=box.SIMPLE_HEAD, show_header=True)
        table.add_column("Check", style="bold cyan", no_wrap=True)
        table.add_column("Status", no_wrap=True)
        table.add_column("Details", overflow="fold")

        if status.oci_bin:
            ver = f"v{status.oci_version}" if status.oci_version else "installed"
            table.add_row("OCI CLI Binary", "[green]OK[/green]", f"{ver} ({status.oci_bin})")
        else:
            table.add_row("OCI CLI Binary", "[red]MISSING[/red]", "Run scripts\\vm-oci.bat to install via winget")

        if status.config_exists and status.profile_exists:
            auth_mode = "security_token" if status.is_security_token else "api_key"
            table.add_row("OCI Config", "[green]OK[/green]", f"{status.config_file} [{status.profile}] ({auth_mode})")
        elif status.config_exists:
            table.add_row("OCI Config", "[red]MISSING PROFILE[/red]", f"Profile [{status.profile}] absent")
        else:
            table.add_row("OCI Config", "[yellow]NOT FOUND[/yellow]", str(status.config_file))

        if status.key_file_path and status.key_file_exists:
            table.add_row("API Key File", "[green]OK[/green]", str(status.key_file_path))
        elif status.key_file_path:
            table.add_row("API Key File", "[red]BROKEN[/red]", f"Missing on disk: {status.key_file_path}")
        else:
            table.add_row("API Key File", "[yellow]UNSET[/yellow]", "Not configured")

        if status.is_security_token and status.security_token_file:
            tok_st = "[green]OK[/green]" if status.security_token_file.is_file() else "[red]MISSING[/red]"
            table.add_row("Session Token", tok_st, str(status.security_token_file))

        table.add_row("Active Region", "[green]OK[/green]" if status.region else "[yellow]UNSET[/yellow]", status.region or "-")

        if status.auth_verified:
            home = status.home_region or status.region or "-"
            regs = ", ".join(status.subscribed_regions) or "-"
            table.add_row("Live IAM Auth", "[green]VERIFIED[/green]", f"Home: {home} | Subscribed: {regs}")
        else:
            table.add_row("Live IAM Auth", "[yellow]NOT VERIFIED[/yellow]", "Run scripts\\vm-oci.bat to bootstrap IAM")

        if status.tenancy_ocid:
            table.add_row("Tenancy OCID", "[dim]INFO[/dim]", status.tenancy_ocid)
        if status.fingerprint:
            table.add_row("Key Fingerprint", "[dim]INFO[/dim]", status.fingerprint)

        self.out.print(table)
        if status.errors:
            self.out.print(
                Panel(
                    "\n".join(f"- {e}" for e in status.errors),
                    title="Environment Issues Detected",
                    border_style="yellow",
                )
            )

    def render_doctor_keys(
        self,
        key_records: Sequence[LocalKeyRecord],
        missing_vms: Sequence[ComputeInstance],
        bastion_states: Dict[str, str],
        oci_hygiene: Dict[str, List[Path]],
    ) -> None:
        """Render Scope-classified ~/.ssh audit, missing-key VMs, and ~/.oci hygiene."""
        ssh_tbl = Table(title="Local ~/.ssh Key Sync Audit", box=box.SIMPLE_HEAD, padding=(0, 1))
        ssh_tbl.add_column("Scope", no_wrap=True)
        ssh_tbl.add_column("Key Filename", style="bold", overflow="fold")
        ssh_tbl.add_column(".pub Pair", no_wrap=True)
        ssh_tbl.add_column("Live VM Sync Status")

        if not key_records:
            ssh_tbl.add_row("-", "[dim](no SSH keys found in ~/.ssh)[/dim]", "-", "-")
        else:
            for rec in key_records:
                scope_style = "[cyan]OCI Managed[/cyan]" if "OCI Managed" in rec.scope else "[dim]External[/dim]"
                pub_cell = (
                    "[green]OK (.pub)[/green]"
                    if rec.has_pub
                    else "[yellow]No .pub (SSH OK)[/yellow]"
                )
                if rec.sync_status.startswith("SYNCED"):
                    sync_cell = f"[green]{rec.sync_status}[/green]"
                elif rec.sync_status.startswith("ORPHAN"):
                    sync_cell = f"[yellow]{rec.sync_status}[/yellow]"
                else:
                    sync_cell = f"[dim]{rec.sync_status}[/dim]"
                ssh_tbl.add_row(scope_style, rec.private_path.name, pub_cell, sync_cell)
        self.out.print(ssh_tbl)

        if missing_vms:
            miss_tbl = Table(
                title="Running OCI VMs Missing Local ~/.ssh Key (Multi-Workstation Check)",
                box=box.SIMPLE_HEAD,
                padding=(0, 1),
            )
            miss_tbl.add_column("VM Name", style="bold yellow")
            miss_tbl.add_column("Public IP", no_wrap=True)
            miss_tbl.add_column("Expected Key Filename", overflow="fold")
            miss_tbl.add_column("Bastion Plugin", no_wrap=True)
            miss_tbl.add_column("Next Step")
            for vm in missing_vms:
                expected = LocalCredentialStore.format_vm_key_stem(
                    shape_name=vm.shape,
                    os_family=vm.image_name or vm.display_name,
                    public_ip=vm.primary_public_ip,
                )
                b_state = bastion_states.get(vm.id, "UNKNOWN")
                next_step = "[U] vm-bastion-ssh (or [C] vm-console)"
                miss_tbl.add_row(
                    vm.display_name,
                    vm.primary_public_ip or "-",
                    f"{expected}.key",
                    b_state,
                    next_step,
                )
            self.out.print(miss_tbl)

        oci_tbl = Table(title="Local ~/.oci Hygiene", box=box.SIMPLE_HEAD, padding=(0, 1))
        oci_tbl.add_column("Category", no_wrap=True)
        oci_tbl.add_column("File Path", overflow="fold")
        for p in oci_hygiene.get("active", []):
            oci_tbl.add_row("[green]Active Profile Key[/green]", str(p))
        for p in oci_hygiene.get("active_public", []):
            oci_tbl.add_row("[green]Active Public Key[/green]", str(p))
        for p in oci_hygiene.get("unreferenced_pems", []):
            oci_tbl.add_row("[yellow]Unreferenced .pem[/yellow]", str(p))
        for p in oci_hygiene.get("backups", []):
            oci_tbl.add_row("[dim]Backup (.bak)[/dim]", str(p))
        if oci_tbl.row_count:
            self.out.print(oci_tbl)

    def render_always_free_dashboard(
        self,
        audit: Dict[str, Any],
        *,
        tag_text: Optional[str] = None,
        tag_style: str = "bold green",
        tag_detail: str = "",
        show_parity_notice: bool = False,
        is_cached: bool = False,
    ) -> None:
        """Render two clear tables (Always Free Quota Satisfaction + Current Framed Workflow Status)."""
        # [4] Presenter Dual-Table Dashboard: separate Always Free caps from actual workflow compliance
        snapshot = AlwaysFreePolicyEngine.build_quota_snapshot(audit)
        all_ads: Sequence[str] = audit.get("availability_domains", ())
        qb = audit.get("quota_billing", {})
        shapes_catalog: Dict[str, Dict[str, Any]] = qb.get("shapes", {})
        compute_limit_index: Dict[str, List[Dict[str, Any]]] = qb.get("compute_limit_index", {})
        cache_lbl = " (Cached)" if is_cached else " (Live)"

        # Table 1: Always Free Quota & Budget Satisfaction
        q_tbl = Table(
            title=f"1. Always Free Quota & Budget Satisfaction{cache_lbl}",
            box=box.SIMPLE_HEAD,
            padding=(0, 1),
        )
        q_tbl.add_column("Resource", style="bold", no_wrap=True)
        q_tbl.add_column("Current Usage", no_wrap=True)
        q_tbl.add_column("Always Free Cap / Guard")
        q_tbl.add_column("Status")

        # Row 1: Tier, Spend & Budget Guard
        spend_str = f"{snapshot.plan_type} | MTD {snapshot.total_cost:.2f} {snapshot.currency}"
        if snapshot.total_cost > 0:
            q_tbl.add_row(
                "Tier & Billing Guard",
                spend_str,
                "0.00 MTD + Budget <= $1.00",
                "[bold red][VIOLATION][/bold red] [red]Live charges incurred[/red]",
            )
        elif snapshot.plan_type == "PAYG":
            if snapshot.has_budget_alert and snapshot.min_budget_amount is not None:
                q_tbl.add_row(
                    "Tier & Billing Guard",
                    spend_str,
                    f"Budget Alert <= $1.00 (Active: ${snapshot.min_budget_amount:.2f})",
                    "[bold green][OK][/bold green] [green]$0.00 spend, guard active[/green]",
                )
            else:
                q_tbl.add_row(
                    "Tier & Billing Guard",
                    spend_str,
                    "Budget Alert <= $1.00 required on PAYG",
                    "[bold red][VIOLATION][/bold red] [red]No <= $1.00 budget alert[/red]",
                )
        else:
            q_tbl.add_row(
                "Tier & Billing Guard",
                spend_str,
                "Hard Free Tier cap (idle reclamation active)",
                "[bold green][OK][/bold green] [green]Unpaid Free Tier[/green]",
            )

        # Row 2: Virtual Cloud Networks
        vcn_cap_str = (
            f"2 free base ({snapshot.vcn_limit} PAYG regional limit)"
            if snapshot.plan_type == "PAYG"
            else f"{snapshot.vcn_limit} max (FREE_TIER)"
        )
        if snapshot.plan_type != "PAYG" and snapshot.vcn_count_active > snapshot.vcn_limit:
            vcn_st = "[bold red][VIOLATION][/bold red] [red]Exceeds Free Tier VCN limit[/red]"
        elif snapshot.vcn_count_active > 2:
            if snapshot.plan_type == "PAYG" and snapshot.vcn_count_active <= snapshot.vcn_limit:
                vcn_st = f"[cyan][CUSTOM][/cyan] [cyan]{snapshot.vcn_count_active}/{snapshot.vcn_limit} PAYG VCNs ($0.00)[/cyan]"
            else:
                vcn_st = "[bold red][VIOLATION][/bold red] [red]Above framed 2-VCN layout[/red]"
        elif snapshot.vcn_count_active == 2:
            vcn_st = "[bold green][OK][/bold green] [green]2/2 VCN slots used[/green]"
        else:
            vcn_st = f"[yellow][OPEN][/yellow] [yellow]{2 - snapshot.vcn_count_active} VCN slot(s) open[/yellow]"
        q_tbl.add_row("Virtual Cloud Networks", f"{snapshot.vcn_count_active} / 2 framed", vcn_cap_str, vcn_st)

        # Row 3: AMD E2 Micro
        if snapshot.amd_micro_active > snapshot.amd_micro_limit:
            e2_st = "[bold red][VIOLATION][/bold red] [red]Exceeds 2 Always Free Micro VMs[/red]"
        elif snapshot.amd_micro_active == snapshot.amd_micro_limit:
            e2_st = "[bold green][OK][/bold green] [green]2/2 maxed at $0.00[/green]"
        else:
            e2_st = f"[yellow][OPEN][/yellow] [yellow]{snapshot.amd_micro_limit - snapshot.amd_micro_active} slot(s) open[/yellow]"
        q_tbl.add_row(
            "AMD E2.1.Micro VMs",
            f"{snapshot.amd_micro_active} / {snapshot.amd_micro_limit}",
            "2 VMs (1/8 OCPU, 1 GB RAM each)",
            e2_st,
        )

        # Row 4: Arm A1.Flex
        arm_max_c = 4.0 if snapshot.plan_type == "PAYG" else 2.0
        arm_max_m = 24.0 if snapshot.plan_type == "PAYG" else 12.0
        arm_cap_lbl = "4c / 24 GB ($0.00 PAYG monthly pool)" if snapshot.plan_type == "PAYG" else "2c / 12 GB (FREE_TIER)"
        if snapshot.arm_ocpus_active > arm_max_c or snapshot.arm_ram_active > arm_max_m:
            a1_st = "[bold red][VIOLATION][/bold red] [red]Above $0.00 Arm ceiling[/red]"
        elif snapshot.arm_ocpus_active == arm_max_c and snapshot.arm_ram_active == arm_max_m:
            a1_st = "[bold green][OK][/bold green] [green]Maxed within $0.00 pool[/green]"
        else:
            rem_c = max(0.0, arm_max_c - snapshot.arm_ocpus_active)
            rem_m = max(0.0, arm_max_m - snapshot.arm_ram_active)
            a1_st = f"[yellow][OPEN][/yellow] [yellow]{rem_c:g}c / {rem_m:g} GB open[/yellow]"
        q_tbl.add_row(
            "Arm A1.Flex Compute",
            f"{snapshot.arm_ocpus_active:g}c / {snapshot.arm_ram_active:g} GB",
            arm_cap_lbl,
            a1_st,
        )

        # Row 5: Boot & Block Storage
        if snapshot.storage_used_gb > snapshot.storage_free_limit_gb:
            st_st = "[bold red][VIOLATION][/bold red] [red]Exceeds 200 GB Always Free pool[/red]"
        elif snapshot.storage_used_gb >= 188:
            rem_gb = snapshot.storage_free_limit_gb - snapshot.storage_used_gb
            st_st = f"[bold green][OK][/bold green] [green]Within cap ({rem_gb} GB reserve)[/green]"
        else:
            rem_gb = snapshot.storage_free_limit_gb - snapshot.storage_used_gb
            st_st = f"[yellow][OPEN][/yellow] [yellow]{rem_gb} GB headroom open[/yellow]"
        q_tbl.add_row(
            "Boot & Block Storage",
            f"{snapshot.storage_used_gb} / {snapshot.storage_free_limit_gb} GB",
            "200 GB free pool (4 x 47 GB = 188 GB)",
            st_st,
        )

        # Table 2: Current Tenancy Status vs Framed 2-VCN / 4-VM Workflow
        # Color Contract: Green=[OK], Yellow=[OPEN], Cyan=[CUSTOM], Red=[VIOLATION]
        anchor_ad = AlwaysFreePolicyEngine.resolve_fleet_anchor_ad(all_ads, shapes_catalog, compute_limit_index)
        anchor_lbl = f" | Anchor AD: {AlwaysFreePolicyEngine.format_ad_short(anchor_ad)}" if anchor_ad else ""
        w_tbl = Table(
            title=f"2. Current Status vs Framed 2-VCN / 4-VM Workflow{anchor_lbl}{cache_lbl}",
            box=box.HORIZONTALS,
            padding=(0, 1),
        )
        w_tbl.add_column("Slot", no_wrap=True)
        w_tbl.add_column("Framed Target")
        w_tbl.add_column("Actual / Current State")
        w_tbl.add_column("Compliance")

        badge_styles: Dict[ComplianceStatus, Tuple[str, str]] = {
            ComplianceStatus.OK: ("bold green", "green"),
            ComplianceStatus.OPEN: ("yellow", "yellow"),
            ComplianceStatus.CUSTOM: ("cyan", "cyan"),
            ComplianceStatus.VIOLATION: ("bold red", "red"),
        }

        def _fmt_badge(status: ComplianceStatus, detail: str) -> str:
            b_sty, t_sty = badge_styles[status]
            return f"[{b_sty}][{status.value}][/{b_sty}] [{t_sty}]{detail}[/{t_sty}]"

        def _fmt_slot(row: WorkflowTableRow) -> str:
            if row.kind in (WorkflowRowKind.EXTRA_VCN, WorkflowRowKind.EXTRA_VM):
                sty = "bold red" if row.status is ComplianceStatus.VIOLATION else "cyan"
                return f"[{sty}]{row.slot_label}[/{sty}]"
            if row.kind is WorkflowRowKind.SUMMARY:
                return f"[dim]{row.slot_label}[/dim]"
            return row.slot_label

        vcn_rows, vm_rows = AlwaysFreePolicyEngine.build_workflow_table_rows(audit, snapshot=snapshot)
        for row in vcn_rows:
            w_tbl.add_row(_fmt_slot(row), row.framed_target, row.actual_state, _fmt_badge(row.status, row.detail))

        # Crisp horizontal boundary visually separating Networking (VCNs) from Compute (VMs)
        w_tbl.add_section()

        for row in vm_rows:
            w_tbl.add_row(_fmt_slot(row), row.framed_target, row.actual_state, _fmt_badge(row.status, row.detail))

        dash_parts: List[Any] = [q_tbl, "", w_tbl]
        if tag_text:
            dash_parts.append(f"[{tag_style}]Planned Action Impact: {tag_text}[/{tag_style}] {tag_detail}")
        if show_parity_notice:
            dash_parts.append(
                "[dim]Note (Twelve-Factor Factor X - Dev/Prod Parity): Enterprise fleets normally run the same "
                f"host OS across Non-Prod and Prod ({TWELVE_FACTOR_PARITY_URL}). This guided lab intentionally "
                "pairs Ubuntu Non-Prod with Oracle Linux Prod for multi-OS learning and relies on Blue-Green "
                "standby checks before Prod cutover.[/dim]"
            )
        self.out.print(
            Panel(
                Group(*dash_parts),
                title=f"[bold magenta]Tenancy Quota & Guided Workflow Dashboard{cache_lbl}[/bold magenta]",
                border_style="bright_black",
                padding=(0, 1),
            )
        )

    def render_quota_framing_panel(
        self,
        snapshot: QuotaSnapshot,
        vcn_statuses: Sequence[Tuple[VcnSlotSpec, Optional[VcnSummary]]],
        vm_statuses: Sequence[Tuple[VmSlotSpec, Optional[ComputeInstance]]],
        *,
        tag_text: str,
        tag_style: str,
        tag_detail: str,
        show_parity_notice: bool = True,
        audit: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Backward-compatible wrapper delegating to the dual-table Always Free dashboard."""
        if audit is not None:
            self.render_always_free_dashboard(
                audit,
                tag_text=tag_text,
                tag_style=tag_style,
                tag_detail=tag_detail,
                show_parity_notice=show_parity_notice,
            )
            return
        # Synthesize minimal audit dictionary when invoked directly by standalone callers/tests
        synth_audit: Dict[str, Any] = {
            "vcn_summaries": [v for _, v in vcn_statuses if v is not None],
            "instances": [i for _, i in vm_statuses if i is not None],
            "availability_domains": [],
            "compartments": [],
            "storage_summary": {
                "total_gb": snapshot.storage_used_gb,
                "free_storage_limit_gb": snapshot.storage_free_limit_gb,
            },
            "quota_billing": {
                "plan_type": snapshot.plan_type,
                "upgrade_state": snapshot.upgrade_state,
                "vcn_limit": snapshot.vcn_limit,
                "total_cost": snapshot.total_cost,
                "currency": snapshot.currency,
                "budgets": (
                    [{"lifecycle-state": "ACTIVE", "amount": snapshot.min_budget_amount}]
                    if snapshot.min_budget_amount is not None
                    else []
                ),
            },
        }
        self.render_always_free_dashboard(
            synth_audit,
            tag_text=tag_text,
            tag_style=tag_style,
            tag_detail=tag_detail,
            show_parity_notice=show_parity_notice,
        )

    def _build_billing_skus_renderable(self, audit: Dict[str, Any]) -> Any:
        """Build aligned monthly SKU table with split Consumed/Unit columns and zero mid-word breaks."""
        # [3] Presenter Alignment Fix: separate right-aligned Consumed from compact no_wrap Unit column
        qb = audit.get("quota_billing", {})
        items = qb.get("cost_items", [])
        if not items:
            return "[dim]No monthly SKU usage records returned for the selected window.[/dim]"

        now_utc = datetime.datetime.fromisoformat(qb["now_utc"])
        storage_summary = audit.get("storage_summary", {})
        shape_usage = audit.get("shape_usage", {})
        plan_type = qb.get("plan_type")

        tbl = Table(
            title=f"Monthly Usage & Billing SKUs ({qb.get('window_start', '')[:10]} -> {qb.get('window_end', '')[:10]})",
            box=box.SIMPLE_HEAD,
            padding=(0, 1),
            expand=True,
        )
        tbl.add_column("Month", no_wrap=True)
        tbl.add_column("SKU", style="cyan", no_wrap=True)
        tbl.add_column("Service / SKU Name")
        tbl.add_column("Consumed", justify="right", no_wrap=True)
        tbl.add_column("Unit", no_wrap=True)
        tbl.add_column("Quota / Month-End Pace")
        tbl.add_column("Cost", justify="right", no_wrap=True)

        rows: List[SkuUsageRow] = []
        for it in items:
            raw_unit = str(it.get("unit") or "")
            qty = float(it.get("computed-quantity") or 0.0)
            cost = float(it.get("computed-amount") or 0.0)
            curr = str(it.get("currency") or qb.get("currency") or "USD")
            pace = describe_sku_quota_and_pace(
                it,
                storage_summary=storage_summary,
                shape_usage=shape_usage,
                plan_type=plan_type,
                now_utc=now_utc,
            )
            rows.append(
                SkuUsageRow(
                    month=(it.get("time-usage-started") or "")[:7],
                    sku_part=str(it.get("sku-part-number") or "-"),
                    sku_name=str(it.get("sku-name") or "-"),
                    quantity=qty,
                    raw_unit=raw_unit,
                    compact_unit=UnitFormatter.compact(raw_unit),
                    quota_pace=pace,
                    cost=cost,
                    currency=curr,
                )
            )
        rows.sort(key=lambda r: (r.month, r.sku_part))
        for r in rows:
            cost_style = "bold red" if r.cost > 0 else "green"
            tbl.add_row(
                r.month,
                r.sku_part,
                r.sku_name,
                f"{r.quantity:,.2f}",
                r.compact_unit,
                r.quota_pace,
                f"[{cost_style}]{r.cost:,.2f} {r.currency}[/{cost_style}]",
            )
        return tbl

    def render_billing_skus(self, audit: Dict[str, Any]) -> None:
        """Render aligned monthly SKU table inside a dedicated section box."""
        self.out.print(
            Panel(
                self._build_billing_skus_renderable(audit),
                title="[bold blue][1] Billing & Monthly SKUs[/bold blue]",
                border_style="blue",
                padding=(0, 1),
            )
        )

    def _build_overview_lines(self, audit: Dict[str, Any]) -> Tuple[str, str]:
        """Build tenancy capacity summary lines and border status color."""
        snapshot = AlwaysFreePolicyEngine.build_quota_snapshot(audit)
        qb = audit.get("quota_billing", {})
        storage = audit.get("storage_summary", {})
        plan_str = f"{snapshot.plan_type} ({snapshot.upgrade_state})" if snapshot.upgrade_state else snapshot.plan_type
        budget_desc = (
            ", ".join(
                f"{b.get('display-name', 'budget')}=${b.get('amount')} [{b.get('lifecycle-state')}]"
                for b in (qb.get("budgets") or [])
            )
            or "None configured"
        )
        boot_gb = storage.get("boot_volume_gb", storage.get("boot_gb", 0))
        block_gb = storage.get("block_volume_gb", storage.get("block_gb", 0))
        lines = [
            f"Tenancy OCID : {audit.get('tenancy_ocid')}",
            f"Region       : {audit.get('region')} (Home: {audit.get('home_region')})",
            f"Account Tier : [bold]{plan_str}[/bold]",
            f"VCN Usage    : {snapshot.vcn_count_active}/{snapshot.vcn_limit} (live regional vcn-count)",
            f"Storage Pool : {storage.get('total_gb', 0)}/{snapshot.storage_free_limit_gb} GB "
            f"(Boot: {boot_gb} GB, Block: {block_gb} GB, "
            f"Orphans: {storage.get('orphan_count', 0)})",
            f"MTD Cost     : [bold]{snapshot.total_cost:.2f} {snapshot.currency}[/bold]",
            f"Budgets      : {budget_desc}",
        ]
        border = "blue" if snapshot.total_cost == 0 else "red"
        return "\n".join(lines), border

    def render_overview_and_quotas(self, audit: Dict[str, Any]) -> None:
        """Render unified tenancy overview, tier limits, active shapes, and billing guards."""
        body, border = self._build_overview_lines(audit)
        self.out.print(
            Panel(body, title="[bold blue][1] Tenancy Overview & Billing Guard[/bold blue]", border_style=border, padding=(0, 1))
        )

    def render_tenancy_section(self, audit: Dict[str, Any], active_fingerprint: str) -> None:
        """Render Box [1]: Tenancy overview, monthly billing SKUs, and IAM API signing keys together."""
        overview_body, border = self._build_overview_lines(audit)
        billing_part = self._build_billing_skus_renderable(audit)
        keys_part = self._build_api_keys_renderable(audit, active_fingerprint)
        self.out.print(
            Panel(
                Group(
                    overview_body,
                    "",
                    Rule(style="dim"),
                    billing_part,
                    "",
                    Rule(style="dim"),
                    keys_part,
                ),
                title="[bold blue][1] Tenancy, Billing, and IAM Keys[/bold blue]",
                border_style=border,
                padding=(0, 1),
            )
        )

    def render_compute_instances(self, audit: Dict[str, Any]) -> None:
        """Render Box [4]: Compute instances table with AD/FD domain visibility and full untruncated OCIDs."""
        insts: Sequence[ComputeInstance] = audit.get("instances", ())
        tbl = Table(title=f"Compute Instances ({len(insts)})", box=box.SIMPLE_HEAD, padding=(0, 1), expand=True)
        tbl.add_column("Instance & Shape")
        tbl.add_column("State & Domain", no_wrap=True)
        tbl.add_column("Public / Private IP", no_wrap=True)
        tbl.add_column("Network & Image")
        tbl.add_column("Instance OCID", overflow="fold")
        if not insts:
            tbl.add_row("[dim](no active instances)[/dim]", "-", "-", "-", "-")
        for inst in insts:
            st_style = "green" if inst.state == "RUNNING" else ("yellow" if inst.state == "STOPPED" else "dim")
            spec = f"{inst.shape}"
            if inst.ocpus is not None and inst.memory_gb is not None:
                spec += f" ({inst.ocpus:g}c/{inst.memory_gb:g}GB)"
            name_spec = f"[bold]{inst.display_name}[/bold]\n[dim]{spec}[/dim]"
            ad_short = AlwaysFreePolicyEngine.format_ad_short(inst.availability_domain)
            fd_short = AlwaysFreePolicyEngine.format_fd_short(inst.fault_domain)
            dom_lines = [f"[{st_style}]{inst.state}[/{st_style}]", f"[cyan]{ad_short}[/cyan]"]
            if fd_short:
                dom_lines.append(f"[dim]{fd_short}[/dim]")
            state_dom = "\n".join(dom_lines)
            ip_str = f"{inst.primary_public_ip or '-'}\n[dim]{inst.primary_private_ip or '-'}[/dim]"
            net_line = f"{', '.join(inst.vcn_names) or '-'} / {', '.join(inst.subnet_names) or '-'}"
            img_line = f"{inst.image_name} ({inst.boot_volume_gb or '-'} GB)"
            info_lines = [net_line, f"[dim]{img_line}[/dim]"]
            if inst.nsg_names:
                info_lines.append(f"[cyan]NSGs: {', '.join(inst.nsg_names)}[/cyan]")
            tbl.add_row(name_spec, state_dom, ip_str, "\n".join(info_lines), inst.id)
        self.out.print(
            Panel(
                tbl,
                title=f"[bold green][4] Compute Instances ({len(insts)})[/bold green]",
                border_style="green",
                padding=(0, 1),
            )
        )

    def render_network_topology(self, audit: Dict[str, Any]) -> None:
        """Render Box [2]: VCNs, subnets, routes, LPGs, security lists, and unified NSG rules/VNICs."""
        networks = audit.get("networks", [])
        if not networks:
            self.out.print(
                Panel(
                    "[dim]No VCNs found in the audited compartments.[/dim]",
                    title="[bold cyan][2] Networking (0 VCNs)[/bold cyan]",
                    border_style="cyan",
                    padding=(0, 1),
                )
            )
            return
        net_parts: List[Any] = []
        for net_idx, net in enumerate(networks):
            if net_idx > 0:
                net_parts.append("")
            vcn = net["vcn"]
            cidrs = ", ".join(vcn.get("cidr-blocks") or ([vcn["cidr-block"]] if vcn.get("cidr-block") else []))
            lpgs = net.get("local_peering_gateways", [])
            nsgs = net.get("nsgs", [])
            peered_cidrs = extract_peered_vcn_cidrs(net, networks)
            lpg_summary = (
                f"{len(lpgs)} (Peers: {', '.join(f'{pn} {pc}' for pc, pn in peered_cidrs)})"
                if peered_cidrs
                else str(len(lpgs))
            )
            net_parts.append(
                Rule(
                    f"[bold cyan]{vcn.get('display-name')}[/bold cyan] | CIDRs: {cidrs} "
                    f"| VMs: {net['attached_instance_count']} | LPGs: {lpg_summary} | NSGs: {len(nsgs)}",
                    align="left",
                    style="cyan",
                )
            )
            net_parts.append(f"[dim]OCID: {vcn['id']}[/dim]")

            sub_tbl = Table(box=box.SIMPLE_HEAD, padding=(0, 1), expand=True)
            sub_tbl.add_column("Subnet", style="bold")
            sub_tbl.add_column("CIDR", no_wrap=True)
            sub_tbl.add_column("Access", no_wrap=True)
            sub_tbl.add_column("Route Table / Security Lists")
            sub_tbl.add_column("Attached VMs")
            sub_tbl.add_column("Subnet OCID", overflow="fold")
            for s_item in net["subnets"]:
                sub = s_item["subnet"]
                access = "PRIVATE" if sub.get("prohibit-public-ip-on-vnic") else "PUBLIC"
                rt_name = s_item.get("route_table_name") or "-"
                sl_names = ", ".join(s_item.get("security_list_names") or ()) or "-"
                vms = ", ".join(i["display_name"] for i in s_item["attached_instances"]) or "-"
                sub_tbl.add_row(
                    sub.get("display-name", "-"),
                    sub.get("cidr-block", "-"),
                    access,
                    f"{rt_name}\n[dim]SL: {sl_names}[/dim]",
                    vms,
                    sub["id"],
                )
            if sub_tbl.row_count:
                net_parts.append(sub_tbl)

            gw_names = net.get("gateway_names") or {}
            rt_items = net.get("route_tables") or []
            rt_tbl = Table(
                title=f"Route Tables & Gateways ({vcn.get('display-name')})",
                box=box.SIMPLE_HEAD,
                padding=(0, 1),
                expand=True,
            )
            rt_tbl.add_column("Route Table / LPG", style="bold")
            rt_tbl.add_column("Scope / Status")
            rt_tbl.add_column("Destination / Peer CIDR", no_wrap=True)
            rt_tbl.add_column("Target")
            rt_tbl.add_column("Description")
            for rt_item in rt_items:
                rt = rt_item["route_table"]
                rt_lbl = rt.get("display-name", "-")
                subs_lbl = ", ".join(rt_item.get("attached_subnets") or ()) or "-"
                for rr in rt.get("route-rules") or []:
                    target_id = str(rr.get("network-entity-id") or "-")
                    target_lbl = gw_names.get(target_id, target_id)
                    rt_tbl.add_row(
                        rt_lbl,
                        f"Subnets: {subs_lbl}",
                        str(rr.get("destination") or "-"),
                        target_lbl,
                        str(rr.get("description") or "-"),
                    )
            for lpg in lpgs:
                p_status = str(lpg.get("peering-status") or "NEW").upper()
                st_style = "green" if p_status == "PEERED" else "yellow"
                p_cidrs = ", ".join(lpg.get("peer-advertised-cidr-details") or ()) or str(
                    lpg.get("peer-advertised-cidr") or "-"
                )
                rt_tbl.add_row(
                    f"LPG: {lpg.get('display-name', '-')}",
                    f"[{st_style}]{p_status}[/{st_style}]",
                    p_cidrs,
                    str(lpg.get("peer-id") or "-"),
                    str(lpg.get("peering-status-details") or "-"),
                )
            if rt_tbl.row_count:
                net_parts.append(rt_tbl)

            for sl_item in net["security_lists"]:
                sl = sl_item["security_list"]
                prot_vms = ", ".join(sl_item.get("protected_instances") or ()) or "-"
                sl_tbl = Table(
                    title=(
                        f"Security List: {sl.get('display-name')} "
                        f"(Subnets: {', '.join(sl_item['attached_subnets']) or '-'} | VMs: {prot_vms})"
                    ),
                    box=box.SIMPLE_HEAD,
                    padding=(0, 1),
                    expand=True,
                )
                sl_tbl.add_column("Dir", no_wrap=True)
                sl_tbl.add_column("Proto", no_wrap=True)
                sl_tbl.add_column("CIDR", no_wrap=True)
                sl_tbl.add_column("Port", no_wrap=True)
                sl_tbl.add_column("Description")
                for rule in sl.get("ingress-security-rules") or []:
                    proto, cidr, port, desc = format_security_rule(rule, "INGRESS")
                    sl_tbl.add_row("[green]IN[/green]", proto, cidr, port, desc)
                for rule in sl.get("egress-security-rules") or []:
                    proto, cidr, port, desc = format_security_rule(rule, "EGRESS")
                    sl_tbl.add_row("[dim]OUT[/dim]", proto, cidr, port, desc)
                net_parts.append(sl_tbl)

            nsg_rules_map = net.get("nsg_rules") or {}
            nsg_vnics_map = net.get("nsg_vnics") or {}
            if nsgs:
                nsg_tbl = Table(
                    title=f"Network Security Groups ({len(nsgs)}) - {vcn.get('display-name')}",
                    box=box.HORIZONTALS,
                    padding=(0, 1),
                    expand=True,
                )
                nsg_tbl.add_column("NSG & Role", style="bold", ratio=2, max_width=30, overflow="fold")
                nsg_tbl.add_column("Security Rules", ratio=6, overflow="fold")
                nsg_tbl.add_column("Attached VMs & VNICs", ratio=3, overflow="fold")
                for idx, nsg in enumerate(nsgs):
                    nname = nsg.get("display-name", "-")
                    nid = nsg["id"]
                    nrules = nsg_rules_map.get(nid, [])
                    nvnics = nsg_vnics_map.get(nid, [])
                    scope = classify_security_target_scope("nsg", nname)
                    scope_lbl = SECURITY_TARGET_SCOPE_LABELS.get(scope, scope.value)
                    nsg_cell = (
                        f"[bold]{nname}[/bold] [dim]({len(nrules)} rules)[/dim]\n"
                        f"[cyan]{scope_lbl}[/cyan]\n"
                        f"[dim]{nid}[/dim]"
                    )
                    if nrules:
                        rule_lines: List[str] = []
                        for rule in nrules:
                            direction = str(rule.get("direction") or "INGRESS").upper()
                            proto, cidr, port, desc = format_security_rule(rule, direction)
                            d_lbl = "[green]IN [/green]" if direction == "INGRESS" else "[dim]OUT[/dim]"
                            arrow = "<-" if direction == "INGRESS" else "->"
                            rule_lines.append(
                                f"{d_lbl} {proto:<3} {port:<5} {arrow} {cidr:<16} [dim]{desc}[/dim]"
                            )
                        rules_cell = "\n".join(rule_lines)
                    else:
                        rules_cell = "[dim](no NSG rules)[/dim]"
                    if nvnics:
                        vnic_lines: List[str] = []
                        for vr in nvnics:
                            role_tag = "Primary" if vr.get("is_primary") else "Secondary"
                            n_cnt = len(vr.get("nsg_ids") or ())
                            vnic_lines.append(
                                f"[bold]{vr.get('instance_name', '-')}[/bold] ({vr.get('private_ip', '-')})\n"
                                f"[dim]{role_tag} VNIC | {n_cnt}/5 NSGs[/dim]\n"
                                f"[dim]{vr.get('vnic_id', '-')}[/dim]"
                            )
                        vnic_cell = "\n".join(vnic_lines)
                    else:
                        vnic_cell = "[yellow](unattached - 0 VNICs)[/yellow]"
                    nsg_tbl.add_row(
                        nsg_cell,
                        rules_cell,
                        vnic_cell,
                        end_section=(idx < len(nsgs) - 1),
                    )
                net_parts.append(nsg_tbl)
        self.out.print(
            Panel(
                Group(*net_parts),
                title=f"[bold cyan][2] Networking ({len(networks)} VCNs)[/bold cyan]",
                border_style="cyan",
                padding=(0, 1),
            )
        )

    def render_storage(self, audit: Dict[str, Any]) -> None:
        """Render Box [3]: Boot and block volumes with attachment status, AD, orphan notice, and OCIDs."""
        vols: Sequence[VolumeRecord] = audit.get("volumes", ())
        storage = audit.get("storage_summary", {})
        total_gb = int(storage.get("total_gb") or sum(v.size_gb for v in vols))
        limit_gb = int(storage.get("free_storage_limit_gb") or 200)
        tbl = Table(title=f"Boot & Block Volumes ({len(vols)})", box=box.SIMPLE_HEAD, padding=(0, 1), expand=True)
        tbl.add_column("Type", no_wrap=True)
        tbl.add_column("Name", style="bold")
        tbl.add_column("Size", justify="right", no_wrap=True)
        tbl.add_column("Attachment & AD", no_wrap=True)
        tbl.add_column("Owner VM")
        tbl.add_column("Volume OCID", overflow="fold")
        orphan_count = 0
        orphan_gb = 0
        if not vols:
            tbl.add_row("-", "[dim](no active volumes)[/dim]", "-", "-", "-", "-")
        for v in vols:
            att_style = "green" if v.attachment == "ATTACHED" else "yellow"
            if v.attachment != "ATTACHED":
                orphan_count += 1
                orphan_gb += v.size_gb
            ad_short = AlwaysFreePolicyEngine.format_ad_short(v.ad)
            tbl.add_row(
                v.volume_type,
                v.name,
                f"{v.size_gb} GB",
                f"[{att_style}]{v.attachment}[/{att_style}]\n[dim]{ad_short}[/dim]",
                v.owner_instance_name or "-",
                v.id,
            )
        stor_parts: List[Any] = [tbl]
        if orphan_count > 0:
            stor_parts.append(
                f"[yellow]Notice: {orphan_count} unused (orphan) volume(s) consuming {orphan_gb} GB of the "
                f"{limit_gb} GB storage pool. Use [D] Delete volume (vol-delete) to reclaim quota.[/yellow]"
            )
        self.out.print(
            Panel(
                Group(*stor_parts),
                title=f"[bold yellow][3] Storage (Boot & Block Volumes: {len(vols)} | {total_gb}/{limit_gb} GB)[/bold yellow]",
                border_style="yellow",
                padding=(0, 1),
            )
        )

    def _build_api_keys_renderable(self, audit: Dict[str, Any], active_fingerprint: str) -> Table:
        """Build IAM user API signing keys table with full fingerprints."""
        keys = audit.get("api_keys", [])
        tbl = Table(title=f"OCI IAM API Signing Keys ({len(keys)}/3 max)", box=box.SIMPLE_HEAD, padding=(0, 1))
        tbl.add_column("Status", no_wrap=True)
        tbl.add_column("Created", no_wrap=True)
        tbl.add_column("Fingerprint", overflow="fold")
        for k in keys:
            fp = k.get("fingerprint", "")
            is_act = fp.lower() == active_fingerprint.lower() and bool(active_fingerprint)
            st = "[bold green]ACTIVE (LOCAL)[/bold green]" if is_act else "[yellow]OTHER / UNUSED[/yellow]"
            tbl.add_row(st, (k.get("time-created") or "")[:19], fp)
        return tbl

    def render_api_keys(self, audit: Dict[str, Any], active_fingerprint: str) -> None:
        """Render IAM user API signing keys inside a dedicated section box."""
        self.out.print(
            Panel(
                self._build_api_keys_renderable(audit, active_fingerprint),
                title="[bold blue][1] OCI IAM API Signing Keys[/bold blue]",
                border_style="blue",
                padding=(0, 1),
            )
        )


# =============================================================================
# LAYER 4 - COMMANDS (COMMAND + TEMPLATE METHOD + SINGLE-SOURCE REGISTRY)
# =============================================================================


@dataclass
class CommandContext:
    """Dependency bundle injected into every OciCommand execution."""

    client: OciCliClient
    store: LocalCredentialStore
    policy: AlwaysFreePolicyEngine
    prompter: InteractivePrompter
    presenter: RichPresenter
    args: argparse.Namespace


class OciCommand(ABC):
    """Abstract Template Method command base enforcing one cancellation and dry-run boundary."""

    name: str = ""
    display_title: str = ""
    aliases: Tuple[str, ...] = ()
    menu_group: str = "tenancy"
    crud_code: str = "R"
    order: int = 100
    summary: str = ""
    requires_auth: bool = True

    @classmethod
    def add_arguments(cls, parser: argparse.ArgumentParser) -> None:
        """Register command-specific CLI arguments on the subparser."""

    def resolve_inputs(self, ctx: CommandContext) -> Any:
        """Collect and validate inputs interactively or from headless flags."""
        return None

    def frame_quota(self, ctx: CommandContext, plan: Any) -> None:
        """Display live quota framing or plan preview prior to confirmation."""

    def confirm_or_dry_run(self, ctx: CommandContext, plan: Any) -> bool:
        """Return False to exit cleanly on --dry-run or declined confirmation."""
        return True

    @abstractmethod
    def apply_cloud(self, ctx: CommandContext, plan: Any) -> Any:
        """Execute the read or cloud mutation step."""

    def sync_local(self, ctx: CommandContext, plan: Any, result: Any) -> None:
        """Synchronize local ~/.ssh, ~/.oci, or known_hosts state after cloud actions."""

    def run(self, ctx: CommandContext) -> int:
        """Execute standardized Template Method lifecycle under one UserCancelled boundary."""
        # [1] Template Method: unify input resolution, quota framing, dry-run, apply, and local sync
        try:
            plan = self.resolve_inputs(ctx)
            self.frame_quota(ctx, plan)
            if not self.confirm_or_dry_run(ctx, plan):
                return 0
            result = self.apply_cloud(ctx, plan)
            self.sync_local(ctx, plan, result)
            if self.crud_code in ("C", "U", "D") and hasattr(ctx.client, "invalidate_audit_cache"):
                ctx.client.invalidate_audit_cache()
            return int(result) if isinstance(result, int) else 0
        except UserCancelled:
            ctx.presenter.warn("Cancelled. No changes made.")
            return 0
        except MissingArgumentError as exc:
            ctx.presenter.error_panel("Missing Required Argument", str(exc))
            return 2


class CommandRegistry:
    """Single-source registry driving both argparse subparsers and the interactive menu."""

    def __init__(self) -> None:
        self._commands: Dict[str, OciCommand] = {}
        self._alias_map: Dict[str, str] = {}

    def register(self, cmd: OciCommand) -> None:
        """Register a command instance and all of its legacy CLI aliases."""
        # [2] Single-Source Registry: bind canonical name and aliases once for menu and argparse
        self._commands[cmd.name] = cmd
        self._alias_map[cmd.name] = cmd.name
        for alias in cmd.aliases:
            self._alias_map[alias] = cmd.name

    def get(self, name_or_alias: str) -> Optional[OciCommand]:
        """Resolve a canonical command or legacy alias to its OciCommand instance."""
        canonical = self._alias_map.get(name_or_alias)
        return self._commands.get(canonical) if canonical else None

    def ordered_commands(self) -> List[OciCommand]:
        """Return all registered commands sorted by CRUD dependency order."""
        return sorted(self._commands.values(), key=lambda c: c.order)


# [Shared Command Helpers]
#
# Reusable interactive selection and local-key cleanup prompts shared across
# Layer 4 commands without duplicating questionary or cleanup flows.
def _get_session_audit(client: Any, *, months: int = 1, force_refresh: bool = False) -> Tuple[Dict[str, Any], bool]:
    """Fetch tenancy audit from in-session cache when available, preserving mock compatibility."""
    if isinstance(client, OciCliClient):
        was_cached = (not force_refresh) and client._cached_audit is not None and client._cached_audit_months >= months
        return client.get_cached_audit(months=months, force_refresh=force_refresh), was_cached
    return client.collect_full_tenancy_audit(months=months), False


def _select_instance(
    ctx: CommandContext,
    prompt_text: str,
    *,
    instances: Optional[Sequence[ComputeInstance]] = None,
    only_running: bool = False,
    highlight_missing_ips: Optional[set[str]] = None,
) -> ComputeInstance:
    """Resolve a target ComputeInstance by --instance-id or typed interactive selection."""
    inst_id = getattr(ctx.args, "instance_id", None)
    pool = list(instances) if instances is not None else ctx.client.list_instances_typed(include_images_and_boot=True)
    if only_running:
        pool = [i for i in pool if i.state == "RUNNING"]
    if inst_id:
        for inst in pool:
            if inst.id == inst_id:
                return inst
        raise OciPermanentApiError([], 1, f"Instance OCID not found: {inst_id}")
    if not pool:
        raise UserCancelled("No matching compute instances found.")

    missing_set = highlight_missing_ips or set()
    options: List[Tuple[str, ComputeInstance]] = []
    # Sort missing-key VMs first when enrolling keys on a second workstation
    ordered = sorted(
        pool,
        key=lambda i: (
            0 if (i.primary_public_ip and i.primary_public_ip in missing_set) else 1,
            i.state != "RUNNING",
            i.display_name.lower(),
        ),
    )
    for inst in ordered:
        ip_lbl = inst.primary_public_ip or inst.primary_private_ip or "no-ip"
        tag = " [MISSING LOCAL KEY]" if (inst.primary_public_ip and inst.primary_public_ip in missing_set) else ""
        label = f"{inst.display_name} [{inst.state}] ({inst.shape} | {ip_lbl}){tag}"
        options.append((label, inst))
    return ctx.prompter.select_one(prompt_text, options, field_hint="--instance-id")


def _prompt_local_file_cleanup(
    ctx: CommandContext,
    files: Sequence[Path],
    *,
    base_dir: Path,
    subject_label: str,
) -> None:
    """Prompt to Archive, Permanently Delete, or Keep orphaned local key files."""
    existing = [p for p in files if p.is_file()]
    if not existing:
        return
    names = ", ".join(p.name for p in existing)
    ctx.presenter.info(f"Matched local {subject_label} file(s): {names}")
    if not ctx.prompter.is_interactive:
        return
    action = ctx.prompter.select_one(
        f"Synchronize matched local {subject_label} file(s):",
        [
            (f"Archive into {base_dir / '.archive'} (Recommended)", "archive"),
            ("Permanently Delete from disk", "delete"),
            ("Keep on disk untouched", "keep"),
        ],
        allow_cancel=False,
        default_index=0,
    )
    if action == "archive":
        dest = ctx.store.archive_files(existing, base_dir)
        ctx.presenter.ok(f"Archived local key file(s) to {dest}")
    elif action == "delete":
        removed = ctx.store.delete_files(existing)
        ctx.presenter.ok(f"Deleted {len(removed)} local key file(s).")
    else:
        ctx.presenter.info("Kept local key file(s) on disk.")


def _serialize_audit_for_json(audit: Dict[str, Any], section: Optional[str]) -> Dict[str, Any]:
    """Serialize frozen dataclass audit graph to JSON, honoring --section filtering."""
    full = {
        "tenancy_ocid": audit.get("tenancy_ocid"),
        "region": audit.get("region"),
        "home_region": audit.get("home_region"),
        "compartments": audit.get("compartments", []),
        "availability_domains": audit.get("availability_domains", []),
        "instances": [i.to_dict() for i in audit.get("instances", ())],
        "networks": audit.get("networks", []),
        "volumes": [v.to_dict() for v in audit.get("volumes", ())],
        "storage_summary": audit.get("storage_summary", {}),
        "shape_usage": audit.get("shape_usage", {}),
        "quota_billing": audit.get("quota_billing", {}),
        "api_keys": audit.get("api_keys", []),
    }
    if not section:
        return full
    section_map: Dict[str, Dict[str, Any]] = {
        "overview": {
            "tenancy_ocid": full["tenancy_ocid"],
            "region": full["region"],
            "home_region": full["home_region"],
            "compartments": full["compartments"],
            "storage_summary": full["storage_summary"],
            "shape_usage": full["shape_usage"],
            "quota_billing": full["quota_billing"],
        },
        "compute": {"instances": full["instances"], "shape_usage": full["shape_usage"]},
        "network": {"networks": full["networks"]},
        "storage": {"volumes": full["volumes"], "storage_summary": full["storage_summary"]},
        "billing": {"quota_billing": full["quota_billing"], "shape_usage": full["shape_usage"]},
        "keys": {"api_keys": full["api_keys"]},
    }
    return section_map.get(section, full)


# =============================================================================
# [R] READ COMMANDS (Safe Inspection - Zero Cloud Mutations)
# =============================================================================


class AuditTenancyCommand(OciCommand):
    """Unified tenancy audit across compute, VCNs, storage, quotas, billing, and keys."""

    name = "audit"
    display_title = "Audit tenancy"
    aliases = ("audit-tenancy", "inventory", "instances", "network", "storage", "billing")
    menu_group = "tenancy"
    crud_code = "R"
    order = 10
    summary = "Inspect billing, IAM keys, VCNs, storage, and compute instances"

    ALIAS_SECTIONS: Dict[str, str] = {
        "instances": "compute",
        "network": "network",
        "storage": "storage",
        "billing": "billing",
    }

    @classmethod
    def add_arguments(cls, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--compartment-id", default=None, help="Limit audit to one compartment OCID")
        parser.add_argument("--months", type=int, default=1, help="UTC calendar months for billing SKUs (default: 1)")
        parser.add_argument(
            "--section",
            choices=["overview", "compute", "network", "storage", "billing", "keys"],
            default=None,
            help="Optional single audit section to render or emit in --json mode",
        )
        parser.add_argument("--include-terminated", action="store_true", help="Include TERMINATED compute instances")
        parser.add_argument("--json", dest="json_output", action="store_true", help="Emit JSON output")

    def apply_cloud(self, ctx: CommandContext, plan: Any) -> int:
        invoked = getattr(ctx.args, "command", self.name) or self.name
        section = getattr(ctx.args, "section", None) or self.ALIAS_SECTIONS.get(invoked)
        months = max(1, int(getattr(ctx.args, "months", 1) or 1))
        with ctx.presenter.status("Collecting live OCI tenancy audit graph..."):
            audit = ctx.client.collect_full_tenancy_audit(
                compartment_id=getattr(ctx.args, "compartment_id", None),
                months=months,
                include_terminated=bool(getattr(ctx.args, "include_terminated", False)),
            )

        if getattr(ctx.args, "json_output", False):
            payload = _serialize_audit_for_json(audit, section)
            print(json.dumps(payload, indent=2))
            return 0

        if not section:
            ctx.presenter.render_tenancy_section(audit, ctx.client.active_fingerprint)
            ctx.presenter.render_network_topology(audit)
            ctx.presenter.render_storage(audit)
            ctx.presenter.render_compute_instances(audit)
            return 0

        if section == "overview":
            ctx.presenter.render_overview_and_quotas(audit)
        elif section == "billing":
            ctx.presenter.render_billing_skus(audit)
        elif section == "keys":
            ctx.presenter.render_api_keys(audit, ctx.client.active_fingerprint)
        elif section == "network":
            ctx.presenter.render_network_topology(audit)
        elif section == "storage":
            ctx.presenter.render_storage(audit)
        elif section == "compute":
            ctx.presenter.render_compute_instances(audit)
        return 0


class DoctorLocalCommand(OciCommand):
    """Inspect OCI CLI binary, config, IAM auth, bidirectional ~/.ssh sync, and ~/.oci hygiene."""

    name = "doctor"
    display_title = "Check local environment"
    aliases = ("doctor-local",)
    menu_group = "tenancy"
    crud_code = "R"
    order = 20
    summary = "Verify OCI CLI, config, IAM auth, and ~/.ssh / ~/.oci key sync"
    requires_auth = False

    @classmethod
    def add_arguments(cls, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--json", dest="json_output", action="store_true", help="Emit JSON diagnostic output")

    def apply_cloud(self, ctx: CommandContext, plan: Any) -> int:
        with ctx.presenter.status("Diagnosing local OCI environment and credential sync..."):
            status = ctx.client.diagnose(check_live_auth=True)
            live_instances: Optional[List[ComputeInstance]] = None
            bastion_states: Dict[str, str] = {}
            if status.is_ready:
                live_instances = _safe_call(
                    lambda: ctx.client.list_instances_typed(include_images_and_boot=True),
                    default=[],
                )
            key_records, missing_vms = ctx.store.audit_ssh_keys(live_instances)
            if status.is_ready and missing_vms:
                tasks = [
                    (
                        vm.id,
                        lambda v=vm: ctx.client.get_instance_plugin_status(v.compartment_id, v.id, "Bastion"),
                    )
                    for vm in missing_vms
                ]
                bastion_states = ctx.client.run_parallel(tasks)
            oci_hygiene = ctx.store.scan_oci_dir_hygiene(status.key_file_path)

        if getattr(ctx.args, "json_output", False):
            out = {
                "ready": status.is_ready,
                "exit_code": status.exit_code,
                "oci_bin": str(status.oci_bin) if status.oci_bin else None,
                "oci_version": status.oci_version,
                "config_file": str(status.config_file),
                "profile": status.profile,
                "is_security_token": status.is_security_token,
                "region": status.region,
                "home_region": status.home_region,
                "errors": status.errors,
                "ssh_keys": [
                    {
                        "name": r.private_path.name,
                        "scope": r.scope,
                        "has_pub": r.has_pub,
                        "sync_status": r.sync_status,
                        "matched_vm": r.matched_vm_name,
                    }
                    for r in key_records
                ],
                "missing_local_key_vms": [
                    {
                        "display_name": vm.display_name,
                        "public_ip": vm.primary_public_ip,
                        "bastion_plugin": bastion_states.get(vm.id, "UNKNOWN"),
                    }
                    for vm in missing_vms
                ],
                "oci_hygiene": {k: [str(p) for p in v] for k, v in oci_hygiene.items()},
            }
            print(json.dumps(out, indent=2))
            return status.exit_code

        ctx.presenter.render_env_status(status)
        ctx.presenter.render_doctor_keys(key_records, missing_vms, bastion_states, oci_hygiene)
        return status.exit_code


# =============================================================================
# [C] CREATE COMMANDS (Natural Order: VCN -> Peer -> VM -> Console)
# =============================================================================


class CreateVcnCommand(OciCommand):
    """Provision guided 2-VCN environment setup (compartments, VCN, IGW, subnet, SSH NSG)."""

    name = "vcn-create"
    display_title = "Create VCN"
    aliases = ("create-vcn", "init-vcn")
    menu_group = "network"
    crud_code = "C"
    order = 40
    summary = "Step 1: Provision 2-VCN layout (Prod Oracle + Non-Prod Ubuntu)"

    @classmethod
    def add_arguments(cls, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--name", default=None, help="VCN display name")
        parser.add_argument("--cidr", default=None, help="VCN IPv4 CIDR block")
        parser.add_argument("--subnet-cidr", default=None, help="Subnet CIDR (auto-derived if omitted)")
        parser.add_argument("--dns-label", default=None, help="VCN DNS label (1-15 lowercase alnum)")
        parser.add_argument("--compartment-id", default=None, help="Target compartment OCID")
        parser.add_argument("--compartment-name", default=None, help="Child compartment name to create or reuse")
        parser.add_argument("--ssh-cidr", default=None, help="Allowed SSH ingress CIDR (defaults to <current-ip>/32)")
        parser.add_argument("--private-subnet", action="store_true", help="Create private subnet (prohibit public IP)")
        parser.add_argument("--use-root", action="store_true", help="Create VCN in tenancy root instead of child compartment")
        parser.add_argument("--dry-run", action="store_true", help="Preview plan without creating cloud resources")
        parser.add_argument("--yes", action="store_true", help="Skip confirmation prompt")

    def resolve_inputs(self, ctx: CommandContext) -> Dict[str, Any]:
        with ctx.presenter.status("Loading tenancy VCNs, quotas, and compartments..."):
            audit, was_cached = _get_session_audit(ctx.client, months=1)
        snapshot = ctx.policy.build_quota_snapshot(audit)
        vcns: List[VcnSummary] = audit.get("vcn_summaries", [])
        vcn_statuses = ctx.policy.compute_vcn_slot_statuses(vcns)

        tag_text, tag_style, tag_detail = ctx.policy.evaluate_quota_tag(snapshot, add_vcn=1)
        ctx.presenter.render_always_free_dashboard(
            audit,
            tag_text=tag_text,
            tag_style=tag_style,
            tag_detail=tag_detail,
            show_parity_notice=True,
            is_cached=was_cached,
        )

        # Headless or explicit flags path
        if getattr(ctx.args, "name", None) and getattr(ctx.args, "cidr", None):
            vcn_name = str(ctx.args.name).strip()
            cidr = str(ctx.args.cidr).strip()
            cidr_check = ctx.policy.validate_vcn_cidr(cidr)
            if cidr_check is not True:
                raise OciPermanentApiError([], 1, f"Invalid --cidr value '{cidr}': {cidr_check}")
            subnet_cidr = getattr(ctx.args, "subnet_cidr", None) or suggest_subnet_cidr(cidr)
            sub_check = ctx.policy.validate_cidr(subnet_cidr)
            if sub_check is not True:
                raise OciPermanentApiError([], 1, f"Invalid --subnet-cidr value '{subnet_cidr}': {sub_check}")
            subnet_name = f"snet-{vcn_name.replace('vcn-', '')}"
            raw_dns = getattr(ctx.args, "dns_label", None) or re.sub(r"[^a-z0-9]", "", vcn_name.lower())[:15]
            if not raw_dns or not raw_dns[0].isalpha():
                raw_dns = f"v{raw_dns}"[:15]
            dns_check = ctx.policy.validate_dns_label(raw_dns)
            if dns_check is not True:
                raise OciPermanentApiError([], 1, f"Invalid --dns-label value '{raw_dns}': {dns_check}")
            comp_id = getattr(ctx.args, "compartment_id", None)
            comp_name = getattr(ctx.args, "compartment_name", None) or (
                None if (comp_id or getattr(ctx.args, "use_root", False)) else None
            )
            ssh_cidr = getattr(ctx.args, "ssh_cidr", None)
            if not ssh_cidr:
                det_ip = ctx.client.detect_workstation_public_ip()
                ssh_cidr = f"{det_ip}/32" if det_ip else IPV4_DEFAULT_ROUTE
            else:
                ssh_check = ctx.policy.validate_cidr(ssh_cidr)
                if ssh_check is not True:
                    raise OciPermanentApiError([], 1, f"Invalid --ssh-cidr value '{ssh_cidr}': {ssh_check}")
            return {
                "audit": audit,
                "snapshot": snapshot,
                "existing_vcns": vcns,
                "vcn_name": vcn_name,
                "cidr": cidr,
                "subnet_name": subnet_name,
                "subnet_cidr": subnet_cidr,
                "dns_label": raw_dns,
                "compartment_id": comp_id,
                "compartment_name": comp_name,
                "use_root": bool(getattr(ctx.args, "use_root", False)),
                "ssh_cidr": ssh_cidr,
                "private_subnet": bool(getattr(ctx.args, "private_subnet", False)),
            }

        # Interactive guided slot selection
        slot_options: List[Tuple[str, Optional[VcnSlotSpec]]] = []
        default_idx = 0
        first_open_found = False
        for idx, (slot, existing) in enumerate(vcn_statuses):
            if existing is None and not first_open_found:
                default_idx = len(slot_options)
                first_open_found = True
            status_lbl = "[FILLED]" if existing else "[RECOMMENDED]"
            slot_options.append(
                (
                    f"{status_lbl} VCN {slot.slot_index}: {slot.compartment_name}/{slot.vcn_name} "
                    f"({slot.cidr}, {slot.os_family})",
                    slot,
                )
            )
        slot_options.append(("Custom VCN (choose custom name, CIDR, compartment, and subnet)", None))

        chosen_slot = ctx.prompter.select_one(
            "Select VCN creation mode (Enter accepts recommended slot):",
            slot_options,
            default_index=default_idx,
            field_hint="--name and --cidr",
        )

        det_ip = ctx.client.detect_workstation_public_ip()
        default_ssh = f"{det_ip}/32" if det_ip else IPV4_DEFAULT_ROUTE

        if chosen_slot is not None:
            vcn_name = chosen_slot.vcn_name
            cidr = chosen_slot.cidr
            subnet_name = chosen_slot.subnet_name
            subnet_cidr = chosen_slot.subnet_cidr
            dns_label = chosen_slot.dns_label
            comp_name = None if getattr(ctx.args, "use_root", False) else chosen_slot.compartment_name
            if ctx.policy.find_cidr_overlaps(cidr, vcns):
                suggested = ctx.policy.suggest_next_free_cidr(vcns)
                ctx.presenter.warn(f"Default CIDR {cidr} overlaps an existing VCN. Suggested free CIDR: {suggested}")
                cidr = ctx.prompter.text_validated(
                    "VCN CIDR block:", ctx.policy.validate_vcn_cidr, default=suggested, field_hint="--cidr"
                )
                subnet_cidr = suggest_subnet_cidr(cidr)
            ssh_cidr = getattr(ctx.args, "ssh_cidr", None) or ctx.prompter.text_validated(
                "Allowed SSH port 22 CIDR for NSG (recommended <your-ip>/32):",
                ctx.policy.validate_cidr,
                default=default_ssh,
                field_hint="--ssh-cidr",
            )
            return {
                "audit": audit,
                "snapshot": snapshot,
                "existing_vcns": vcns,
                "vcn_name": vcn_name,
                "cidr": cidr,
                "subnet_name": subnet_name,
                "subnet_cidr": subnet_cidr,
                "dns_label": dns_label,
                "compartment_id": getattr(ctx.args, "compartment_id", None),
                "compartment_name": comp_name,
                "use_root": bool(getattr(ctx.args, "use_root", False)),
                "ssh_cidr": ssh_cidr,
                "private_subnet": bool(getattr(ctx.args, "private_subnet", False)),
            }

        # Custom interactive VCN wizard
        vcn_name = ctx.prompter.text_validated(
            "Custom VCN display name:",
            lambda s: True if s.strip() else "VCN name cannot be empty.",
            default="vcn-custom",
            field_hint="--name",
        )
        next_cidr = ctx.policy.suggest_next_free_cidr(vcns)
        cidr = ctx.prompter.text_validated(
            "VCN IPv4 CIDR block:",
            ctx.policy.validate_vcn_cidr,
            default=next_cidr,
            field_hint="--cidr",
        )
        subnet_cidr = ctx.prompter.text_validated(
            "Initial subnet IPv4 CIDR block:",
            ctx.policy.validate_cidr,
            default=suggest_subnet_cidr(cidr),
            field_hint="--subnet-cidr",
        )
        raw_dns = re.sub(r"[^a-z0-9]", "", vcn_name.lower())[:15] or "vcncustom"
        if not raw_dns[0].isalpha():
            raw_dns = f"v{raw_dns}"[:15]
        dns_label = ctx.prompter.text_validated(
            "VCN DNS label (1-15 lowercase alphanumeric chars):",
            ctx.policy.validate_dns_label,
            default=raw_dns,
            field_hint="--dns-label",
        )
        ssh_cidr = ctx.prompter.text_validated(
            "Allowed SSH port 22 CIDR for NSG:",
            ctx.policy.validate_cidr,
            default=default_ssh,
            field_hint="--ssh-cidr",
        )
        private_sub = ctx.prompter.confirm(
            "Make subnet PRIVATE (prohibit public IPs - requires Bastion/NAT on PAYG)?",
            default=bool(getattr(ctx.args, "private_subnet", False)),
        )
        use_root = ctx.prompter.confirm("Place VCN in tenancy root compartment instead of a child compartment?", default=False)
        comp_name = None
        if not use_root:
            comp_name = ctx.prompter.text_validated(
                "Child compartment name (created if missing):",
                lambda s: True if s.strip() else "Compartment name required.",
                default="cmp-custom",
            )
        return {
            "audit": audit,
            "snapshot": snapshot,
            "existing_vcns": vcns,
            "vcn_name": vcn_name,
            "cidr": cidr,
            "subnet_name": f"snet-{vcn_name.replace('vcn-', '')}",
            "subnet_cidr": subnet_cidr,
            "dns_label": dns_label,
            "compartment_id": getattr(ctx.args, "compartment_id", None),
            "compartment_name": comp_name,
            "use_root": use_root,
            "ssh_cidr": ssh_cidr,
            "private_subnet": private_sub,
        }

    def frame_quota(self, ctx: CommandContext, plan: Dict[str, Any]) -> None:
        overlaps = ctx.policy.find_cidr_overlaps(plan["cidr"], plan["existing_vcns"])
        if overlaps:
            ov_str = ", ".join(f"{n} ({c})" for n, c in overlaps)
            ctx.presenter.warn(f"CIDR OVERLAP WARNING: {plan['cidr']} overlaps {ov_str} (blocks Local VCN Peering).")
        if plan["ssh_cidr"] == IPV4_DEFAULT_ROUTE:
            ctx.presenter.warn("CIS Benchmark Notice: Port 22 open to 0.0.0.0/0 violates CIS OCI controls.")
        comp_desc = plan["compartment_name"] or plan["compartment_id"] or f"{ctx.client.get_root_compartment_name()} (root)"
        internal_cidrs = list(
            dict.fromkeys(c for c in (plan["cidr"], *(s.cidr for s in AlwaysFreePolicyEngine.VCN_SLOTS)) if c and c != plan["ssh_cidr"])
        )
        ssh_sources = " + ".join([plan["ssh_cidr"], *internal_cidrs])
        summary = (
            f"Compartment : {comp_desc}\n"
            f"VCN Name    : {plan['vcn_name']} (CIDR: {plan['cidr']} | DNS: {plan['dns_label']})\n"
            f"Subnet      : {plan['subnet_name']} ({plan['subnet_cidr']} | "
            f"{'PRIVATE' if plan['private_subnet'] else 'PUBLIC'})\n"
            f"SSH NSG     : nsg-ssh-admin (TCP 22 from {ssh_sources})"
        )
        ctx.presenter.out.print(Panel(summary, title="Planned VCN Provisioning", border_style="cyan"))

    def confirm_or_dry_run(self, ctx: CommandContext, plan: Dict[str, Any]) -> bool:
        if getattr(ctx.args, "dry_run", False):
            ctx.presenter.info("[DRY-RUN] Preview complete. Zero cloud resources created.")
            return False
        if getattr(ctx.args, "yes", False):
            return True
        return ctx.prompter.confirm("Proceed with VCN, Internet Gateway, Subnet, and SSH NSG creation?", default=True)

    def apply_cloud(self, ctx: CommandContext, plan: Dict[str, Any]) -> Dict[str, Any]:
        target_comp = plan["compartment_id"]
        if not target_comp:
            if plan["compartment_name"] and not plan["use_root"]:
                with ctx.presenter.status(f"Ensuring child compartment {plan['compartment_name']}..."):
                    comp_ref = ctx.client.ensure_compartment(
                        plan["compartment_name"],
                        f"Environment compartment for {plan['vcn_name']}",
                    )
                target_comp = comp_ref.id
            else:
                target_comp = ctx.client.tenancy_ocid

        with ctx.presenter.status(f"Creating VCN {plan['vcn_name']} ({plan['cidr']})..."):
            vcn = ctx.client.run_json_with_temp_files(
                lambda p: [
                    "network",
                    "vcn",
                    "create",
                    "--compartment-id",
                    target_comp,
                    "--display-name",
                    plan["vcn_name"],
                    "--cidr-blocks",
                    f"file://{p['cidrs'].as_posix()}",
                    "--dns-label",
                    plan["dns_label"],
                    "--wait-for-state",
                    "AVAILABLE",
                ],
                {"cidrs": [plan["cidr"]]},
            ).get("data", {})
        vcn_id = vcn["id"]
        default_rt_id = vcn.get("default-route-table-id")
        default_sl_id = vcn.get("default-security-list-id")

        igw_id: Optional[str] = None
        if not plan["private_subnet"]:
            with ctx.presenter.status("Creating Internet Gateway and 0.0.0.0/0 default route..."):
                igw = ctx.client.run_json(
                    [
                        "network",
                        "internet-gateway",
                        "create",
                        "--compartment-id",
                        target_comp,
                        "--vcn-id",
                        vcn_id,
                        "--display-name",
                        f"igw-{plan['vcn_name']}",
                        "--is-enabled",
                        "true",
                        "--wait-for-state",
                        "AVAILABLE",
                    ]
                ).get("data", {})
                igw_id = igw["id"]
                if default_rt_id:
                    ctx.client.run_json_with_temp_files(
                        lambda p: [
                            "network",
                            "route-table",
                            "update",
                            "--rt-id",
                            default_rt_id,
                            "--route-rules",
                            f"file://{p['rules'].as_posix()}",
                            "--force",
                        ],
                        {
                            "rules": [
                                {
                                    "destination": IPV4_DEFAULT_ROUTE,
                                    "destinationType": "CIDR_BLOCK",
                                    "networkEntityId": igw_id,
                                    "description": "Default internet route via IGW",
                                }
                            ]
                        },
                    )

        # Strip blanket 0.0.0.0/0 port 22 from default Security List and label OCI baseline rules clearly
        if default_sl_id and plan["ssh_cidr"] != IPV4_DEFAULT_ROUTE:
            sl_data = ctx.client.run_json(["network", "security-list", "get", "--security-list-id", default_sl_id]).get(
                "data", {}
            )
            filtered_ingress = []
            for r in sl_data.get("ingress-security-rules") or []:
                pr = (r.get("tcp-options") or {}).get("destination-port-range") or {}
                if r.get("source") == IPV4_DEFAULT_ROUTE and pr.get("min") == 22 and pr.get("max") == 22:
                    continue
                camel_r = convert_keys_to_camel(r)
                if not camel_r.get("description"):
                    inferred = infer_default_security_rule_description(
                        direction="INGRESS",
                        protocol_raw=str(r.get("protocol", "all")),
                        cidr=str(r.get("source") or ""),
                        tcp_opts=r.get("tcp-options"),
                        udp_opts=r.get("udp-options"),
                        icmp_opts=r.get("icmp-options"),
                    )
                    if inferred:
                        camel_r["description"] = inferred
                filtered_ingress.append(camel_r)
            egress = []
            for r in sl_data.get("egress-security-rules") or []:
                camel_r = convert_keys_to_camel(r)
                if not camel_r.get("description"):
                    inferred = infer_default_security_rule_description(
                        direction="EGRESS",
                        protocol_raw=str(r.get("protocol", "all")),
                        cidr=str(r.get("destination") or ""),
                    )
                    if inferred:
                        camel_r["description"] = inferred
                egress.append(camel_r)
            ctx.client.run_json_with_temp_files(
                lambda p: [
                    "network",
                    "security-list",
                    "update",
                    "--security-list-id",
                    default_sl_id,
                    "--ingress-security-rules",
                    f"file://{p['ing'].as_posix()}",
                    "--egress-security-rules",
                    f"file://{p['egr'].as_posix()}",
                    "--force",
                ],
                {"ing": filtered_ingress, "egr": egress},
            )

        with ctx.presenter.status("Creating per-VCN SSH NSG (nsg-ssh-admin)..."):
            nsg = ctx.client.run_json(
                [
                    "network",
                    "nsg",
                    "create",
                    "--compartment-id",
                    target_comp,
                    "--vcn-id",
                    vcn_id,
                    "--display-name",
                    "nsg-ssh-admin",
                ]
            ).get("data", {})
            nsg_id = nsg["id"]
            ssh_rules = [
                {
                    "direction": "INGRESS",
                    "protocol": "6",
                    "source": plan["ssh_cidr"],
                    "sourceType": "CIDR_BLOCK",
                    "tcpOptions": {"destinationPortRange": {"min": 22, "max": 22}},
                    "description": "Workstation SSH access (managed by vcn-secrules)",
                }
            ]
            internal_cidrs = list(
                dict.fromkeys(
                    c
                    for c in (plan["cidr"], *(s.cidr for s in AlwaysFreePolicyEngine.VCN_SLOTS))
                    if c and c != plan["ssh_cidr"]
                )
            )
            for priv_cidr in internal_cidrs:
                role_lbl = "VCN-internal SSH" if priv_cidr == plan["cidr"] else "Peered VCN SSH"
                ssh_rules.append(
                    {
                        "direction": "INGRESS",
                        "protocol": "6",
                        "source": priv_cidr,
                        "sourceType": "CIDR_BLOCK",
                        "tcpOptions": {"destinationPortRange": {"min": 22, "max": 22}},
                        "description": f"{role_lbl} ({priv_cidr})",
                    }
                )
            ctx.client.run_json_with_temp_files(
                lambda p: [
                    "network",
                    "nsg",
                    "rules",
                    "add",
                    "--nsg-id",
                    nsg_id,
                    "--security-rules",
                    f"file://{p['rules'].as_posix()}",
                ],
                {"rules": ssh_rules},
            )

        sub_dns = re.sub(r"[^a-z0-9]", "", plan["subnet_name"].lower())[:15] or "snetmain"
        if not sub_dns[0].isalpha():
            sub_dns = f"s{sub_dns}"[:15]
        with ctx.presenter.status(f"Creating regional subnet {plan['subnet_name']} ({plan['subnet_cidr']})..."):
            sub_args = [
                "network",
                "subnet",
                "create",
                "--compartment-id",
                target_comp,
                "--vcn-id",
                vcn_id,
                "--display-name",
                plan["subnet_name"],
                "--cidr-block",
                plan["subnet_cidr"],
                "--dns-label",
                sub_dns,
                "--prohibit-public-ip-on-vnic",
                "true" if plan["private_subnet"] else "false",
                "--wait-for-state",
                "AVAILABLE",
            ]
            subnet = ctx.client.run_json(sub_args).get("data", {})

        ctx.presenter.ok(
            f"Provisioned VCN '{plan['vcn_name']}' ({vcn_id}), Subnet '{plan['subnet_name']}' ({subnet.get('id')}), "
            f"and NSG 'nsg-ssh-admin' ({nsg_id})."
        )
        return {"vcn": vcn, "subnet": subnet, "nsg": nsg, "igw_id": igw_id, "compartment_id": target_comp}


class PeerVcnsCommand(OciCommand):
    """Link two non-overlapping VCNs in the same region via Local Peering Gateways and routes."""

    name = "vcn-peer"
    display_title = "Peer two VCNs"
    aliases = ("peer-vcns",)
    menu_group = "network"
    crud_code = "C"
    order = 50
    summary = "Step 2 (Optional): Link two VCNs via Local Peering Gateways"

    @classmethod
    def add_arguments(cls, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--vcn-a-id", default=None, help="First VCN OCID (example: vcn-prod)")
        parser.add_argument("--vcn-b-id", default=None, help="Second VCN OCID (example: vcn-nonprod)")
        parser.add_argument("--dry-run", action="store_true", help="Preview LPG pairing without making changes")
        parser.add_argument("--yes", action="store_true", help="Skip confirmation prompt")

    def resolve_inputs(self, ctx: CommandContext) -> Dict[str, Any]:
        with ctx.presenter.status("Discovering VCNs across compartments for Local Peering..."):
            audit, _ = _get_session_audit(ctx.client, months=1)
        networks = audit.get("networks", [])
        if len(networks) < 2:
            raise OciPermanentApiError([], 1, "At least two VCNs are required to configure Local VCN Peering.")

        by_id = {n["vcn"]["id"]: n for n in networks}
        vcn_a_id = getattr(ctx.args, "vcn_a_id", None)
        vcn_b_id = getattr(ctx.args, "vcn_b_id", None)

        if vcn_a_id and vcn_b_id:
            if vcn_a_id not in by_id or vcn_b_id not in by_id:
                raise OciPermanentApiError([], 1, "Provided VCN OCID was not found.")
            net_a, net_b = by_id[vcn_a_id], by_id[vcn_b_id]
        else:
            opts = [
                (
                    f"{n['vcn'].get('display-name')} ({', '.join(n['vcn'].get('cidr-blocks') or [])})",
                    n,
                )
                for n in networks
            ]
            net_a = ctx.prompter.select_one("Select first VCN to peer:", opts, field_hint="--vcn-a-id")
            remaining = [(lbl, n) for lbl, n in opts if n["vcn"]["id"] != net_a["vcn"]["id"]]
            net_b = ctx.prompter.select_one("Select second VCN to peer:", remaining, field_hint="--vcn-b-id")

        cidrs_a = net_a["vcn"].get("cidr-blocks") or [net_a["vcn"].get("cidr-block")]
        cidrs_b = net_b["vcn"].get("cidr-blocks") or [net_b["vcn"].get("cidr-block")]
        summary_b = VcnSummary(
            id=net_b["vcn"]["id"],
            display_name=net_b["vcn"].get("display-name", ""),
            compartment_id=net_b["vcn"].get("compartment-id", ""),
            cidr_blocks=tuple(c for c in cidrs_b if c),
        )
        for ca in cidrs_a:
            if ca and ctx.policy.find_cidr_overlaps(ca, [summary_b]):
                raise OciPermanentApiError(
                    [],
                    1,
                    f"Cannot peer VCNs with overlapping CIDRs: {net_a['vcn'].get('display-name')} ({ca}) "
                    f"overlaps {summary_b.display_name} ({', '.join(summary_b.cidr_blocks)}).",
                )
        return {"net_a": net_a, "net_b": net_b, "cidrs_a": cidrs_a, "cidrs_b": cidrs_b}

    def frame_quota(self, ctx: CommandContext, plan: Dict[str, Any]) -> None:
        va = plan["net_a"]["vcn"]
        vb = plan["net_b"]["vcn"]
        ctx.presenter.out.print(
            Panel(
                f"VCN A : {va.get('display-name')} ({', '.join(plan['cidrs_a'])})\n"
                f"VCN B : {vb.get('display-name')} ({', '.join(plan['cidrs_b'])})\n"
                "Action: Create LPG on each VCN, connect pair, and append reciprocal private route rules ($0.00).",
                title="Planned Same-Region Local VCN Peering",
                border_style="cyan",
            )
        )

    def confirm_or_dry_run(self, ctx: CommandContext, plan: Dict[str, Any]) -> bool:
        if getattr(ctx.args, "dry_run", False):
            ctx.presenter.info("[DRY-RUN] Peering plan validated. Zero cloud changes made.")
            return False
        if getattr(ctx.args, "yes", False):
            return True
        return ctx.prompter.confirm("Create Local Peering Gateways and reciprocal routes?", default=True)

    def apply_cloud(self, ctx: CommandContext, plan: Dict[str, Any]) -> Dict[str, Any]:
        va = plan["net_a"]["vcn"]
        vb = plan["net_b"]["vcn"]
        with ctx.presenter.status("Creating Local Peering Gateways and linking VCNs..."):
            lpg_a = ctx.client.run_json(
                [
                    "network",
                    "local-peering-gateway",
                    "create",
                    "--compartment-id",
                    va["compartment-id"],
                    "--vcn-id",
                    va["id"],
                    "--display-name",
                    f"lpg-to-{vb.get('display-name', 'peer')}",
                    "--wait-for-state",
                    "AVAILABLE",
                ]
            ).get("data", {})
            lpg_b = ctx.client.run_json(
                [
                    "network",
                    "local-peering-gateway",
                    "create",
                    "--compartment-id",
                    vb["compartment-id"],
                    "--vcn-id",
                    vb["id"],
                    "--display-name",
                    f"lpg-to-{va.get('display-name', 'peer')}",
                    "--wait-for-state",
                    "AVAILABLE",
                ]
            ).get("data", {})
            ctx.client.run_json(
                [
                    "network",
                    "local-peering-gateway",
                    "connect",
                    "--local-peering-gateway-id",
                    lpg_a["id"],
                    "--peer-id",
                    lpg_b["id"],
                ]
            )

            # Append reciprocal private CIDR route rules to each VCN's default route table
            for src_vcn, dst_cidrs, lpg_id, peer_name in (
                (va, plan["cidrs_b"], lpg_a["id"], vb.get("display-name", "peer")),
                (vb, plan["cidrs_a"], lpg_b["id"], va.get("display-name", "peer")),
            ):
                rt_id = src_vcn.get("default-route-table-id")
                if not rt_id:
                    continue
                rt = ctx.client.run_json(["network", "route-table", "get", "--rt-id", rt_id]).get("data", {})
                rules = convert_keys_to_camel(rt.get("route-rules") or [])
                existing_dests = {r.get("destination") for r in rules}
                for dst in dst_cidrs:
                    if dst and dst not in existing_dests:
                        rules.append(
                            {
                                "destination": dst,
                                "destinationType": "CIDR_BLOCK",
                                "networkEntityId": lpg_id,
                                "description": f"Local peering route to {peer_name}",
                            }
                        )
                ctx.client.run_json_with_temp_files(
                    lambda p, rid=rt_id: [
                        "network",
                        "route-table",
                        "update",
                        "--rt-id",
                        rid,
                        "--route-rules",
                        f"file://{p['rules'].as_posix()}",
                        "--force",
                    ],
                    {"rules": rules},
                )
        ctx.presenter.ok(f"Peered '{va.get('display-name')}' <-> '{vb.get('display-name')}' via LPG successfully.")
        ctx.presenter.info(
            "Next step: Reciprocal LPG routes are active, yet OCI security rules remain deny-by-default across VCNs. "
            "Run [U] Update security rules (vcn-secrules) to toggle LPG peer ingress rules."
        )
        return {"lpg_a": lpg_a, "lpg_b": lpg_b}


class LaunchVmCommand(OciCommand):
    """Tier-adaptive 4-VM guided or custom launch with rollback-safe vm-oci-... key sync."""

    name = "vm-create"
    display_title = "Create VM"
    aliases = ("launch-vm",)
    menu_group = "compute"
    crud_code = "C"
    order = 110
    summary = "Step 3: Launch guided 4-VM fleet with auto-named ~/.ssh keys"

    @classmethod
    def add_arguments(cls, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--shape", default=None, help="OCI compute shape name")
        parser.add_argument("--os", dest="os_name", default=None, help="Operating system filter")
        parser.add_argument("--os-version", default=None, help="Operating system version filter")
        parser.add_argument("--image-id", default=None, help="Explicit OCI Image OCID")
        parser.add_argument("--name", default=None, help="Instance display name")
        parser.add_argument("--subnet-id", default=None, help="Target Subnet OCID")
        parser.add_argument("--ad", default=None, help="Restrict launch to one Availability Domain")
        parser.add_argument("--fault-domain", default=None, help="Explicit Fault Domain (example: FAULT-DOMAIN-1)")
        parser.add_argument(
            "--ad-order",
            choices=["auto", "first", "last"],
            default="auto",
            help="AD/FD policy: auto (anchor all VMs to E2-eligible AD with Prod FD-1 / Non-Prod FD-3), first, or last",
        )
        parser.add_argument("--ssh-pub-key", default=None, help="Path to existing SSH public key (.pub)")
        parser.add_argument("--secondary-ssh-pub-key", default=None, help="Optional backup .pub key appended at launch")
        parser.add_argument("--boot-gb", type=int, default=None, help="Boot volume GB (47 default or >= 50 custom)")
        parser.add_argument("--ocpus", type=float, default=None, help="OCPUs for flexible shapes")
        parser.add_argument("--memory-gb", type=float, default=None, help="RAM GB for flexible shapes")
        parser.add_argument("--pv-encryption", action=argparse.BooleanOptionalAction, default=True, help="In-transit PV encryption")
        parser.add_argument("--compartment-id", default=None, help="Target compartment OCID")
        parser.add_argument("--retry-capacity", action="store_true", help="Retry across ADs on transient capacity errors")
        parser.add_argument("--interval", type=int, default=60, help="Seconds between transient capacity retry cycles")
        parser.add_argument("--dry-run", action="store_true", help="Preview launch plan without provisioning")
        parser.add_argument("--yes", action="store_true", help="Skip confirmation prompt")

    def _find_matching_image(
        self,
        images: Sequence[Dict[str, Any]],
        *,
        os_family: str,
        preferred_versions: Sequence[str],
        variant: str,
    ) -> Optional[Dict[str, Any]]:
        deduped = AlwaysFreePolicyEngine.dedupe_images_by_variant(images)
        for ver in preferred_versions:
            for img in deduped:
                if (
                    os_family.lower() in str(img.get("operating-system") or "").lower()
                    and str(img.get("operating-system-version") or "").startswith(ver)
                    and img.get("_variant", "").lower() == variant.lower()
                ):
                    return img
        for img in deduped:
            if os_family.lower() in str(img.get("operating-system") or "").lower():
                return img
        return deduped[0] if deduped else None

    def resolve_inputs(self, ctx: CommandContext) -> VmLaunchPlan:
        with ctx.presenter.status("Fetching tenancy quotas, VCNs, and shape catalog..."):
            audit, was_cached = _get_session_audit(ctx.client, months=1)
        snapshot = ctx.policy.build_quota_snapshot(audit)
        vcns: List[VcnSummary] = audit.get("vcn_summaries", [])
        vcn_statuses = ctx.policy.compute_vcn_slot_statuses(vcns)
        vm_statuses = ctx.policy.compute_vm_slot_statuses(audit.get("instances", ()))
        ads: List[str] = audit.get("availability_domains", [])
        qb_data = audit.get("quota_billing", {})
        shapes_catalog: Dict[str, Dict[str, Any]] = qb_data.get("shapes", {})
        compute_limit_index: Dict[str, List[Dict[str, Any]]] = qb_data.get("compute_limit_index", {})
        networks = audit.get("networks", [])

        def _plan_ad_candidates(
            *,
            shape_name: str,
            shape_meta: Dict[str, Any],
            vcn_name: str,
            display_name: str,
            os_family: str,
            compartment_id: str,
        ) -> Tuple[str, Tuple[str, ...], Tuple[str, ...], str, Optional[str], bool]:
            explicit_ad = getattr(ctx.args, "ad", None)
            explicit_fd = getattr(ctx.args, "fault_domain", None)
            order_mode = getattr(ctx.args, "ad_order", "auto") or "auto"
            anchor_ad: Optional[str] = None
            if order_mode == "first":
                prefer_last = False
                order_lbl = "first -> last"
            elif order_mode == "last":
                prefer_last = True
                order_lbl = "last -> first"
            else:
                prefer_last = ctx.policy.is_nonprod_placement(
                    vcn_name=vcn_name, display_name=display_name, os_family=os_family
                )
                anchor_ad = ctx.policy.resolve_fleet_anchor_ad(ads, shapes_catalog, compute_limit_index)
                env_fd_lbl = "Non-Prod FD-3" if prefer_last else "Prod FD-1"
                order_lbl = (
                    f"E2-anchored fleet AD ({env_fd_lbl})"
                    if anchor_ad
                    else ("Non-Prod (last -> first)" if prefer_last else "Prod (first -> last)")
                )
            eligible, skipped = ctx.policy.resolve_ordered_candidate_ads(
                shape_name,
                shape_meta,
                ads,
                compute_limit_index,
                prefer_last=prefer_last,
                anchor_ad=anchor_ad,
                explicit_ad=explicit_ad,
            )
            if not eligible:
                raise OciPermanentApiError(
                    [],
                    1,
                    f"No Availability Domain has non-zero OCI limit for shape '{shape_name}' in this region.",
                )
            primary_ad = eligible[0]
            fds = ctx.client.list_fault_domains(compartment_id, primary_ad)
            chosen_fd = ctx.policy.select_fault_domain(fds, prefer_last=prefer_last, explicit_fd=explicit_fd)
            return (
                primary_ad,
                tuple(eligible),
                tuple(skipped),
                ("explicit --ad" if explicit_ad else order_lbl),
                chosen_fd,
                bool(explicit_fd),
            )

        # Determine recommended first open slot for banner framing
        open_slots = [(slot, inst) for slot, inst in vm_statuses if inst is None]
        rec_slot = open_slots[0][0] if open_slots else None
        arm_c, arm_m = ctx.policy.recommended_arm_sizing(snapshot)
        if rec_slot:
            is_arm = ".a1." in rec_slot.shape.lower()
            tag_text, tag_style, tag_detail = ctx.policy.evaluate_quota_tag(
                snapshot,
                add_amd_micro=0 if is_arm else 1,
                add_arm_ocpus=arm_c if is_arm else 0.0,
                add_arm_ram=arm_m if is_arm else 0.0,
                add_storage_gb=rec_slot.default_boot_gb,
            )
        else:
            tag_text, tag_style, tag_detail = ctx.policy.evaluate_quota_tag(snapshot)

        ctx.presenter.render_always_free_dashboard(
            audit,
            tag_text=tag_text,
            tag_style=tag_style,
            tag_detail=tag_detail,
            show_parity_notice=True,
            is_cached=was_cached,
        )

        # Build subnet lookup across all active compartments
        subnet_records: List[Dict[str, Any]] = []
        for net in networks:
            vcn = net["vcn"]
            nsgs = net.get("nsgs", [])
            ssh_nsg_ids = tuple(n["id"] for n in nsgs if (n.get("display-name") or "").lower() == "nsg-ssh-admin")
            for s_item in net["subnets"]:
                sub = s_item["subnet"]
                subnet_records.append(
                    {
                        "subnet": sub,
                        "vcn": vcn,
                        "ssh_nsg_ids": ssh_nsg_ids,
                    }
                )

        # Headless fast path when core args are explicitly supplied
        if getattr(ctx.args, "shape", None) and getattr(ctx.args, "subnet_id", None):
            shape_name = str(ctx.args.shape)
            shape_meta = shapes_catalog.get(shape_name) or {"shape": shape_name, "is-flexible": "Flex" in shape_name}
            sub_match = next((r for r in subnet_records if r["subnet"]["id"] == ctx.args.subnet_id), None)
            if not sub_match:
                raise OciPermanentApiError([], 1, f"Subnet OCID not found: {ctx.args.subnet_id}")
            comp_id = getattr(ctx.args, "compartment_id", None) or sub_match["vcn"]["compartment-id"]
            img_id = getattr(ctx.args, "image_id", None)
            img_name = "Custom Image"
            os_fam = getattr(ctx.args, "os_name", None) or "Oracle Linux"
            if not img_id:
                imgs = ctx.client.list_images_for_shape(
                    comp_id,
                    shape_name,
                    operating_system=getattr(ctx.args, "os_name", None),
                    operating_system_version=getattr(ctx.args, "os_version", None),
                )
                if not imgs:
                    raise OciPermanentApiError([], 1, f"No compatible images found for {shape_name}.")
                img_id = imgs[0]["id"]
                img_name = imgs[0].get("display-name", img_id)
                os_fam = imgs[0].get("operating-system", os_fam)
            vm_disp = getattr(ctx.args, "name", None) or f"vm-{shape_name.split('.')[-1].lower()}"
            vcn_disp = sub_match["vcn"].get("display-name", "")
            primary_ad, cand_ads, skipped_ads, order_lbl, chosen_fd, fd_explicit = _plan_ad_candidates(
                shape_name=shape_name,
                shape_meta=shape_meta,
                vcn_name=vcn_disp,
                display_name=vm_disp,
                os_family=os_fam,
                compartment_id=comp_id,
            )
            pub_arg = Path(ctx.args.ssh_pub_key).expanduser() if getattr(ctx.args, "ssh_pub_key", None) else None
            sec_arg = (
                Path(ctx.args.secondary_ssh_pub_key).expanduser()
                if getattr(ctx.args, "secondary_ssh_pub_key", None)
                else None
            )
            return VmLaunchPlan(
                display_name=vm_disp,
                compartment_id=comp_id,
                availability_domain=primary_ad,
                subnet_id=sub_match["subnet"]["id"],
                vcn_name=vcn_disp,
                shape=shape_name,
                shape_meta=shape_meta,
                ocpus=getattr(ctx.args, "ocpus", None),
                memory_gb=getattr(ctx.args, "memory_gb", None),
                boot_gb=getattr(ctx.args, "boot_gb", None),
                image_id=img_id,
                image_name=img_name,
                os_family=os_fam,
                ssh_user=ctx.store.infer_ssh_user(os_fam),
                ssh_pub_key=pub_arg,
                generate_new_key=pub_arg is None,
                secondary_pub_key=sec_arg,
                pv_encryption=bool(getattr(ctx.args, "pv_encryption", True)),
                assign_public_ip=not bool(sub_match["subnet"].get("prohibit-public-ip-on-vnic")),
                nsg_ids=sub_match["ssh_nsg_ids"],
                retry_capacity=bool(getattr(ctx.args, "retry_capacity", False)),
                retry_interval=max(10, int(getattr(ctx.args, "interval", 60) or 60)),
                candidate_ads=cand_ads,
                skipped_zero_ads=skipped_ads,
                ad_order_label=order_lbl,
                fault_domain=chosen_fd,
                fault_domain_explicit=fd_explicit,
            )

        # Interactive guided launch picker
        mode_opts: List[Tuple[str, Optional[VmSlotSpec]]] = []
        for slot, existing in vm_statuses:
            if existing is None:
                is_arm = ".a1." in slot.shape.lower()
                s_tag, _, _ = ctx.policy.evaluate_quota_tag(
                    snapshot,
                    add_amd_micro=0 if is_arm else 1,
                    add_arm_ocpus=arm_c if is_arm else 0.0,
                    add_arm_ram=arm_m if is_arm else 0.0,
                    add_storage_gb=slot.default_boot_gb,
                )
                mode_opts.append(
                    (
                        f"[RECOMMENDED] Slot {slot.slot_index}: {slot.display_name} "
                        f"({slot.vcn_name} | {slot.shape} + {slot.os_family} {slot.image_variant}) {s_tag}",
                        slot,
                    )
                )
        mode_opts.append(("Custom Allocation (choose any shape, OS image, OCPU/RAM, boot GB, VCN/subnet, and name)", None))

        chosen_slot = ctx.prompter.select_one(
            "Select launch mode (Enter accepts recommended default):",
            mode_opts,
            default_index=0,
            field_hint="--shape and --subnet-id",
        )

        sec_pub_path: Optional[Path] = (
            Path(ctx.args.secondary_ssh_pub_key).expanduser()
            if getattr(ctx.args, "secondary_ssh_pub_key", None)
            else None
        )

        if chosen_slot is not None:
            # Inline VCN prerequisite gate when target VCN does not exist yet
            target_sub = next(
                (r for r in subnet_records if r["vcn"].get("display-name", "").lower() == chosen_slot.vcn_name.lower()),
                None,
            )
            if target_sub is None:
                ctx.presenter.warn(
                    f"Target VCN '{chosen_slot.vcn_name}' does not exist yet (network creation is required before VM launch)."
                )
                if not getattr(ctx.args, "dry_run", False):
                    if not ctx.prompter.confirm(f"Run [C] vcn-create for '{chosen_slot.vcn_name}' inline now?", default=True):
                        raise UserCancelled("Target VCN required before launching VM.")
                    vcn_slot = next(s for s in ctx.policy.VCN_SLOTS if s.vcn_name == chosen_slot.vcn_name)
                    inline_args = argparse.Namespace(
                        name=vcn_slot.vcn_name,
                        cidr=vcn_slot.cidr,
                        subnet_cidr=vcn_slot.subnet_cidr,
                        dns_label=vcn_slot.dns_label,
                        compartment_id=None,
                        compartment_name=vcn_slot.compartment_name,
                        ssh_cidr=None,
                        private_subnet=False,
                        use_root=False,
                        dry_run=False,
                        yes=True,
                    )
                    vcn_ctx = CommandContext(
                        client=ctx.client,
                        store=ctx.store,
                        policy=ctx.policy,
                        prompter=ctx.prompter,
                        presenter=ctx.presenter,
                        args=inline_args,
                    )
                    created = CreateVcnCommand().apply_cloud(vcn_ctx, CreateVcnCommand().resolve_inputs(vcn_ctx))
                    target_sub = {
                        "subnet": created["subnet"],
                        "vcn": created["vcn"],
                        "ssh_nsg_ids": (created["nsg"]["id"],),
                    }
                else:
                    # Dry-run placeholder when target VCN is not yet provisioned
                    target_sub = {
                        "subnet": {"id": f"<will-create:{chosen_slot.subnet_name}>", "prohibit-public-ip-on-vnic": False},
                        "vcn": {"display-name": chosen_slot.vcn_name, "compartment-id": ctx.client.tenancy_ocid},
                        "ssh_nsg_ids": (),
                    }

            comp_id = target_sub["vcn"]["compartment-id"]
            shape_meta = shapes_catalog.get(chosen_slot.shape) or {
                "shape": chosen_slot.shape,
                "is-flexible": "Flex" in chosen_slot.shape,
            }
            with ctx.presenter.status(f"Discovering live {chosen_slot.os_family} {chosen_slot.image_variant} image..."):
                imgs = ctx.client.list_images_for_shape(
                    ctx.client.tenancy_ocid,
                    chosen_slot.shape,
                    operating_system=chosen_slot.os_family,
                )
            matched_img = self._find_matching_image(
                imgs,
                os_family=chosen_slot.os_family,
                preferred_versions=chosen_slot.preferred_versions,
                variant=chosen_slot.image_variant,
            )
            if not matched_img:
                raise OciPermanentApiError([], 1, f"No compatible live OCI image found for {chosen_slot.shape}.")

            is_flex = bool(shape_meta.get("is-flexible"))
            ocpus = arm_c if is_flex else None
            mem_gb = arm_m if is_flex else None
            vcn_disp = target_sub["vcn"].get("display-name", chosen_slot.vcn_name)
            primary_ad, cand_ads, skipped_ads, order_lbl, chosen_fd, fd_explicit = _plan_ad_candidates(
                shape_name=chosen_slot.shape,
                shape_meta=shape_meta,
                vcn_name=vcn_disp,
                display_name=chosen_slot.display_name,
                os_family=chosen_slot.os_family,
                compartment_id=comp_id,
            )
            return VmLaunchPlan(
                display_name=chosen_slot.display_name,
                compartment_id=comp_id,
                availability_domain=primary_ad,
                subnet_id=target_sub["subnet"]["id"],
                vcn_name=vcn_disp,
                shape=chosen_slot.shape,
                shape_meta=shape_meta,
                ocpus=ocpus,
                memory_gb=mem_gb,
                boot_gb=None,  # Uses default 47 GB image floor per Option C1
                image_id=matched_img["id"],
                image_name=matched_img.get("display-name", matched_img["id"]),
                os_family=chosen_slot.os_family,
                ssh_user=chosen_slot.ssh_user,
                ssh_pub_key=None,
                generate_new_key=True,
                secondary_pub_key=sec_pub_path,
                pv_encryption=True,
                assign_public_ip=not bool(target_sub["subnet"].get("prohibit-public-ip-on-vnic")),
                nsg_ids=target_sub["ssh_nsg_ids"],
                retry_capacity=bool(getattr(ctx.args, "retry_capacity", False)),
                retry_interval=max(10, int(getattr(ctx.args, "interval", 60) or 60)),
                candidate_ads=cand_ads,
                skipped_zero_ads=skipped_ads,
                ad_order_label=order_lbl,
                fault_domain=chosen_fd,
                fault_domain_explicit=fd_explicit,
            )

        # Custom interactive allocation wizard (full user freedom with live validation)
        if not subnet_records:
            raise OciPermanentApiError([], 1, "No subnets found. Run [C] vcn-create first.")
        sub_opts = [
            (
                f"{r['vcn'].get('display-name')} / {r['subnet'].get('display-name')} "
                f"({r['subnet'].get('cidr-block')})",
                r,
            )
            for r in subnet_records
        ]
        chosen_sub = ctx.prompter.select_one("Select target VCN / Subnet:", sub_opts, field_hint="--subnet-id")

        # Sort Always Free shapes first
        shape_items = sorted(
            shapes_catalog.values(),
            key=lambda s: (
                0 if s.get("billing-type") == "ALWAYS_FREE" else (1 if s.get("billing-type") == "LIMITED_FREE" else 2),
                str(s.get("shape", "")),
            ),
        )
        shape_opts = [
            (f"{s['shape']} [{s.get('billing-type', 'PAID')}] ({'Flex' if s.get('is-flexible') else 'Fixed'})", s)
            for s in shape_items
        ]
        chosen_shape = ctx.prompter.select_one("Select compute shape:", shape_opts, field_hint="--shape")
        shape_name = chosen_shape["shape"]

        with ctx.presenter.status(f"Loading compatible OS images for {shape_name} (including Minimal variants)..."):
            raw_imgs = ctx.client.list_images_for_shape(ctx.client.tenancy_ocid, shape_name)
        deduped_imgs = ctx.policy.dedupe_images_by_variant(raw_imgs)
        img_opts = [
            (
                f"{im.get('operating-system')} {im.get('operating-system-version')} "
                f"[{im.get('_variant')}] - {im.get('display-name')}",
                im,
            )
            for im in deduped_imgs
        ]
        chosen_img = ctx.prompter.select_one("Select OS image:", img_opts, field_hint="--image-id")

        ocpus_val: Optional[float] = None
        mem_val: Optional[float] = None
        if chosen_shape.get("is-flexible"):
            strat = FlexibleShapeLaunchStrategy(chosen_shape)
            ocpus_str = ctx.prompter.text_validated(
                "OCPUs:",
                lambda v: ctx.policy.validate_positive_float(v, min_val=1.0, max_val=128.0),
                default=f"{strat.default_ocpus():g}",
            )
            ocpus_val = float(ocpus_str)
            mem_str = ctx.prompter.text_validated(
                "Memory (GB):",
                lambda v: ctx.policy.validate_positive_float(v, min_val=1.0, max_val=1024.0),
                default=f"{strat.default_memory_gb(ocpus_val):g}",
            )
            mem_val = float(mem_str)

        boot_str = ctx.prompter.text_validated(
            "Boot volume GB (Enter/47 for default floor, or >= 50 custom):",
            ctx.policy.validate_boot_gb,
            default="47",
        )
        boot_gb = None if (not boot_str or int(boot_str) == 47) else int(boot_str)
        vm_name = ctx.prompter.text_validated(
            "Instance display name:",
            lambda s: True if s.strip() else "Display name required.",
            default=f"vm-{ctx.store.infer_arch_token(shape_name, chosen_shape)}-{ctx.store.infer_shape_token(shape_name)}",
        )
        os_fam = str(chosen_img.get("operating-system") or "Oracle Linux")

        # Offer generate new vm-oci-... key or reuse existing .pub key
        existing_pubs = [pub for _, pub in ctx.store.discover_ssh_key_pairs() if pub and pub.is_file()]
        key_opts: List[Tuple[str, Optional[Path]]] = [("Generate fresh vm-oci-... 4096-bit RSA keypair (Recommended)", None)]
        for p in existing_pubs:
            key_opts.append((f"Reuse existing public key: {p.name}", p))
        chosen_pub = ctx.prompter.select_one("Select SSH public key:", key_opts, default_index=0)

        vcn_disp = chosen_sub["vcn"].get("display-name", "")
        primary_ad, cand_ads, skipped_ads, order_lbl, chosen_fd, fd_explicit = _plan_ad_candidates(
            shape_name=shape_name,
            shape_meta=chosen_shape,
            vcn_name=vcn_disp,
            display_name=vm_name,
            os_family=os_fam,
            compartment_id=chosen_sub["vcn"]["compartment-id"],
        )
        return VmLaunchPlan(
            display_name=vm_name,
            compartment_id=chosen_sub["vcn"]["compartment-id"],
            availability_domain=primary_ad,
            subnet_id=chosen_sub["subnet"]["id"],
            vcn_name=vcn_disp,
            shape=shape_name,
            shape_meta=chosen_shape,
            ocpus=ocpus_val,
            memory_gb=mem_val,
            boot_gb=boot_gb,
            image_id=chosen_img["id"],
            image_name=chosen_img.get("display-name", chosen_img["id"]),
            os_family=os_fam,
            ssh_user=ctx.store.infer_ssh_user(os_fam),
            ssh_pub_key=chosen_pub,
            generate_new_key=chosen_pub is None,
            secondary_pub_key=sec_pub_path,
            pv_encryption=bool(getattr(ctx.args, "pv_encryption", True)),
            assign_public_ip=not bool(chosen_sub["subnet"].get("prohibit-public-ip-on-vnic")),
            nsg_ids=chosen_sub["ssh_nsg_ids"],
            retry_capacity=bool(getattr(ctx.args, "retry_capacity", False)),
            retry_interval=max(10, int(getattr(ctx.args, "interval", 60) or 60)),
            candidate_ads=cand_ads,
            skipped_zero_ads=skipped_ads,
            ad_order_label=order_lbl,
            fault_domain=chosen_fd,
            fault_domain_explicit=fd_explicit,
        )

    def frame_quota(self, ctx: CommandContext, plan: VmLaunchPlan) -> None:
        key_stem = ctx.store.format_vm_key_stem(
            shape_name=plan.shape,
            os_family=plan.os_family,
            public_ip="<public-ip>" if plan.assign_public_ip else None,
            shape_meta=plan.shape_meta,
        )
        cands = plan.candidate_ads or (plan.availability_domain,)
        elig_short = " -> ".join(ctx.policy.format_ad_short(a) for a in cands)
        order_suffix = f" | Policy: {plan.ad_order_label}" if plan.ad_order_label else ""
        if len(cands) == 1 and plan.skipped_zero_ads:
            ad_line = f"{ctx.policy.format_ad_short(plan.availability_domain)} (Only AD with OCI quota > 0{order_suffix})"
        else:
            ad_line = f"{ctx.policy.format_ad_short(plan.availability_domain)} (Order: {elig_short}{order_suffix})"
        fd_line = (
            f"{ctx.policy.format_fd_short(plan.fault_domain)} ({plan.fault_domain}"
            f"{'' if plan.fault_domain_explicit else ', auto-fallback on per-FD capacity'})"
            if plan.fault_domain
            else "OCI Auto-Select"
        )
        skipped_line = ""
        if plan.skipped_zero_ads:
            sk = ", ".join(ctx.policy.format_ad_short(a) for a in plan.skipped_zero_ads)
            skipped_line = f"\nSkipped ADs  : {sk} (OCI tenancy limit = 0 for {plan.shape})"
        summary = (
            f"Display Name : {plan.display_name}\n"
            f"VCN / Subnet : {plan.vcn_name} ({plan.subnet_id})\n"
            f"Avail. Domain: {ad_line}\n"
            f"Fault Domain : {fd_line}{skipped_line}\n"
            f"Shape        : {plan.shape}"
            + (f" ({plan.ocpus:g} OCPU / {plan.memory_gb:g} GB)" if plan.ocpus else "")
            + f"\nOS Image     : {plan.image_name}\n"
            f"Boot Volume  : {plan.boot_gb or 47} GB\n"
            f"SSH Key Sync : {'Auto-generate ~/.ssh/' + key_stem + '.key/.pub' if plan.generate_new_key else str(plan.ssh_pub_key)}"
        )
        ctx.presenter.out.print(Panel(summary, title="Planned VM Launch Summary", border_style="cyan"))

    def confirm_or_dry_run(self, ctx: CommandContext, plan: VmLaunchPlan) -> bool:
        if getattr(ctx.args, "dry_run", False):
            ctx.presenter.info("[DRY-RUN] Preview complete. Zero keys generated and zero VMs launched.")
            return False
        if getattr(ctx.args, "yes", False):
            return True
        return ctx.prompter.confirm(f"Launch VM '{plan.display_name}' now?", default=True)

    def apply_cloud(self, ctx: CommandContext, plan: VmLaunchPlan) -> Dict[str, Any]:
        # Rollback-safe key generation: create temp keypair ONLY AFTER confirmation
        temp_priv: Optional[Path] = None
        temp_pub: Optional[Path] = None
        strategy = create_shape_strategy(plan.shape_meta)
        ads_to_try = list(plan.candidate_ads) if plan.candidate_ads else [plan.availability_domain]

        try:
            if plan.generate_new_key:
                temp_priv, temp_pub = ctx.store.generate_temp_ssh_keypair(comment=plan.display_name)
                active_pub = temp_pub
            else:
                assert plan.ssh_pub_key is not None
                active_pub = plan.ssh_pub_key

            with tempfile.TemporaryDirectory(prefix="oci_launch_cfg_") as tmp_dir:
                tmp_path = Path(tmp_dir)
                auth_keys_file = ctx.store.write_combined_authorized_keys(active_pub, plan.secondary_pub_key, tmp_path)
                shape_cfg_file = tmp_path / "shape_config.json"
                nsg_file = tmp_path / "nsg_ids.json" if plan.nsg_ids else None
                if nsg_file is not None:
                    nsg_file.write_text(json.dumps(list(plan.nsg_ids)), encoding="utf-8")

                launched: Optional[Dict[str, Any]] = None
                attempt = 0
                while launched is None:
                    attempt += 1
                    last_err: Optional[Exception] = None
                    saw_transient = False
                    for idx, ad in enumerate(ads_to_try):
                        has_next_ad = idx < len(ads_to_try) - 1
                        fd_candidates: List[Optional[str]] = (
                            [plan.fault_domain]
                            if (plan.fault_domain and plan.fault_domain_explicit)
                            else ([plan.fault_domain, None] if plan.fault_domain else [None])
                        )
                        ad_done = False
                        for fd_idx, fd_try in enumerate(fd_candidates):
                            has_fd_fallback = fd_idx < len(fd_candidates) - 1
                            args, payload = strategy.build_launch_args(
                                compartment_id=plan.compartment_id,
                                availability_domain=ad,
                                display_name=plan.display_name,
                                subnet_id=plan.subnet_id,
                                pv_encryption=plan.pv_encryption,
                                assign_public_ip=plan.assign_public_ip,
                                image_id=plan.image_id,
                                ssh_pub_key_path=auth_keys_file,
                                boot_gb=plan.boot_gb,
                                ocpus=plan.ocpus,
                                memory_gb=plan.memory_gb,
                                shape_config_file=shape_cfg_file if payload_needed(plan.shape_meta) else None,
                                nsg_ids_file=nsg_file,
                                fault_domain=fd_try,
                            )
                            if payload is not None:
                                shape_cfg_file.write_text(json.dumps(payload), encoding="utf-8")
                            if plan.wait_running:
                                args.extend(["--wait-for-state", "RUNNING"])
                            fd_tag = f" / {ctx.policy.format_fd_short(fd_try)}" if fd_try else ""
                            try:
                                with ctx.presenter.status(
                                    f"Launching '{plan.display_name}' in {ctx.policy.format_ad_short(ad)}{fd_tag} "
                                    f"(attempt {attempt})..."
                                ):
                                    launched = ctx.client.run_json(args, timeout=420).get("data", {})
                                ad_done = True
                                break
                            except OciTransientCapacityError as exc:
                                saw_transient = True
                                last_err = exc
                                ctx.presenter.warn(
                                    f"Transient capacity error in {ctx.policy.format_ad_short(ad)}{fd_tag}: {exc}"
                                )
                                if has_fd_fallback:
                                    ctx.presenter.info("Retrying same AD with OCI automatic Fault Domain placement...")
                                    continue
                                if has_next_ad:
                                    ctx.presenter.info("Trying next eligible Availability Domain...")
                                    break
                                if not plan.retry_capacity:
                                    raise
                            except OciPermanentApiError as exc:
                                if "limitexceeded" in str(exc).lower() and has_next_ad:
                                    last_err = exc
                                    ctx.presenter.warn(
                                        f"AD-scoped LimitExceeded in {ctx.policy.format_ad_short(ad)} - "
                                        "trying next eligible Availability Domain..."
                                    )
                                    break
                                # Stop immediately on permanent OCI errors (never sleep-retry)
                                raise
                        if ad_done:
                            break
                    if launched is None:
                        if not saw_transient or not plan.retry_capacity:
                            assert last_err is not None
                            raise last_err
                        ctx.presenter.warn(f"All eligible ADs out of capacity - sleeping {plan.retry_interval}s before retry...")
                        time.sleep(plan.retry_interval)

            vnics = _safe_call(
                lambda: ctx.client.run_json(["compute", "instance", "list-vnics", "--instance-id", launched["id"]]).get(
                    "data", []
                ),
                default=[],
            )
            pub_ip = next((v.get("public-ip") for v in vnics if v.get("public-ip")), None)
            priv_ip = next((v.get("private-ip") for v in vnics if v.get("private-ip")), None)
            return {
                "instance": launched,
                "public_ip": pub_ip,
                "private_ip": priv_ip,
                "temp_priv": temp_priv,
                "temp_pub": temp_pub,
            }
        except Exception:
            ctx.store.cleanup_temp_keypair(temp_priv)
            raise

    def sync_local(self, ctx: CommandContext, plan: VmLaunchPlan, result: Dict[str, Any]) -> None:
        inst = result["instance"]
        pub_ip = result.get("public_ip")
        priv_ip = result.get("private_ip")
        ctx.presenter.ok(
            f"Launched '{inst.get('display-name')}' [{inst.get('lifecycle-state')}] "
            f"(Public IP: {pub_ip or 'private-only'} | Private IP: {priv_ip or '-'})"
        )
        if result.get("temp_priv") and result.get("temp_pub"):
            stem = ctx.store.format_vm_key_stem(
                shape_name=plan.shape,
                os_family=plan.os_family,
                public_ip=pub_ip,
                shape_meta=plan.shape_meta,
            )
            dest_priv, dest_pub = ctx.store.finalize_vm_keypair(result["temp_priv"], result["temp_pub"], stem=stem)
            ctx.presenter.ok(f"Synced SSH keypair to {dest_priv} and {dest_pub}")


def payload_needed(shape_meta: Dict[str, Any]) -> bool:
    """Return True when shape metadata indicates flexible OCPU/RAM payload is required."""
    return bool(shape_meta.get("is-flexible"))


class VmConsoleCommand(OciCommand):
    """List, create, or delete emergency out-of-band OCI Serial Console connections."""

    name = "vm-console"
    display_title = "Manage VM serial console"
    aliases = ("console",)
    menu_group = "compute"
    crud_code = "C"
    order = 140
    summary = "List, create, or delete emergency out-of-band serial consoles"

    @classmethod
    def add_arguments(cls, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--instance-id", default=None, help="Target instance OCID")
        parser.add_argument("--ssh-pub-key", default=None, help="Path to SSH public key (.pub)")
        parser.add_argument("--list-only", action="store_true", help="Only list existing console connections")
        parser.add_argument("--delete-id", default=None, help="Delete an existing console connection OCID")
        parser.add_argument("--yes", action="store_true", help="Skip confirmation prompt")

    def resolve_inputs(self, ctx: CommandContext) -> Dict[str, Any]:
        del_id = getattr(ctx.args, "delete_id", None)
        if del_id:
            return {"mode": "delete", "delete_id": del_id}
        inst = _select_instance(ctx, "Select instance for Serial Console:")
        conns = _safe_call(
            lambda: ctx.client.run_json(
                [
                    "compute",
                    "instance-console-connection",
                    "list",
                    "--compartment-id",
                    inst.compartment_id,
                    "--instance-id",
                    inst.id,
                ]
            ).get("data", []),
            default=[],
        )
        active_conns = [c for c in conns if c.get("lifecycle-state") not in ("DELETED", "DELETING")]
        if getattr(ctx.args, "list_only", False):
            return {"mode": "list", "instance": inst, "connections": active_conns}

        if active_conns and ctx.prompter.is_interactive and not getattr(ctx.args, "ssh_pub_key", None):
            tbl = Table(title=f"Existing Serial Console Connections ({inst.display_name})", box=box.SIMPLE_HEAD)
            tbl.add_column("State", no_wrap=True)
            tbl.add_column("Connection OCID", overflow="fold")
            tbl.add_column("SSH Connection String", overflow="fold")
            for c in active_conns:
                tbl.add_row(c.get("lifecycle-state", "-"), c["id"], c.get("connection-string", "-"))
            ctx.presenter.out.print(tbl)
            mode = ctx.prompter.select_one(
                "Choose Serial Console action:",
                [
                    ("Create a new Serial Console connection", "create"),
                    ("Delete an existing Serial Console connection", "delete_pick"),
                    ("Done (inspect only)", "list"),
                ],
                default_index=0,
            )
            if mode == "list":
                return {"mode": "list", "instance": inst, "connections": active_conns}
            if mode == "delete_pick":
                target_conn = ctx.prompter.select_one(
                    "Select console connection to delete:",
                    [(f"{c.get('lifecycle-state')} | {c['id']}", c["id"]) for c in active_conns],
                )
                return {"mode": "delete", "delete_id": target_conn}

        pub_arg = getattr(ctx.args, "ssh_pub_key", None)
        if pub_arg:
            pub_path = Path(pub_arg).expanduser()
        else:
            pubs = [pub for _, pub in ctx.store.discover_ssh_key_pairs() if pub and pub.is_file()]
            if not pubs:
                raise OciConfigError([], 1, "No .pub SSH key found in ~/.ssh. Generate or derive one first.")
            pub_path = ctx.prompter.select_one(
                "Select SSH public key (.pub) for Serial Console:",
                [(p.name, p) for p in pubs],
                field_hint="--ssh-pub-key",
            )
        if not pub_path.is_file():
            raise OciConfigError([], 1, f"Public key file not found: {pub_path}")
        return {"mode": "create", "instance": inst, "pub_key": pub_path, "connections": active_conns}

    def confirm_or_dry_run(self, ctx: CommandContext, plan: Dict[str, Any]) -> bool:
        if plan["mode"] == "list" or getattr(ctx.args, "yes", False):
            return True
        if plan["mode"] == "delete":
            return ctx.prompter.confirm(f"Delete console connection {plan['delete_id']}?", default=True)
        return ctx.prompter.confirm(
            f"Create Serial Console connection for '{plan['instance'].display_name}' using {plan['pub_key'].name}?",
            default=True,
        )

    def apply_cloud(self, ctx: CommandContext, plan: Dict[str, Any]) -> int:
        if plan["mode"] == "list":
            if not plan["connections"]:
                ctx.presenter.info("No active Serial Console connections for this instance.")
            elif getattr(ctx.args, "list_only", False) or not ctx.prompter.is_interactive:
                tbl = Table(
                    title=f"Existing Serial Console Connections ({plan['instance'].display_name})",
                    box=box.SIMPLE_HEAD,
                )
                tbl.add_column("State", no_wrap=True)
                tbl.add_column("Connection OCID", overflow="fold")
                tbl.add_column("SSH Connection String", overflow="fold")
                for c in plan["connections"]:
                    tbl.add_row(c.get("lifecycle-state", "-"), c["id"], c.get("connection-string", "-"))
                ctx.presenter.out.print(tbl)
            return 0
        if plan["mode"] == "delete":
            with ctx.presenter.status("Deleting Serial Console connection..."):
                ctx.client.run_json(
                    [
                        "compute",
                        "instance-console-connection",
                        "delete",
                        "--instance-console-connection-id",
                        plan["delete_id"],
                        "--force",
                    ]
                )
            ctx.presenter.ok(f"Deleted Serial Console connection: {plan['delete_id']}")
            return 0

        inst: ComputeInstance = plan["instance"]
        with ctx.presenter.status("Creating OCI Serial Console connection..."):
            data = ctx.client.run_json(
                [
                    "compute",
                    "instance-console-connection",
                    "create",
                    "--instance-id",
                    inst.id,
                    "--ssh-public-key-file",
                    str(plan["pub_key"]),
                    "--wait-for-state",
                    "ACTIVE",
                ],
                timeout=180,
            ).get("data", {})
        ctx.presenter.ok(f"Serial Console ACTIVE: {data.get('id')}")
        if data.get("connection-string"):
            ctx.presenter.out.print(Panel(data["connection-string"], title="Serial Console SSH Command", border_style="green"))
        return 0


# =============================================================================
# [U] UPDATE COMMANDS (Control or Modify Existing Resources)
# =============================================================================


class VmPowerCommand(OciCommand):
    """Control VM lifecycle power state (START, STOP, SOFTSTOP, RESET, SOFTRESET)."""

    name = "vm-power"
    display_title = "Control VM power"
    aliases = ("action",)
    menu_group = "compute"
    crud_code = "U"
    order = 120
    summary = "Start, stop, soft-stop, or reset a compute instance"

    @classmethod
    def add_arguments(cls, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--instance-id", default=None, help="Target instance OCID")
        parser.add_argument("--action", dest="action_name", choices=POWER_ACTIONS, default=None, help="Power action")
        parser.add_argument("--wait", action="store_true", help="Wait for RUNNING/STOPPED lifecycle state")
        parser.add_argument("--yes", action="store_true", help="Skip confirmation prompt")

    def resolve_inputs(self, ctx: CommandContext) -> Dict[str, Any]:
        inst = _select_instance(ctx, "Select VM for power action:")
        action = getattr(ctx.args, "action_name", None)
        if not action:
            action = ctx.prompter.select_one(
                f"Select power action for '{inst.display_name}' (currently {inst.state}):",
                [(a, a) for a in POWER_ACTIONS],
                field_hint="--action",
            )
        return {"instance": inst, "action": action, "wait": bool(getattr(ctx.args, "wait", False))}

    def confirm_or_dry_run(self, ctx: CommandContext, plan: Dict[str, Any]) -> bool:
        if getattr(ctx.args, "yes", False):
            return True
        return ctx.prompter.confirm(f"Send {plan['action']} to '{plan['instance'].display_name}'?", default=True)

    def apply_cloud(self, ctx: CommandContext, plan: Dict[str, Any]) -> int:
        inst: ComputeInstance = plan["instance"]
        args = ["compute", "instance", "action", "--instance-id", inst.id, "--action", plan["action"]]
        if plan["wait"]:
            wait_state = "STOPPED" if "STOP" in plan["action"] else "RUNNING"
            args.extend(["--wait-for-state", wait_state])
        with ctx.presenter.status(f"Executing {plan['action']} on {inst.display_name}..."):
            data = ctx.client.run_json(args, timeout=300).get("data", {})
        ctx.presenter.ok(f"{inst.display_name}: {plan['action']} accepted (state: {data.get('lifecycle-state', '-')}).")
        return 0


def _build_rule_toggle_choices(
    target_label: str,
    target_scope: SecurityTargetScope,
    items: Sequence[RuleToggleItem],
) -> List[Any]:
    """Group RuleToggleItem records into Questionary Separators and Choices by scope section."""
    scope_lbl = SECURITY_TARGET_SCOPE_LABELS.get(target_scope, target_scope.value)
    section_headers = {
        "allowed": f"--- Allowed for {target_label} ({scope_lbl}) ---",
        "lpg_peer": "--- Allowed via Local Peering Gateway (LPG Peer CIDRs) ---",
        "misplaced": "--- Misplaced Rules Currently Present (Untoggle to Remove) ---",
        "existing": "--- Existing / Custom Ingress Rules (Untoggle to Remove) ---",
        "locked": "--- OCI Protected Subnet Baseline (Locked) ---",
        "blocked": "--- Other Scopes (Blocked by Policy - Use Matching NSG or Security List) ---",
    }
    choices: List[Any] = []
    for sec in ("allowed", "lpg_peer", "misplaced", "existing", "locked", "blocked"):
        sec_items = [it for it in items if it.section == sec]
        if not sec_items:
            continue
        choices.append(questionary.Separator(section_headers[sec]))
        for it in sec_items:
            choices.append(
                questionary.Choice(
                    title=it.label,
                    value=it.key,
                    checked=it.initially_checked,
                    disabled=it.disabled_reason,
                )
            )
    return choices


class VcnFirewallCommand(OciCommand):
    """Sync workstation /32 SSH IP, declaratively toggle NSG/SL rules, or create workload NSGs."""

    name = "vcn-secrules"
    display_title = "Update security rules"
    aliases = ("vcn-firewall", "open-port")
    menu_group = "network"
    crud_code = "U"
    order = 60
    summary = "Sync SSH IP, toggle NSG/SL rules, assign VMs, or add NSGs"

    @classmethod
    def add_arguments(cls, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--refresh-my-ip", action="store_true", help="Update nsg-ssh-admin port 22 CIDR to current IP/32")
        parser.add_argument("--nsg-id", default=None, help="Target NSG OCID")
        parser.add_argument("--security-list-id", default=None, help="Target Security List OCID")
        parser.add_argument("--port", type=int, default=None, help="Destination port (1-65535) or ICMP type")
        parser.add_argument("--protocol", choices=["tcp", "udp", "icmp"], default="tcp", help="Protocol (tcp, udp, or icmp)")
        parser.add_argument("--source", default=None, help="Allowed source CIDR block")
        parser.add_argument("--description", default="", help="Rule description")
        parser.add_argument("--dry-run", action="store_true", help="Preview firewall update without modifying cloud rules")
        parser.add_argument("--yes", action="store_true", help="Skip confirmation prompt")

    def resolve_inputs(self, ctx: CommandContext) -> Dict[str, Any]:
        need_ip_probe = bool(
            (getattr(ctx.args, "refresh_my_ip", False) and not getattr(ctx.args, "source", None))
            or ctx.prompter.is_interactive
        )
        with ctx.presenter.status("Discovering Security Lists, NSGs, and workstation IP state..."):
            audit, _ = _get_session_audit(ctx.client, months=1)
            det_ip = ctx.client.detect_workstation_public_ip() if need_ip_probe else None

        all_nsgs: List[Tuple[str, str, Dict[str, Any], List[Dict[str, Any]]]] = []
        all_sls: List[Tuple[str, str, Dict[str, Any], List[Dict[str, Any]]]] = []
        nsg_rules_by_id: Dict[str, List[Dict[str, Any]]] = {}
        nsg_vnics_by_id: Dict[str, List[Dict[str, Any]]] = {}
        nsg_vcn_vnics_by_id: Dict[str, List[Dict[str, Any]]] = {}
        vcn_nsgs_by_nsg_id: Dict[str, List[Dict[str, Any]]] = {}
        sl_ingress_by_id: Dict[str, List[Dict[str, Any]]] = {}
        subnet_sl_ids_by_subnet_id: Dict[str, List[str]] = {}
        subnet_sl_rules_by_subnet_id: Dict[str, List[Dict[str, Any]]] = {}
        sl_vnics_by_sl_id: Dict[str, List[Dict[str, Any]]] = {}
        target_vcn_meta_by_id: Dict[str, Tuple[str, List[Tuple[str, str]]]] = {}
        peered_by_vcn_id: Dict[str, List[Tuple[str, str]]] = {}
        all_vcn_cidrs: List[Tuple[str, str, str]] = []
        networks = list(audit.get("networks", []))
        for net in networks:
            vcn_obj = net["vcn"]
            vid = str(vcn_obj.get("id") or "")
            vname = vcn_obj.get("display-name", "-")
            vcidrs = vcn_obj.get("cidr-blocks") or ([vcn_obj["cidr-block"]] if vcn_obj.get("cidr-block") else [])
            vcidr = str(vcidrs[0]) if vcidrs else "10.0.0.0/16"
            for c_item in vcidrs:
                if c_item:
                    all_vcn_cidrs.append((vid, vname, str(c_item)))
            peered_cidrs = extract_peered_vcn_cidrs(net, networks)
            peered_by_vcn_id[vid] = peered_cidrs
            net_nsg_rules = net.get("nsg_rules") or {}
            net_nsg_vnics = net.get("nsg_vnics") or {}
            net_vnics = list(net.get("vnics") or ())
            net_nsgs = list(net.get("nsgs", []))
            sl_name_to_id: Dict[str, str] = {}
            for sl_item in net.get("security_lists", []):
                sl = sl_item["security_list"]
                sl_id = sl["id"]
                sl_ing = list(sl.get("ingress-security-rules") or ())
                sl_ingress_by_id[sl_id] = sl_ing
                sl_name_to_id[str(sl.get("display-name") or "")] = sl_id
                target_vcn_meta_by_id[sl_id] = (vname, peered_cidrs)
                all_sls.append((vname, vcidr, sl, sl_ing))
            for s_item in net.get("subnets", []):
                sub = s_item.get("subnet") or {}
                sub_id = str(sub.get("id") or "")
                if not sub_id:
                    continue
                s_sl_ids = list(sub.get("security-list-ids") or ())
                if not s_sl_ids and s_item.get("security_list_names"):
                    s_sl_ids = [sl_name_to_id[nm] for nm in s_item["security_list_names"] if nm in sl_name_to_id]
                subnet_sl_ids_by_subnet_id[sub_id] = s_sl_ids
                subnet_sl_rules_by_subnet_id[sub_id] = [r for sid in s_sl_ids for r in sl_ingress_by_id.get(sid, ())]
            for vrec in net_vnics:
                sub_id = str(vrec.get("subnet_id") or "")
                for sid in subnet_sl_ids_by_subnet_id.get(sub_id, ()):
                    sl_vnics_by_sl_id.setdefault(sid, []).append(vrec)
            for nsg in net_nsgs:
                nid = nsg["id"]
                n_rules = list(net_nsg_rules.get(nid, ()))
                nsg_rules_by_id[nid] = n_rules
                nsg_vnics_by_id[nid] = list(net_nsg_vnics.get(nid, ()))
                nsg_vcn_vnics_by_id[nid] = net_vnics
                vcn_nsgs_by_nsg_id[nid] = net_nsgs
                target_vcn_meta_by_id[nid] = (vname, peered_cidrs)
                all_nsgs.append((vname, vcidr, nsg, n_rules))

        ssh_nsgs = [(v, n) for v, _, n, _ in all_nsgs if (n.get("display-name") or "").lower() == "nsg-ssh-admin"]

        if getattr(ctx.args, "refresh_my_ip", False):
            explicit_src = getattr(ctx.args, "source", None)
            if explicit_src:
                src_check = ctx.policy.validate_cidr(explicit_src)
                if src_check is not True:
                    raise OciPermanentApiError([], 1, f"Invalid --source CIDR '{explicit_src}': {src_check}")
                new_cidr = explicit_src
            else:
                if not det_ip:
                    raise OciConfigError([], 1, "Could not auto-detect public IPv4. Provide --source <ip>/32 explicitly.")
                new_cidr = f"{det_ip}/32"
            if not ssh_nsgs:
                raise OciPermanentApiError([], 1, "No 'nsg-ssh-admin' NSG found across compartments.")
            sync = evaluate_workstation_ssh_sync(ssh_nsgs, nsg_rules_by_id, new_cidr)
            if sync["is_synced"]:
                return {
                    "mode": "noop",
                    "message": f"All nsg-ssh-admin NSG(s) ({len(ssh_nsgs)}/{len(ssh_nsgs)}) are already synced to {new_cidr}. No changes needed.",
                }
            target_nsgs = [(v, n) for v, n, _ in sync["drifted_nsgs"]]
            return {"mode": "refresh_ip", "new_cidr": new_cidr, "nsgs": target_nsgs}

        op_mode = "append_rule"
        if not getattr(ctx.args, "security_list_id", None) and not getattr(ctx.args, "nsg_id", None) and ctx.prompter.is_interactive:
            detected_cidr = f"{det_ip}/32" if det_ip else None
            sync = evaluate_workstation_ssh_sync(ssh_nsgs, nsg_rules_by_id, detected_cidr)
            refresh_disabled: Optional[str] = None
            if not sync["has_ssh_nsgs"]:
                refresh_label = "Sync workstation public IP (/32) across nsg-ssh-admin NSGs"
                refresh_disabled = "no nsg-ssh-admin found"
            elif sync["is_synced"]:
                refresh_label = f"Sync workstation public IP ({sync['expected_cidr']}) across nsg-ssh-admin"
                refresh_disabled = f"already synced: {len(ssh_nsgs)}/{len(ssh_nsgs)} NSGs"
            elif sync["expected_cidr"]:
                drifted = sync["drifted_nsgs"]
                old_cidrs = list(dict.fromkeys(c for _, _, clist in drifted for c in clist))
                diff_str = f"{old_cidrs[0]} -> {sync['expected_cidr']}" if len(old_cidrs) == 1 else f"-> {sync['expected_cidr']}"
                scope_cnt = f"{len(drifted)}/{len(ssh_nsgs)}" if len(drifted) != len(ssh_nsgs) else f"{len(drifted)}"
                refresh_label = f"Sync workstation public IP ({diff_str}) across {scope_cnt} nsg-ssh-admin NSG(s)"
            else:
                refresh_label = "Sync workstation public IP (/32) across nsg-ssh-admin (manual CIDR entry)"

            nsg_assign_eval_by_id: Dict[str, Dict[str, Any]] = {}
            for _vname, _vcidr, _nsg, _nrules in all_nsgs:
                _nid = _nsg["id"]
                nsg_assign_eval_by_id[_nid] = evaluate_nsg_assignment_eligibility(
                    _nid,
                    _nsg.get("display-name", _nid),
                    vcn_cidr=_vcidr,
                    vcn_vnics=nsg_vcn_vnics_by_id.get(_nid, ()),
                    subnet_sl_rules_by_subnet=subnet_sl_rules_by_subnet_id,
                    nsg_rules_by_id=nsg_rules_by_id,
                    vcn_nsgs=vcn_nsgs_by_nsg_id.get(_nid, ()),
                    workstation_cidr=detected_cidr,
                )

            if not all_nsgs:
                assign_nsg_disabled: Optional[str] = "no NSGs found"
            elif any(ev["nsg_disabled_reason"] is None for ev in nsg_assign_eval_by_id.values()):
                assign_nsg_disabled = None
            elif all(ev["total_vnics"] == 0 for ev in nsg_assign_eval_by_id.values()):
                assign_nsg_disabled = "no active VMs in VCNs"
            elif all(
                ev["locked_ssh_vms"] and not ev["capped_vms"]
                for ev in nsg_assign_eval_by_id.values()
                if ev["total_vnics"] > 0
            ):
                assign_nsg_disabled = "all NSGs locked: sole SSH/Bastion path"
            else:
                assign_nsg_disabled = "no mutable VM VNICs available"

            rules_target_disabled = "no NSGs or Security Lists found" if (not all_nsgs and not all_sls) else None
            create_nsg_disabled = "no VCNs found" if not networks else None
            op_mode = ctx.prompter.select_one(
                "Select security rule operation:",
                [
                    (refresh_label, "refresh_ip"),
                    ("Manage ingress rules on an NSG or Security List (toggle add / remove)", "toggle_rules"),
                    ("Assign VMs to an existing NSG (toggle attach / detach VNICs)", "assign_nsg"),
                    ("Create workload NSG (nsg-web / nsg-db / nsg-game / nsg-app) and attach to VM(s)", "create_nsg"),
                    ("Add custom ingress rule (any protocol, port, source CIDR, description)", "append_rule"),
                ],
                default_index=0,
                disabled_reasons=[refresh_disabled, rules_target_disabled, assign_nsg_disabled, create_nsg_disabled, rules_target_disabled],
            )
            if op_mode == "refresh_ip":
                new_cidr = ctx.prompter.text_validated(
                    "Workstation SSH source CIDR:",
                    ctx.policy.validate_cidr,
                    default=detected_cidr or "",
                )
                post_sync = evaluate_workstation_ssh_sync(ssh_nsgs, nsg_rules_by_id, new_cidr)
                if post_sync["is_synced"]:
                    return {
                        "mode": "noop",
                        "message": f"All nsg-ssh-admin NSG(s) ({len(ssh_nsgs)}/{len(ssh_nsgs)}) are already synced to {new_cidr}. No changes needed.",
                    }
                target_nsgs = [(v, n) for v, n, _ in post_sync["drifted_nsgs"]]
                return {"mode": "refresh_ip", "new_cidr": new_cidr, "nsgs": target_nsgs}

            if op_mode == "assign_nsg":
                nsg_opts: List[Tuple[str, Tuple[str, str, Dict[str, Any]]]] = []
                nsg_disabled_reasons: List[Optional[str]] = []
                for vname, vcidr, nsg, n_rules in all_nsgs:
                    nid = nsg["id"]
                    nname = nsg.get("display-name", "")
                    sc = classify_security_target_scope("nsg", nname)
                    sc_lbl = SECURITY_TARGET_SCOPE_LABELS.get(sc, "Workload NSG")
                    ev = nsg_assign_eval_by_id[nid]
                    att_vms = list(dict.fromkeys(str(vr.get("instance_name") or "-") for vr in nsg_vnics_by_id.get(nid, ())))
                    total_vms = len(
                        list(
                            dict.fromkeys(
                                str(vr.get("instance_id") or vr.get("vnic_id") or "-")
                                for vr in nsg_vcn_vnics_by_id.get(nid, ())
                            )
                        )
                    )
                    if att_vms:
                        vm_tag = (
                            f"{len(att_vms)}/{total_vms} VMs: {', '.join(att_vms)}"
                            if total_vms
                            else f"VMs: {', '.join(att_vms)}"
                        )
                    else:
                        vm_tag = f"0/{total_vms} VMs" if total_vms else "VMs: none"
                    nsg_opts.append(
                        (
                            f"[NSG - {sc_lbl}] {vname} / {nname} ({vcidr} | {vm_tag} | {len(n_rules)} rules)",
                            (vname, vcidr, nsg),
                        )
                    )
                    nsg_disabled_reasons.append(ev["nsg_disabled_reason"])
                chosen_vname, chosen_vcidr, chosen_nsg = ctx.prompter.select_one(
                    "Select NSG to manage VM VNIC attachments:",
                    nsg_opts,
                    default_index=0,
                    disabled_reasons=nsg_disabled_reasons,
                )
                nid = chosen_nsg["id"]
                nname = chosen_nsg.get("display-name", nid)
                vcn_vnics = list(nsg_vcn_vnics_by_id.get(nid, ()))
                if not vcn_vnics:
                    return {
                        "mode": "noop",
                        "message": f"No active VM VNICs found in '{chosen_vname}' to assign to '{nname}'.",
                    }
                chosen_eval = nsg_assign_eval_by_id.get(nid) or evaluate_nsg_assignment_eligibility(
                    nid,
                    nname,
                    vcn_cidr=chosen_vcidr,
                    vcn_vnics=vcn_vnics,
                    subnet_sl_rules_by_subnet=subnet_sl_rules_by_subnet_id,
                    nsg_rules_by_id=nsg_rules_by_id,
                    vcn_nsgs=vcn_nsgs_by_nsg_id.get(nid, ()),
                    workstation_cidr=detected_cidr,
                )
                vnic_states = chosen_eval["vnic_states"]
                locked_ssh_vms = list(chosen_eval["locked_ssh_vms"])
                vnic_choices: List[Any] = [
                    questionary.Separator(f"--- Active VM VNICs in {chosen_vname} (checked = attached to {nname}) ---")
                ]
                disabled_vnic_ids: List[str] = []
                detach_eval_by_vid: Dict[str, Dict[str, Any]] = {}
                for vr in vcn_vnics:
                    vid = str(vr.get("vnic_id") or "")
                    cur_ids = list(vr.get("nsg_ids") or ())
                    cur_names = list(vr.get("nsg_names") or ())
                    st = vnic_states.get(vid, {})
                    attached = bool(st.get("attached", nid in cur_ids))
                    dis_reason = st.get("disabled_reason")
                    verdict = st.get("verdict")
                    if verdict is not None:
                        detach_eval_by_vid[vid] = verdict
                    if dis_reason is not None:
                        disabled_vnic_ids.append(vid)
                    role_tag = "Primary" if vr.get("is_primary") else "Secondary"
                    nsg_list_str = ", ".join(cur_names) if cur_names else "none"
                    title = (
                        f"{vr.get('instance_name', '-'):<18} "
                        f"({vr.get('private_ip', '-'):<12} | {role_tag} VNIC | {len(cur_ids)}/5 NSGs: {nsg_list_str})"
                    )
                    vnic_choices.append(
                        questionary.Choice(title=title, value=vid, checked=attached, disabled=dis_reason)
                    )

                if not any(isinstance(c, questionary.Choice) and not c.disabled for c in vnic_choices):
                    if locked_ssh_vms:
                        msg = (
                            f"Detach blocked by safety policy: all active VM VNICs in '{chosen_vname}' rely on '{nname}' "
                            f"as their sole TCP 22 SSH/Bastion path (locked: {', '.join(locked_ssh_vms)}). "
                            f"Attach another SSH-permitting NSG first before detaching '{nname}'."
                        )
                    else:
                        msg = (
                            f"No eligible VM VNICs in '{chosen_vname}' can be modified for '{nname}' "
                            "(all unattached VNICs are at OCI max 5/5 NSGs or locked)."
                        )
                    return {"mode": "noop", "blocked": True, "message": msg}

                selected_vnic_ids = ctx.prompter.select_many(
                    f"Toggle VM VNIC attachments for '{nname}' (checked=attached, unchecked=detached):",
                    vnic_choices,
                )
                to_attach, to_detach = compute_nsg_vnic_assignment_diff(
                    vcn_vnics, nid, selected_vnic_ids, disabled_vnic_ids=disabled_vnic_ids
                )
                if not to_attach and not to_detach:
                    return {
                        "mode": "noop",
                        "message": f"No VM attachment changes selected for '{nname}'. VNIC assignments remain unchanged.",
                    }
                safety_warnings: List[str] = []
                for vr in to_detach:
                    vid = str(vr.get("vnic_id") or "")
                    verdict = detach_eval_by_vid.get(vid)
                    if verdict:
                        safety_warnings.extend(verdict.get("warnings", ()))
                return {
                    "mode": "assign_nsg",
                    "vcn_name": chosen_vname,
                    "nsg_id": nid,
                    "nsg_name": nname,
                    "target_scope": classify_security_target_scope("nsg", nname),
                    "to_attach": to_attach,
                    "to_detach": to_detach,
                    "safety_warnings": list(dict.fromkeys(safety_warnings)),
                    "requires_explicit_no_default": bool(to_detach),
                }

            if op_mode == "create_nsg":
                vcn_opts: List[Tuple[str, Dict[str, Any]]] = []
                for net in networks:
                    vobj = net["vcn"]
                    vcidrs = vobj.get("cidr-blocks") or ([vobj["cidr-block"]] if vobj.get("cidr-block") else [])
                    vcidr = str(vcidrs[0]) if vcidrs else "10.0.0.0/16"
                    vcn_opts.append((f"{vobj.get('display-name')} ({vcidr} | {len(net.get('nsgs', []))} NSGs)", net))
                chosen_net = ctx.prompter.select_one("Select VCN for the new workload NSG:", vcn_opts)
                vobj = chosen_net["vcn"]
                vname = vobj.get("display-name", "-")
                vcidrs = vobj.get("cidr-blocks") or ([vobj["cidr-block"]] if vobj.get("cidr-block") else [])
                vcidr = str(vcidrs[0]) if vcidrs else "10.0.0.0/16"
                existing_nsg_names = {(n.get("display-name") or "").lower() for n in chosen_net.get("nsgs", [])}

                tmpl_opts: List[Tuple[str, Optional[str]]] = []
                tmpl_disabled: List[Optional[str]] = []
                for tname, tdesc in WORKLOAD_NSG_TEMPLATES:
                    tmpl_opts.append((f"{tname:<10} - {tdesc}", tname))
                    tmpl_disabled.append(f"already exists in {vname}" if tname in existing_nsg_names else None)
                tmpl_opts.append(("Custom NSG name (enter any display name freely)", None))
                tmpl_disabled.append(None)
                nsg_name = ctx.prompter.select_one(
                    f"Select workload NSG role to create in '{vname}':",
                    tmpl_opts,
                    default_index=0,
                    disabled_reasons=tmpl_disabled,
                )
                if not nsg_name:
                    nsg_name = ctx.prompter.text_validated(
                        "New NSG display name:",
                        lambda s: True if (s.strip() and s.strip().lower() not in existing_nsg_names) else "Enter a unique non-empty NSG name.",
                        default="nsg-custom",
                    )

                attach_vms: List[Tuple[str, str]] = []
                net_vnics = list(chosen_net.get("vnics") or ())
                if net_vnics:
                    vm_choices: List[Any] = []
                    seen_inst_ids: set[str] = set()
                    for vr in net_vnics:
                        iid = str(vr.get("instance_id") or "")
                        if not iid or iid in seen_inst_ids:
                            continue
                        seen_inst_ids.add(iid)
                        dname = str(vr.get("instance_name") or iid)
                        cur_ids = list(vr.get("nsg_ids") or ())
                        cur_names = list(vr.get("nsg_names") or ())
                        nsg_str = ", ".join(cur_names) if cur_names else "none"
                        dis_reason = "OCI max 5/5 NSGs reached" if len(cur_ids) >= 5 else None
                        vm_choices.append(
                            questionary.Choice(
                                title=f"{dname:<18} ({vr.get('private_ip', '-'):<12} | {len(cur_ids)}/5 NSGs: {nsg_str})",
                                value=(iid, dname),
                                checked=False,
                                disabled=dis_reason,
                            )
                        )
                    if any(not c.disabled for c in vm_choices):
                        attach_vms = ctx.prompter.select_many(
                            f"Select VM(s) in '{vname}' to attach to '{nsg_name}' (optional - Space to toggle):",
                            vm_choices,
                        )
                else:
                    vcn_vms: List[Tuple[str, str]] = []
                    seen_vm_ids: set[str] = set()
                    for s_item in chosen_net.get("subnets", []):
                        for inst_ref in s_item.get("attached_instances", []):
                            iid = inst_ref.get("id")
                            if iid and iid not in seen_vm_ids:
                                seen_vm_ids.add(iid)
                                vcn_vms.append((iid, inst_ref.get("display_name") or iid))
                    if vcn_vms:
                        vm_choices = [
                            questionary.Choice(title=f"{dname} ({iid[:28]}...)", value=(iid, dname), checked=False)
                            for iid, dname in vcn_vms
                        ]
                        attach_vms = ctx.prompter.select_many(
                            f"Select VM(s) in '{vname}' to attach to '{nsg_name}' (optional - Space to toggle):",
                            vm_choices,
                        )

                workstation_cidr = f"{det_ip}/32" if det_ip else vcidr
                vcn_peered = peered_by_vcn_id.get(str(vobj.get("id") or ""), [])
                target_scope, items = build_declarative_rule_toggle_model(
                    target_type="nsg",
                    target_name=nsg_name,
                    target_vcn_cidr=vcidr,
                    target_rules=[],
                    workstation_cidr=workstation_cidr,
                    peered_cidrs=vcn_peered,
                )
                cb_choices = _build_rule_toggle_choices(nsg_name, target_scope, items)
                selected_keys = ctx.prompter.select_many(
                    f"Select initial ingress rules for '{nsg_name}' (optional - Space to toggle, Enter to continue):",
                    cb_choices,
                )
                initial_rules, _ = compute_declarative_rule_diff(items, selected_keys)
                return {
                    "mode": "create_nsg",
                    "vcn_id": vobj["id"],
                    "vcn_name": vname,
                    "compartment_id": vobj["compartment-id"],
                    "nsg_name": nsg_name,
                    "target_scope": target_scope,
                    "attach_vms": attach_vms,
                    "initial_rules": initial_rules,
                }

        target_type = "sl"
        target_id = getattr(ctx.args, "security_list_id", None)
        target_label = target_id or ""
        target_vcn_cidr = "10.0.0.0/16"
        target_rules: List[Dict[str, Any]] = []
        if getattr(ctx.args, "nsg_id", None):
            target_type = "nsg"
            target_id = ctx.args.nsg_id
            target_label = target_id
            match_nsg = next(((v, c, n, r) for v, c, n, r in all_nsgs if n["id"] == target_id), None)
            if match_nsg:
                target_vcn_cidr = match_nsg[1]
                target_label = match_nsg[2].get("display-name", target_id)
                target_rules = match_nsg[3]
        elif target_id:
            match_sl = next(((v, c, s, r) for v, c, s, r in all_sls if s["id"] == target_id), None)
            if match_sl:
                target_vcn_cidr = match_sl[1]
                target_label = match_sl[2].get("display-name", target_id)
                target_rules = match_sl[3]
        else:
            opts: List[Tuple[str, Tuple[str, str, str, str, List[Dict[str, Any]]]]] = []
            for vname, vcidr, nsg, n_rules in all_nsgs:
                nid = nsg["id"]
                nsg_name_d = nsg.get("display-name", "")
                sc = classify_security_target_scope("nsg", nsg_name_d)
                sc_lbl = SECURITY_TARGET_SCOPE_LABELS.get(sc, "Workload NSG")
                _, p_cidrs = target_vcn_meta_by_id.get(nid, (vname, []))
                lpg_tag = f" | LPG: {', '.join(pn for _, pn in p_cidrs)}" if p_cidrs else ""
                att_vms = list(dict.fromkeys(str(vr.get("instance_name") or "-") for vr in nsg_vnics_by_id.get(nid, ())))
                vm_tag = f" | VMs: {', '.join(att_vms)}" if att_vms else " | VMs: none"
                opts.append(
                    (
                        f"[NSG - {sc_lbl}] {vname} / {nsg_name_d} ({vcidr}{lpg_tag}{vm_tag} | {len(n_rules)} rules)",
                        ("nsg", nid, nsg_name_d, vcidr, n_rules),
                    )
                )
            for vname, vcidr, sl, sl_ing in all_sls:
                _, p_cidrs = target_vcn_meta_by_id.get(sl["id"], (vname, []))
                lpg_tag = f" | LPG: {', '.join(pn for _, pn in p_cidrs)}" if p_cidrs else ""
                opts.append(
                    (
                        f"[Security List - Subnet Baseline] {vname} / {sl.get('display-name')} ({vcidr}{lpg_tag} | {len(sl_ing)} in)",
                        ("sl", sl["id"], sl.get("display-name", ""), vcidr, sl_ing),
                    )
                )
            target_type, target_id, target_label, target_vcn_cidr, target_rules = ctx.prompter.select_one(
                "Select target NSG (workload rules) or Security List (subnet baseline):",
                opts,
                field_hint="--security-list-id or --nsg-id",
            )

        target_vcn_name, target_peered_cidrs = target_vcn_meta_by_id.get(target_id, ("", []))

        if op_mode == "toggle_rules":
            attached_vnics = (
                list(nsg_vnics_by_id.get(target_id, ()))
                if target_type == "nsg"
                else list(sl_vnics_by_sl_id.get(target_id, ()))
            )
            if target_type == "nsg" and not attached_vnics:
                ctx.presenter.info(
                    f"Note: NSG '{target_label}' currently has 0 attached VM VNICs (rules take effect after "
                    "'Assign VMs to an existing NSG')."
                )
            workstation_cidr = f"{det_ip}/32" if det_ip else target_vcn_cidr
            ws_cidr_opt = f"{det_ip}/32" if det_ip else None
            target_scope, items = build_declarative_rule_toggle_model(
                target_type=target_type,
                target_name=target_label,
                target_vcn_cidr=target_vcn_cidr,
                target_rules=target_rules,
                workstation_cidr=workstation_cidr,
                peered_cidrs=target_peered_cidrs,
            )
            items = apply_sole_ssh_toggle_locks(
                items,
                target_type=target_type,
                target_id=target_id,
                target_label=target_label,
                target_vcn_cidr=target_vcn_cidr,
                current_target_rules=target_rules,
                attached_vnics=attached_vnics,
                subnet_sl_ids_by_subnet=subnet_sl_ids_by_subnet_id,
                sl_ingress_by_id=sl_ingress_by_id,
                nsg_rules_by_id=nsg_rules_by_id,
                workstation_cidr=ws_cidr_opt,
            )
            cb_choices = _build_rule_toggle_choices(target_label, target_scope, items)
            if not any(isinstance(c, questionary.Choice) and not c.disabled for c in cb_choices):
                return {
                    "mode": "noop",
                    "blocked": True,
                    "message": f"All rules on '{target_label}' are currently locked by safety or scope policy.",
                }
            selected_keys = ctx.prompter.select_many(
                f"Toggle ingress rules for {target_label} (checked=active, unchecked=remove):",
                cb_choices,
            )
            to_add, to_remove = compute_declarative_rule_diff(items, selected_keys)
            if not to_add and not to_remove:
                return {
                    "mode": "noop",
                    "message": f"No rule changes selected for {target_label}. Target rules remain unchanged.",
                }
            removal_eval = evaluate_rule_removal_safety(
                target_type=target_type,
                target_id=target_id,
                target_label=target_label,
                target_vcn_cidr=target_vcn_cidr,
                current_target_rules=target_rules,
                to_remove=to_remove,
                to_add=to_add,
                attached_vnics=attached_vnics,
                subnet_sl_ids_by_subnet=subnet_sl_ids_by_subnet_id,
                sl_ingress_by_id=sl_ingress_by_id,
                nsg_rules_by_id=nsg_rules_by_id,
                workstation_cidr=ws_cidr_opt,
            )
            if removal_eval["blocked"]:
                return {
                    "mode": "noop",
                    "blocked": True,
                    "message": removal_eval["block_message"],
                }
            return {
                "mode": "toggle_rules",
                "target_type": target_type,
                "target_id": target_id,
                "target_label": target_label,
                "target_vcn_name": target_vcn_name,
                "target_scope": target_scope,
                "to_add": to_add,
                "to_remove": to_remove,
                "safety_warnings": removal_eval["warnings"],
                "requires_explicit_no_default": removal_eval["requires_explicit_no_default"],
            }

        port = getattr(ctx.args, "port", None)
        proto = getattr(ctx.args, "protocol", None) or "tcp"
        source = getattr(ctx.args, "source", None)
        explicit_desc = str(getattr(ctx.args, "description", "") or "").strip()

        if port is None:
            if not ctx.prompter.is_interactive:
                raise MissingArgumentError("Missing required --port in non-interactive mode.")
            workstation_cidr = f"{det_ip}/32" if det_ip else target_vcn_cidr

            def _scope_default(scope: RuleScopeKind) -> str:
                if scope is RuleScopeKind.PUBLIC:
                    return IPV4_DEFAULT_ROUTE
                if scope is RuleScopeKind.WORKSTATION:
                    return workstation_cidr
                return target_vcn_cidr

            proto = ctx.prompter.select_one(
                "Select transport protocol:",
                [
                    ("TCP (Web, SSH, SQL, MongoDB, Java, NetherNet)", "tcp"),
                    ("UDP (Bedrock, WireGuard, QUIC)", "udp"),
                    ("ICMP (Ping type=8 health checks)", "icmp"),
                ],
                default_index=0,
                field_hint="--protocol",
            )
            if proto == "icmp":
                port = int(ctx.prompter.text_validated("ICMP type (e.g., 8 for Echo Request / Ping):", lambda s: True if (s.strip().isdigit() and 0 <= int(s.strip()) <= 255) else "ICMP type must be 0-255.", default="8"))
            else:
                port = int(ctx.prompter.text_validated("Destination port (1-65535):", ctx.policy.validate_port, default="443"))
            inferred_preset = lookup_security_rule_preset(proto, port)
            default_src = _scope_default(inferred_preset.default_scope) if inferred_preset else target_vcn_cidr
            default_desc = inferred_preset.description if inferred_preset else f"Custom {proto.upper()} {port} ingress"

            if not source:
                source = ctx.prompter.text_validated(
                    "Source CIDR block (Enter accepts recommended scope, or type any CIDR):",
                    ctx.policy.validate_cidr,
                    default=default_src,
                    field_hint="--source",
                )
            if not explicit_desc:
                desc = ctx.prompter.text_validated(
                    "Rule description (Enter accepts standard label, or type your own):",
                    lambda s: True if s.strip() else "Description required.",
                    default=default_desc,
                    field_hint="--description",
                )
            else:
                desc = explicit_desc
        else:
            inferred_preset = lookup_security_rule_preset(proto, port)
            if not source:
                def_src = (
                    target_vcn_cidr
                    if (inferred_preset and inferred_preset.default_scope is RuleScopeKind.VCN_INTERNAL)
                    else IPV4_DEFAULT_ROUTE
                )
                source = ctx.prompter.text_validated(
                    "Source CIDR block:", ctx.policy.validate_cidr, default=def_src, field_hint="--source"
                )
            desc = explicit_desc or (inferred_preset.description if inferred_preset else f"Allow {proto.upper()} {port} from {source}")

        exact_dup = match_existing_ingress_rule(
            target_rules,
            protocol=proto,
            port=port,
            source_cidr=source,
            allow_supernet=False,
        )
        if exact_dup is not None:
            return {
                "mode": "noop",
                "message": (
                    f"Ingress rule already exists on {target_label} "
                    f"({proto.upper()} {port} from {exact_dup[1]}). No changes made."
                ),
            }

        target_scope = classify_security_target_scope(target_type, target_label)
        inferred_chk = lookup_security_rule_preset(proto, port)
        if inferred_chk is not None:
            scope_warn = evaluate_preset_scope_eligibility(inferred_chk, target_scope)
            if scope_warn:
                ctx.presenter.warn(
                    f"Scope Advisory: {proto.upper()} {port} on '{target_label}' ({SECURITY_TARGET_SCOPE_LABELS[target_scope]}) "
                    f"deviates from official OCI role separation ({scope_warn})."
                )

        if proto in ("tcp", "udp") and port in SENSITIVE_PUBLIC_PORTS and source == IPV4_DEFAULT_ROUTE:
            ctx.presenter.warn(
                f"Security Scope Notice: Exposing sensitive port {port}/{proto.upper()} to 0.0.0.0/0 violates "
                "CIS and vendor least-privilege defaults (prefer VCN CIDR or workstation /32)."
            )

        # Warn if custom source CIDR matches another tenancy VCN without an active LPG peering link
        peered_cidr_set = {pc for pc, _ in target_peered_cidrs}
        try:
            src_net = ipaddress.ip_network(source, strict=False)
            for _other_vid, other_vname, other_cidr in all_vcn_cidrs:
                if other_vname == target_vcn_name or other_cidr == target_vcn_cidr:
                    continue
                if other_cidr in peered_cidr_set:
                    continue
                other_net = ipaddress.ip_network(other_cidr, strict=False)
                if src_net.version == other_net.version and src_net.subnet_of(other_net):
                    ctx.presenter.warn(
                        f"LPG Peering Notice: Source {source} belongs to unpeered VCN '{other_vname}' ({other_cidr}). "
                        "Run [C] Peer two VCNs (vcn-peer) before private cross-VCN traffic can route."
                    )
                    break
        except ValueError:
            pass

        return {
            "mode": "append_rule",
            "target_type": target_type,
            "target_id": target_id,
            "target_label": target_label,
            "port": port,
            "protocol": proto,
            "source": source,
            "description": desc,
        }

    def confirm_or_dry_run(self, ctx: CommandContext, plan: Dict[str, Any]) -> bool:
        if plan["mode"] == "noop":
            if plan.get("blocked"):
                ctx.presenter.warn(plan["message"])
            else:
                ctx.presenter.ok(plan["message"])
            return False
        if plan["mode"] == "refresh_ip":
            ctx.presenter.info(f"Planned IP refresh -> {plan['new_cidr']} on {len(plan['nsgs'])} nsg-ssh-admin NSG(s).")
        elif plan["mode"] == "toggle_rules":
            lines: List[str] = [
                f"Target : {plan['target_type'].upper()} {plan['target_label']} ({SECURITY_TARGET_SCOPE_LABELS[plan['target_scope']]})"
            ]
            vcn_low = str(plan.get("target_vcn_name") or "").lower()
            for it in plan["to_add"]:
                p_lbl = f"type={it.port}" if it.protocol == "icmp" else str(it.port)
                lines.append(f"[green]+ ADD   [/green] {it.protocol.upper()} {p_lbl} from {it.source_cidr} | {it.description}")
                if (
                    it.section == "lpg_peer"
                    and it.sensitive
                    and "prod" in vcn_low
                    and "nonprod" not in vcn_low
                    and "nonprod" in it.description.lower()
                ):
                    ctx.presenter.warn(
                        f"Environment Isolation Notice: Allowing sensitive port {it.port}/{it.protocol.upper()} from "
                        f"peered Non-Prod CIDR ({it.source_cidr}) into '{plan.get('target_vcn_name')}' weakens Prod isolation."
                    )
            for it in plan["to_remove"]:
                p_lbl = f"type={it.port}" if it.protocol == "icmp" else (str(it.port) if it.port else "existing")
                lines.append(f"[red]- REMOVE[/red] {it.protocol.upper()} {p_lbl} from {it.source_cidr} | {it.description}")
            for warn_msg in plan.get("safety_warnings", ()):
                ctx.presenter.warn(warn_msg)
            ctx.presenter.out.print(Panel("\n".join(lines), title="Planned Security Rule Changes", border_style="cyan"))
        elif plan["mode"] == "assign_nsg":
            lines = [
                f"VCN : {plan['vcn_name']}",
                f"NSG : {plan['nsg_name']} ({SECURITY_TARGET_SCOPE_LABELS[plan['target_scope']]})",
            ]
            for vr in plan["to_attach"]:
                cur_n = len(vr.get("nsg_ids") or ())
                lines.append(
                    f"[green]+ ATTACH[/green] {vr.get('instance_name', '-')} ({vr.get('private_ip', '-')} | "
                    f"{cur_n}/5 -> {cur_n + 1}/5 NSGs | {vr.get('vnic_id', '-')})"
                )
            for vr in plan["to_detach"]:
                cur_n = len(vr.get("nsg_ids") or ())
                lines.append(
                    f"[red]- DETACH[/red] {vr.get('instance_name', '-')} ({vr.get('private_ip', '-')} | "
                    f"{cur_n}/5 -> {max(0, cur_n - 1)}/5 NSGs | {vr.get('vnic_id', '-')})"
                )
            for warn_msg in plan.get("safety_warnings", ()):
                ctx.presenter.warn(warn_msg)
            ctx.presenter.out.print(Panel("\n".join(lines), title="Planned NSG VM Assignment", border_style="cyan"))
        elif plan["mode"] == "create_nsg":
            vm_str = ", ".join(dname for _, dname in plan["attach_vms"]) or "(none - attach later)"
            lines = [
                f"VCN           : {plan['vcn_name']}",
                f"New NSG       : {plan['nsg_name']} ({SECURITY_TARGET_SCOPE_LABELS[plan['target_scope']]})",
                f"Attach VMs    : {vm_str}",
                f"Initial Rules : {len(plan['initial_rules'])}",
            ]
            vcn_low = str(plan.get("vcn_name") or "").lower()
            for it in plan["initial_rules"]:
                lines.append(f"[green]+ ADD[/green] {it.protocol.upper()} {it.port} from {it.source_cidr} | {it.description}")
                if (
                    it.section == "lpg_peer"
                    and it.sensitive
                    and "prod" in vcn_low
                    and "nonprod" not in vcn_low
                    and "nonprod" in it.description.lower()
                ):
                    ctx.presenter.warn(
                        f"Environment Isolation Notice: Allowing sensitive port {it.port}/{it.protocol.upper()} from "
                        f"peered Non-Prod CIDR ({it.source_cidr}) into '{plan.get('target_vcn_name') or plan.get('vcn_name')}' weakens Prod isolation."
                    )
            ctx.presenter.out.print(Panel("\n".join(lines), title="Planned Workload NSG Creation", border_style="cyan"))
        else:
            ctx.presenter.info(
                f"Planned ingress -> {plan['protocol'].upper()} {plan['port']} from {plan['source']} "
                f"on {plan['target_type'].upper()} {plan['target_label']} ({plan['description']})."
            )

        if getattr(ctx.args, "dry_run", False):
            ctx.presenter.info("[DRY-RUN] Preview complete. Zero firewall rules changed.")
            return False
        if getattr(ctx.args, "yes", False):
            return True
        if plan["mode"] == "toggle_rules":
            total_ops = len(plan["to_add"]) + len(plan["to_remove"])
            confirm_default = not (bool(plan["to_remove"]) or bool(plan.get("requires_explicit_no_default")))
            return ctx.prompter.confirm(f"Apply {total_ops} security rule change(s) now?", default=confirm_default)
        if plan["mode"] == "assign_nsg":
            total_ops = len(plan["to_attach"]) + len(plan["to_detach"])
            confirm_default = not (bool(plan["to_detach"]) or bool(plan.get("requires_explicit_no_default")))
            return ctx.prompter.confirm(
                f"Apply {total_ops} VNIC attachment change(s) for '{plan['nsg_name']}' now?",
                default=confirm_default,
            )
        if plan["mode"] == "create_nsg":
            return ctx.prompter.confirm(f"Create workload NSG '{plan['nsg_name']}' now?", default=True)
        return ctx.prompter.confirm("Apply firewall rule update now?", default=True)

    def apply_cloud(self, ctx: CommandContext, plan: Dict[str, Any]) -> int:
        if plan["mode"] == "refresh_ip":
            for vname, nsg in plan["nsgs"]:
                nsg_id = nsg["id"]
                rules = ctx.client.run_json(["network", "nsg", "rules", "list", "--nsg-id", nsg_id]).get("data", [])
                updated = False
                for r in rules:
                    desc = str(r.get("description") or "")
                    if "workstation ssh" in desc.lower():
                        payload = [
                            {
                                "id": r["id"],
                                "direction": "INGRESS",
                                "protocol": "6",
                                "source": plan["new_cidr"],
                                "sourceType": "CIDR_BLOCK",
                                "tcpOptions": {"destinationPortRange": {"min": 22, "max": 22}},
                                "description": "Workstation SSH access (managed by vcn-secrules)",
                            }
                        ]
                        ctx.client.run_json_with_temp_files(
                            lambda p, nid=nsg_id: [
                                "network",
                                "nsg",
                                "rules",
                                "update",
                                "--nsg-id",
                                nid,
                                "--security-rules",
                                f"file://{p['r'].as_posix()}",
                            ],
                            {"r": payload},
                        )
                        updated = True
                if not updated:
                    ctx.client.run_json_with_temp_files(
                        lambda p, nid=nsg_id: [
                            "network",
                            "nsg",
                            "rules",
                            "add",
                            "--nsg-id",
                            nid,
                            "--security-rules",
                            f"file://{p['r'].as_posix()}",
                        ],
                        {
                            "r": [
                                {
                                    "direction": "INGRESS",
                                    "protocol": "6",
                                    "source": plan["new_cidr"],
                                    "sourceType": "CIDR_BLOCK",
                                    "tcpOptions": {"destinationPortRange": {"min": 22, "max": 22}},
                                    "description": "Workstation SSH access (managed by vcn-secrules)",
                                }
                            ]
                        },
                    )
                ctx.presenter.ok(f"Updated nsg-ssh-admin in '{vname}' to {plan['new_cidr']}.")
            return 0

        if plan["mode"] == "assign_nsg":
            nsg_id = plan["nsg_id"]
            nsg_name = plan["nsg_name"]
            attached_done = 0
            detached_done = 0
            for action_kind, vrec in (
                *[("attach", v) for v in plan["to_attach"]],
                *[("detach", v) for v in plan["to_detach"]],
            ):
                vnic_id = str(vrec.get("vnic_id") or "")
                inst_id = str(vrec.get("instance_id") or "")
                inst_name = str(vrec.get("instance_name") or inst_id)
                live_ids = list(vrec.get("nsg_ids") or ())
                if inst_id:
                    live_vnics = ctx.client.run_json(["compute", "instance", "list-vnics", "--instance-id", inst_id]).get(
                        "data", []
                    )
                    match_v = next((v for v in live_vnics if v.get("id") == vnic_id), None)
                    if match_v is not None:
                        live_ids = list(match_v.get("nsg-ids") or ())
                if action_kind == "attach":
                    if nsg_id in live_ids:
                        continue
                    if len(live_ids) >= 5:
                        ctx.presenter.warn(
                            f"Skipped '{inst_name}': VNIC {vnic_id} already reached OCI max 5 NSGs per VNIC."
                        )
                        continue
                    updated_ids = [*live_ids, nsg_id]
                else:
                    if nsg_id not in live_ids:
                        continue
                    updated_ids = [x for x in live_ids if x != nsg_id]
                verb = "Attaching" if action_kind == "attach" else "Detaching"
                with ctx.presenter.status(f"{verb} '{nsg_name}' on '{inst_name}' ({vnic_id})..."):
                    ctx.client.run_json_with_temp_files(
                        lambda p, vid=vnic_id: [
                            "network",
                            "vnic",
                            "update",
                            "--vnic-id",
                            vid,
                            "--nsg-ids",
                            f"file://{p['ids'].as_posix()}",
                            "--force",
                        ],
                        {"ids": updated_ids},
                    )
                if action_kind == "attach":
                    attached_done += 1
                else:
                    detached_done += 1
            ctx.presenter.ok(
                f"Updated NSG '{nsg_name}' VNIC assignments: attached {attached_done}, detached {detached_done}."
            )
            return 0

        if plan["mode"] == "create_nsg":
            with ctx.presenter.status(f"Creating workload NSG '{plan['nsg_name']}' in '{plan['vcn_name']}'..."):
                nsg_data = ctx.client.run_json(
                    [
                        "network",
                        "nsg",
                        "create",
                        "--compartment-id",
                        plan["compartment_id"],
                        "--vcn-id",
                        plan["vcn_id"],
                        "--display-name",
                        plan["nsg_name"],
                    ]
                ).get("data", {})
                new_nsg_id = nsg_data["id"]

            if plan["initial_rules"]:
                add_payload = [
                    build_oci_ingress_rule_payload(
                        it.protocol, it.port, it.source_cidr, it.description, for_nsg=True
                    )
                    for it in plan["initial_rules"]
                ]
                with ctx.presenter.status(f"Adding {len(add_payload)} initial rule(s) to '{plan['nsg_name']}'..."):
                    ctx.client.run_json_with_temp_files(
                        lambda p, nid=new_nsg_id: [
                            "network",
                            "nsg",
                            "rules",
                            "add",
                            "--nsg-id",
                            nid,
                            "--security-rules",
                            f"file://{p['r'].as_posix()}",
                        ],
                        {"r": add_payload},
                    )

            attached_names: List[str] = []
            for inst_id, inst_name in plan["attach_vms"]:
                vnics = ctx.client.run_json(["compute", "instance", "list-vnics", "--instance-id", inst_id]).get("data", [])
                if not vnics:
                    ctx.presenter.warn(f"Skipped '{inst_name}': no VNIC returned by OCI.")
                    continue
                primary = next((v for v in vnics if v.get("is-primary")), vnics[0])
                existing_ids = list(primary.get("nsg-ids") or [])
                if new_nsg_id not in existing_ids:
                    if len(existing_ids) >= 5:
                        ctx.presenter.warn(
                            f"Skipped '{inst_name}': primary VNIC already reached OCI max 5 NSGs per VNIC."
                        )
                        continue
                    merged_ids = [*existing_ids, new_nsg_id]
                    with ctx.presenter.status(f"Attaching '{plan['nsg_name']}' to '{inst_name}' primary VNIC..."):
                        ctx.client.run_json_with_temp_files(
                            lambda p, vid=primary["id"]: [
                                "network",
                                "vnic",
                                "update",
                                "--vnic-id",
                                vid,
                                "--nsg-ids",
                                f"file://{p['ids'].as_posix()}",
                                "--force",
                            ],
                            {"ids": merged_ids},
                        )
                attached_names.append(inst_name)

            ctx.presenter.ok(
                f"Created workload NSG '{plan['nsg_name']}' ({new_nsg_id}) with {len(plan['initial_rules'])} rule(s)"
                + (f" and attached to: {', '.join(attached_names)}." if attached_names else ".")
            )
            return 0

        if plan["mode"] == "toggle_rules":
            to_add: List[RuleToggleItem] = plan["to_add"]
            to_remove: List[RuleToggleItem] = plan["to_remove"]
            if plan["target_type"] == "nsg":
                remove_ids = [it.existing_rule_id for it in to_remove if it.existing_rule_id]
                if remove_ids:
                    with ctx.presenter.status(f"Removing {len(remove_ids)} rule(s) from NSG '{plan['target_label']}'..."):
                        ctx.client.run_json_with_temp_files(
                            lambda p: [
                                "network",
                                "nsg",
                                "rules",
                                "remove",
                                "--nsg-id",
                                plan["target_id"],
                                "--security-rule-ids",
                                f"file://{p['ids'].as_posix()}",
                            ],
                            {"ids": remove_ids},
                        )
                if to_add:
                    add_payload = [
                        build_oci_ingress_rule_payload(
                            it.protocol, it.port, it.source_cidr, it.description, for_nsg=True
                        )
                        for it in to_add
                    ]
                    with ctx.presenter.status(f"Adding {len(add_payload)} rule(s) to NSG '{plan['target_label']}'..."):
                        ctx.client.run_json_with_temp_files(
                            lambda p: [
                                "network",
                                "nsg",
                                "rules",
                                "add",
                                "--nsg-id",
                                plan["target_id"],
                                "--security-rules",
                                f"file://{p['r'].as_posix()}",
                            ],
                            {"r": add_payload},
                        )
            else:
                sl = ctx.client.run_json(
                    ["network", "security-list", "get", "--security-list-id", plan["target_id"]]
                ).get("data", {})
                raw_ingress = list(sl.get("ingress-security-rules") or [])
                egress = convert_keys_to_camel(sl.get("egress-security-rules") or [])
                drop_counts: Counter[Tuple[str, str, Tuple[Any, ...], str]] = Counter(
                    canonical_ingress_rule_signature(it.existing_rule)
                    for it in to_remove
                    if it.existing_rule is not None
                )
                kept_ingress: List[Dict[str, Any]] = []
                for raw_r in raw_ingress:
                    sig = canonical_ingress_rule_signature(raw_r)
                    if drop_counts[sig] > 0:
                        drop_counts[sig] -= 1
                        continue
                    kept_ingress.append(convert_keys_to_camel(raw_r))
                for it in to_add:
                    kept_ingress.append(
                        build_oci_ingress_rule_payload(
                            it.protocol, it.port, it.source_cidr, it.description, for_nsg=False
                        )
                    )
                with ctx.presenter.status(f"Updating Security List '{plan['target_label']}'..."):
                    ctx.client.run_json_with_temp_files(
                        lambda p: [
                            "network",
                            "security-list",
                            "update",
                            "--security-list-id",
                            plan["target_id"],
                            "--ingress-security-rules",
                            f"file://{p['ing'].as_posix()}",
                            "--egress-security-rules",
                            f"file://{p['egr'].as_posix()}",
                            "--force",
                        ],
                        {"ing": kept_ingress, "egr": egress},
                    )
            ctx.presenter.ok(
                f"Updated {plan['target_type'].upper()} '{plan['target_label']}': "
                f"added {len(to_add)}, removed {len(to_remove)} rule(s)."
            )
            return 0

        new_rule = build_oci_ingress_rule_payload(
            plan["protocol"],
            plan["port"],
            plan["source"],
            plan["description"],
            for_nsg=(plan["target_type"] == "nsg"),
        )
        if plan["target_type"] == "nsg":
            ctx.client.run_json_with_temp_files(
                lambda p: [
                    "network",
                    "nsg",
                    "rules",
                    "add",
                    "--nsg-id",
                    plan["target_id"],
                    "--security-rules",
                    f"file://{p['r'].as_posix()}",
                ],
                {"r": [new_rule]},
            )
        else:
            sl = ctx.client.run_json(
                ["network", "security-list", "get", "--security-list-id", plan["target_id"]]
            ).get("data", {})
            ingress = convert_keys_to_camel(sl.get("ingress-security-rules") or [])
            egress = convert_keys_to_camel(sl.get("egress-security-rules") or [])
            ingress.append(new_rule)
            ctx.client.run_json_with_temp_files(
                lambda p: [
                    "network",
                    "security-list",
                    "update",
                    "--security-list-id",
                    plan["target_id"],
                    "--ingress-security-rules",
                    f"file://{p['ing'].as_posix()}",
                    "--egress-security-rules",
                    f"file://{p['egr'].as_posix()}",
                    "--force",
                ],
                {"ing": ingress, "egr": egress},
            )
        ctx.presenter.ok(f"Appended {plan['protocol'].upper()} {plan['port']} from {plan['source']} successfully.")
        return 0


class VmEnrollKeyCommand(OciCommand):
    """Regain SSH access on a computer missing ~/.ssh keys via free OCI Bastion Managed SSH."""

    name = "vm-bastion-ssh"
    display_title = "Enroll VM SSH via Bastion"
    aliases = ("vm-enroll-key", "enroll-key")
    menu_group = "compute"
    crud_code = "U"
    order = 130
    summary = "Enroll local SSH key on another PC via free OCI Bastion"

    @classmethod
    def add_arguments(cls, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--instance-id", default=None, help="Target RUNNING instance OCID")
        parser.add_argument("--mode", choices=["permanent", "temporary"], default=None, help="Enrollment mode")
        parser.add_argument("--ttl-minutes", type=int, default=30, help="Bastion session TTL in minutes (30-180)")
        parser.add_argument("--client-cidr", default=None, help="Bastion client CIDR allowlist (defaults to current IP/32)")
        parser.add_argument("--dry-run", action="store_true", help="Preview Bastion enrollment plan without changes")
        parser.add_argument("--yes", action="store_true", help="Skip confirmation prompt")

    def resolve_inputs(self, ctx: CommandContext) -> Dict[str, Any]:
        with ctx.presenter.status("Scanning running VMs and local ~/.ssh keys..."):
            instances = ctx.client.list_instances_typed(include_images_and_boot=True)
            _, missing_vms = ctx.store.audit_ssh_keys(instances)
            missing_ips = {v.primary_public_ip for v in missing_vms if v.primary_public_ip}
        inst = _select_instance(
            ctx,
            "Select RUNNING VM to access or enroll this workstation's key:",
            instances=instances,
            only_running=True,
            highlight_missing_ips=missing_ips,
        )
        if not inst.primary_subnet_id or not inst.primary_private_ip:
            raise OciPermanentApiError([], 1, f"Instance '{inst.display_name}' lacks primary VNIC subnet or private IP.")

        mode = getattr(ctx.args, "mode", None)
        if not mode:
            mode = ctx.prompter.select_one(
                "Select access mode for this computer:",
                [
                    ("Permanent Device Key Enrollment (save ~/.ssh/vm-oci-... & append to authorized_keys)", "permanent"),
                    ("Temporary Session Only (ephemeral keypair, zero permanent key written on VM)", "temporary"),
                ],
                default_index=0,
                field_hint="--mode",
            )
        ttl_min = max(30, min(180, int(getattr(ctx.args, "ttl_minutes", 30) or 30)))
        client_cidr = getattr(ctx.args, "client_cidr", None)
        if not client_cidr:
            det_ip = ctx.client.detect_workstation_public_ip()
            if det_ip:
                client_cidr = f"{det_ip}/32"
            else:
                client_cidr = ctx.prompter.text_validated(
                    "Bastion client allowlist CIDR (<your-public-ip>/32):",
                    ctx.policy.validate_cidr,
                    field_hint="--client-cidr",
                )
        plugin_state = ctx.client.get_instance_plugin_status(inst.compartment_id, inst.id, "Bastion")
        ssh_user = ctx.store.infer_ssh_user(inst.image_name or inst.display_name)
        return {
            "instance": inst,
            "mode": mode,
            "ttl_sec": ttl_min * 60,
            "client_cidr": client_cidr,
            "plugin_state": plugin_state,
            "ssh_user": ssh_user,
        }

    def frame_quota(self, ctx: CommandContext, plan: Dict[str, Any]) -> None:
        inst: ComputeInstance = plan["instance"]
        key_preview = (
            ctx.store.format_vm_key_stem(
                shape_name=inst.shape, os_family=inst.image_name or inst.display_name, public_ip=inst.primary_public_ip
            )
            + ".key"
        )
        ctx.presenter.out.print(
            Panel(
                f"Target VM      : {inst.display_name} ({inst.primary_private_ip} | user: {plan['ssh_user']})\n"
                f"Bastion Plugin : {plan['plugin_state']} (will enable & poll up to 180s if STOPPED)\n"
                f"Access Mode    : {plan['mode'].upper()} (TTL: {plan['ttl_sec'] // 60} min | CIDR: {plan['client_cidr']})\n"
                f"Local Key      : {'~/.ssh/' + key_preview if plan['mode'] == 'permanent' else 'Ephemeral temp keypair'}\n"
                "Fallback       : If oracle-cloud-agent is unavailable on Minimal images, use [C] vm-console.",
                title="OCI Bastion Managed SSH Enrollment Plan ($0.00)",
                border_style="cyan",
            )
        )

    def confirm_or_dry_run(self, ctx: CommandContext, plan: Dict[str, Any]) -> bool:
        if getattr(ctx.args, "dry_run", False):
            ctx.presenter.info("[DRY-RUN] Preview complete. Zero Bastions, sessions, or keys created.")
            return False
        if getattr(ctx.args, "yes", False):
            return True
        return ctx.prompter.confirm("Proceed with OCI Bastion Managed SSH enrollment?", default=True)

    def apply_cloud(self, ctx: CommandContext, plan: Dict[str, Any]) -> Dict[str, Any]:
        inst: ComputeInstance = plan["instance"]
        state = plan["plugin_state"]
        if state == "NOT_SUPPORTED":
            raise OciPermanentApiError(
                [],
                1,
                "Oracle Cloud Agent Bastion plugin is NOT_SUPPORTED on this instance. "
                "Use [C] vm-console (GRUB single-user rescue) instead.",
            )
        if state != "RUNNING":
            ctx.presenter.info("Enabling Oracle Cloud Agent Bastion plugin and polling up to 180s...")
            ctx.client.enable_agent_plugin(inst.id, "Bastion")
            deadline = time.time() + 180
            while time.time() < deadline:
                state = ctx.client.get_instance_plugin_status(inst.compartment_id, inst.id, "Bastion")
                if state == "RUNNING":
                    break
                time.sleep(10)
            if state != "RUNNING":
                raise OciTimeoutError(
                    [],
                    124,
                    f"Bastion plugin remained '{state}' after 180s (common if oracle-cloud-agent or snapd is stopped "
                    "on a Minimal image). Fall back to [C] vm-console.",
                )

        # Reuse active Bastion in the same subnet or create a new $0.00 standard Bastion
        existing_bastions = ctx.client.list_bastions_in_compartments([inst.compartment_id])
        bastion = next(
            (
                b
                for b in existing_bastions
                if b.get("target-subnet-id") == inst.primary_subnet_id and b.get("lifecycle-state") == "ACTIVE"
            ),
            None,
        )
        if bastion is None:
            bname = re.sub(r"[^a-zA-Z0-9]", "", f"bastion{inst.display_name}")[:32] or "bastionoci"
            with ctx.presenter.status(f"Creating free ($0.00) OCI Bastion '{bname}'..."):
                ctx.client.create_bastion(
                    compartment_id=inst.compartment_id,
                    target_subnet_id=inst.primary_subnet_id or "",
                    name=bname,
                    client_cidrs=[plan["client_cidr"]],
                )
            existing_bastions = ctx.client.list_bastions_in_compartments([inst.compartment_id])
            bastion = next(
                (
                    b
                    for b in existing_bastions
                    if b.get("target-subnet-id") == inst.primary_subnet_id and b.get("lifecycle-state") == "ACTIVE"
                ),
                None,
            )
        if not bastion:
            raise OciPermanentApiError([], 1, "Failed to resolve active OCI Bastion after creation.")

        # Ensure workstation CIDR is present in the reused Bastion allowlist
        allow_list = list(bastion.get("client-cidr-block-allow-list") or [])
        if plan["client_cidr"] not in allow_list and IPV4_DEFAULT_ROUTE not in allow_list:
            updated_allow = [*allow_list, plan["client_cidr"]]
            with ctx.presenter.status(f"Adding {plan['client_cidr']} to OCI Bastion allowlist..."):
                ctx.client.update_bastion_client_cidrs(bastion["id"], updated_allow)

        temp_priv, temp_pub = ctx.store.generate_temp_ssh_keypair(comment=f"{inst.display_name}-enroll")
        session_display_name = f"oci-enroll-{int(time.time())}"
        try:
            with ctx.presenter.status("Creating OCI Bastion Managed SSH session..."):
                resp = ctx.client.create_managed_ssh_session(
                    bastion_id=bastion["id"],
                    instance_id=inst.id,
                    target_os_username=plan["ssh_user"],
                    target_private_ip=inst.primary_private_ip or "",
                    ssh_pub_key_path=temp_pub,
                    session_ttl=plan["ttl_sec"],
                    display_name=session_display_name,
                )
            data_obj = resp.get("data") or {}
            session_id = ""
            # --wait-for-state SUCCEEDED returns a work-request object whose resources[] holds the session OCID
            for res in data_obj.get("resources") or []:
                ident = str(res.get("identifier") or "")
                if ident.startswith("ocid1.bastionsession.") or "session" in str(res.get("entity-type") or "").lower():
                    session_id = ident
                    break
            if not session_id:
                cand_id = str(data_obj.get("id") or "")
                if cand_id and "workrequest" not in cand_id.lower():
                    session_id = cand_id
            if not session_id:
                sessions = ctx.client.list_bastion_sessions(bastion["id"])
                matched = next(
                    (
                        s
                        for s in sessions
                        if s.get("display-name") == session_display_name and s.get("lifecycle-state") == "ACTIVE"
                    ),
                    None,
                )
                if matched:
                    session_id = str(matched.get("id") or "")
            session_data = ctx.client.get_bastion_session(session_id) if session_id else {}
            ssh_cmd = (session_data.get("ssh-metadata") or {}).get("command", "")
            return {
                "bastion": bastion,
                "session_id": session_id,
                "ssh_cmd": ssh_cmd,
                "temp_priv": temp_priv,
                "temp_pub": temp_pub,
            }
        except Exception:
            ctx.store.cleanup_temp_keypair(temp_priv)
            raise

    def sync_local(self, ctx: CommandContext, plan: Dict[str, Any], result: Dict[str, Any]) -> None:
        inst: ComputeInstance = plan["instance"]
        priv_path = result["temp_priv"]
        pub_path = result["temp_pub"]
        if plan["mode"] == "permanent":
            stem = ctx.store.format_vm_key_stem(
                shape_name=inst.shape,
                os_family=inst.image_name or inst.display_name,
                public_ip=inst.primary_public_ip,
            )
            priv_path, pub_path = ctx.store.finalize_vm_keypair(priv_path, pub_path, stem=stem)
            ctx.presenter.ok(f"Saved device-specific keypair: {priv_path} and {pub_path}")
            pub_line = pub_path.read_text(encoding="utf-8").strip()
            resolved_cmd = result["ssh_cmd"].replace("<privateKey>", f'"{priv_path}"')
            ctx.presenter.out.print(
                Panel(
                    f"1. Connect via Bastion Managed SSH:\n   {resolved_cmd}\n\n"
                    f"2. Append this workstation's key idempotently on the VM (keeps other devices intact):\n"
                    f"   grep -qxF '{pub_line}' ~/.ssh/authorized_keys || echo '{pub_line}' >> ~/.ssh/authorized_keys\n\n"
                    f"3. Delete temporary Bastion session when verified:\n"
                    f"   oci bastion session delete --session-id {result['session_id']} --force",
                    title="Permanent Device Key Enrollment Ready",
                    border_style="green",
                )
            )
        else:
            resolved_cmd = result["ssh_cmd"].replace("<privateKey>", f'"{priv_path}"')
            ctx.presenter.out.print(
                Panel(
                    f"Temporary Bastion SSH Command (expires in {plan['ttl_sec'] // 60} min):\n"
                    f"   {resolved_cmd}\n\n"
                    f"Ephemeral private key: {priv_path}\n"
                    "Delete the session and temp folder after finishing.",
                    title="Temporary Bastion Session Active",
                    border_style="cyan",
                )
            )


# =============================================================================
# [STORAGE] VOLUME AND BACKUP CRUD COMMANDS
# =============================================================================


def _list_all_volume_backups(client: OciCliClient, audit: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Collect active boot and block volume backups across all audited compartments."""
    comp_ids = list(
        dict.fromkeys(
            [c.get("id") for c in audit.get("compartments", []) if c.get("id")]
            or ([audit.get("tenancy_ocid")] if audit.get("tenancy_ocid") else [])
        )
    )
    backups: List[Dict[str, Any]] = []
    for cid in comp_ids:
        for b in _safe_call(
            lambda c=cid: client.run_json(["bv", "boot-volume-backup", "list", "--compartment-id", c, "--all"]).get(
                "data", []
            ),
            default=[],
        ):
            if str(b.get("lifecycle-state") or "").upper() == "TERMINATED":
                continue
            backups.append(
                {
                    "id": b["id"],
                    "kind": "BOOT",
                    "name": b.get("display-name") or b["id"],
                    "type": b.get("type") or "FULL",
                    "state": b.get("lifecycle-state") or "-",
                    "size_gb": int(b.get("size-in-gbs") or 0),
                    "unique_gb": int(b.get("unique-size-in-gbs") or 0),
                    "source_id": b.get("boot-volume-id") or "-",
                    "time_created": (b.get("time-created") or "")[:19],
                    "compartment_id": cid,
                }
            )
        for b in _safe_call(
            lambda c=cid: client.run_json(["bv", "backup", "list", "--compartment-id", c, "--all"]).get("data", []),
            default=[],
        ):
            if str(b.get("lifecycle-state") or "").upper() == "TERMINATED":
                continue
            backups.append(
                {
                    "id": b["id"],
                    "kind": "BLOCK",
                    "name": b.get("display-name") or b["id"],
                    "type": b.get("type") or "FULL",
                    "state": b.get("lifecycle-state") or "-",
                    "size_gb": int(b.get("size-in-gbs") or 0),
                    "unique_gb": int(b.get("unique-size-in-gbs") or 0),
                    "source_id": b.get("volume-id") or "-",
                    "time_created": (b.get("time-created") or "")[:19],
                    "compartment_id": cid,
                }
            )
    backups.sort(key=lambda x: x.get("time_created") or "", reverse=True)
    return backups


class CreateVolumeCommand(OciCommand):
    """Create a standalone OCI Block Volume (>= 50 GB) with quota guard and optional VM attachment."""

    name = "vol-create"
    display_title = "Create block volume"
    aliases = ("create-volume",)
    menu_group = "storage"
    crud_code = "C"
    order = 80
    summary = "Create a block volume (>= 50 GB) with free-pool quota guard"

    @classmethod
    def add_arguments(cls, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--compartment-id", default=None, help="Target compartment OCID")
        parser.add_argument("--ad", default=None, help="Availability Domain (full or short name)")
        parser.add_argument("--name", default=None, help="Block volume display name")
        parser.add_argument("--size-gb", type=int, default=None, help="Block volume size in GB (OCI min 50 GB)")
        parser.add_argument("--attach-instance-id", default=None, help="Optional same-AD VM OCID to attach immediately")
        parser.add_argument("--dry-run", action="store_true", help="Preview block volume creation without cloud changes")
        parser.add_argument("--yes", action="store_true", help="Skip confirmation prompt")

    def resolve_inputs(self, ctx: CommandContext) -> Dict[str, Any]:
        with ctx.presenter.status("Loading storage pool headroom, compartments, and ADs..."):
            audit, was_cached = _get_session_audit(ctx.client, months=1)
        ctx.presenter.render_always_free_dashboard(audit, is_cached=was_cached)
        snapshot = ctx.policy.build_quota_snapshot(audit)
        spare_free = max(0, snapshot.storage_free_limit_gb - snapshot.storage_used_gb)
        if spare_free < 50:
            ctx.presenter.warn(
                f"Always Free Storage Notice: Only {spare_free} GB remains in the {snapshot.storage_free_limit_gb} GB "
                "free pool, while OCI enforces a 50 GB minimum on standalone Block Volumes (creating one will exceed free quota)."
            )

        comps = list(audit.get("compartments") or [])
        comp_id = getattr(ctx.args, "compartment_id", None)
        comp_name = comp_id or "Root"
        if not comp_id:
            if not comps:
                comp_id = audit.get("tenancy_ocid")
                comp_name = "Root Tenancy"
            elif ctx.prompter.is_interactive:
                comp_opts = [(f"{c.get('name', c['id'])} ({c['id'][:28]}...)", (c["id"], c.get("name", c["id"]))) for c in comps]
                def_idx = next(
                    (i for i, c in enumerate(comps) if (c.get("name") or "").lower() in ("cmp-nonprod", "cmp-prod")),
                    0,
                )
                comp_id, comp_name = ctx.prompter.select_one(
                    "Select compartment for the new block volume:", comp_opts, default_index=def_idx, field_hint="--compartment-id"
                )
            else:
                comp_id = comps[0]["id"]
                comp_name = comps[0].get("name", comp_id)
        else:
            match_c = next((c for c in comps if c.get("id") == comp_id), None)
            if match_c:
                comp_name = match_c.get("name", comp_id)

        all_ads = list(audit.get("availability_domains") or [])
        qb = audit.get("quota_billing", {})
        anchor_ad = ctx.policy.resolve_fleet_anchor_ad(all_ads, qb.get("shapes", {}), qb.get("compute_limit_index", {}))
        ad_arg = getattr(ctx.args, "ad", None)
        if ad_arg:
            ad = next((a for a in all_ads if a == ad_arg or AlwaysFreePolicyEngine.format_ad_short(a) == ad_arg), ad_arg)
        elif ctx.prompter.is_interactive and all_ads:
            ad_opts = [
                (
                    f"{AlwaysFreePolicyEngine.format_ad_short(a)}" + (" (Guided Fleet Anchor AD)" if a == anchor_ad else ""),
                    a,
                )
                for a in all_ads
            ]
            def_ad_idx = all_ads.index(anchor_ad) if anchor_ad in all_ads else 0
            ad = ctx.prompter.select_one(
                "Select Availability Domain (block volumes attach only within the same AD):",
                ad_opts,
                default_index=def_ad_idx,
                field_hint="--ad",
            )
        elif anchor_ad or all_ads:
            ad = anchor_ad or all_ads[0]
        else:
            raise OciPermanentApiError([], 1, "No Availability Domains found in tenancy audit.")

        vol_name = getattr(ctx.args, "name", None)
        if not vol_name:
            if ctx.prompter.is_interactive:
                vol_name = ctx.prompter.text_validated(
                    "Block volume display name:",
                    lambda s: True if s.strip() else "Display name is required.",
                    default="vol-data-01",
                    field_hint="--name",
                )
            else:
                vol_name = "vol-data-01"

        size_gb = getattr(ctx.args, "size_gb", None)
        if size_gb is None:
            if ctx.prompter.is_interactive:
                size_str = ctx.prompter.text_validated(
                    "Block volume size in GB (OCI minimum 50 GB):",
                    lambda v: True if (v.strip().isdigit() and int(v.strip()) >= 50) else "Must be an integer >= 50 GB.",
                    default="50",
                    field_hint="--size-gb",
                )
                size_gb = int(size_str)
            else:
                size_gb = 50
        if size_gb < 50:
            raise OciPermanentApiError([], 1, f"Invalid block volume size {size_gb} GB (OCI minimum is 50 GB).")

        attach_vm: Optional[ComputeInstance] = None
        active_vms = [i for i in audit.get("instances", ()) if i.state not in ("TERMINATED", "TERMINATING")]
        attach_id = getattr(ctx.args, "attach_instance_id", None)
        if attach_id:
            attach_vm = next((i for i in active_vms if i.id == attach_id), None)
            if not attach_vm:
                raise OciPermanentApiError([], 1, f"Attach target instance not found: {attach_id}")
            if attach_vm.availability_domain != ad:
                raise OciPermanentApiError(
                    [],
                    1,
                    f"Cannot attach volume in {AlwaysFreePolicyEngine.format_ad_short(ad)} to '{attach_vm.display_name}' "
                    f"in {AlwaysFreePolicyEngine.format_ad_short(attach_vm.availability_domain)} (OCI requires same AD).",
                )
        elif ctx.prompter.is_interactive and active_vms:
            vm_opts: List[Tuple[str, Optional[ComputeInstance]]] = [("(Leave detached - attach later)", None)]
            vm_dis: List[Optional[str]] = [None]
            for vm in active_vms:
                vm_ad_s = AlwaysFreePolicyEngine.format_ad_short(vm.availability_domain)
                vm_opts.append((f"{vm.display_name} [{vm.state}] ({vm_ad_s} | {vm.shape})", vm))
                vm_dis.append(
                    None
                    if vm.availability_domain == ad
                    else f"different AD ({vm_ad_s} != {AlwaysFreePolicyEngine.format_ad_short(ad)})"
                )
            attach_vm = ctx.prompter.select_one(
                "Optionally attach new block volume to a same-AD VM (paravirtualized):",
                vm_opts,
                default_index=0,
                disabled_reasons=vm_dis,
            )

        return {
            "compartment_id": comp_id,
            "compartment_name": comp_name,
            "ad": ad,
            "name": vol_name,
            "size_gb": size_gb,
            "attach_vm": attach_vm,
            "snapshot": snapshot,
        }

    def frame_quota(self, ctx: CommandContext, plan: Dict[str, Any]) -> None:
        tag_text, tag_style, tag_detail = ctx.policy.evaluate_quota_tag(
            plan["snapshot"], add_storage_gb=plan["size_gb"]
        )
        att_lbl = (
            f"{plan['attach_vm'].display_name} (paravirtualized)"
            if plan["attach_vm"] is not None
            else "(none - leave detached)"
        )
        ctx.presenter.out.print(
            Panel(
                f"Compartment : {plan['compartment_name']}\n"
                f"AD          : {AlwaysFreePolicyEngine.format_ad_short(plan['ad'])}\n"
                f"Volume Name : {plan['name']} ({plan['size_gb']} GB Block Volume)\n"
                f"Attach VM   : {att_lbl}\n"
                f"Quota Tag   : [{tag_style}]{tag_text}[/{tag_style}] {tag_detail}",
                title="Planned Block Volume Creation",
                border_style="yellow" if tag_style == "red" else "cyan",
            )
        )

    def confirm_or_dry_run(self, ctx: CommandContext, plan: Dict[str, Any]) -> bool:
        if getattr(ctx.args, "dry_run", False):
            ctx.presenter.info("[DRY-RUN] Preview complete. No block volume created.")
            return False
        if getattr(ctx.args, "yes", False):
            return True
        within_free = (plan["snapshot"].storage_used_gb + plan["size_gb"]) <= plan["snapshot"].storage_free_limit_gb
        return ctx.prompter.confirm(
            f"Create {plan['size_gb']} GB block volume '{plan['name']}' now?",
            default=within_free,
        )

    def apply_cloud(self, ctx: CommandContext, plan: Dict[str, Any]) -> int:
        with ctx.presenter.status(f"Creating {plan['size_gb']} GB block volume '{plan['name']}'..."):
            vol = ctx.client.run_json(
                [
                    "bv",
                    "volume",
                    "create",
                    "--compartment-id",
                    plan["compartment_id"],
                    "--availability-domain",
                    plan["ad"],
                    "--display-name",
                    plan["name"],
                    "--size-in-gbs",
                    str(plan["size_gb"]),
                    "--wait-for-state",
                    "AVAILABLE",
                ],
                timeout=300,
            ).get("data", {})
        vol_id = vol.get("id", "")
        ctx.presenter.ok(f"Created block volume '{plan['name']}' ({vol_id}).")
        if plan["attach_vm"] is not None and vol_id:
            vm: ComputeInstance = plan["attach_vm"]
            with ctx.presenter.status(f"Attaching '{plan['name']}' to '{vm.display_name}' (paravirtualized)..."):
                ctx.client.run_json(
                    [
                        "compute",
                        "volume-attachment",
                        "attach",
                        "--type",
                        "paravirtualized",
                        "--instance-id",
                        vm.id,
                        "--volume-id",
                        vol_id,
                        "--wait-for-state",
                        "ATTACHED",
                    ],
                    timeout=300,
                )
            ctx.presenter.ok(f"Attached '{plan['name']}' to '{vm.display_name}'.")
            ctx.presenter.out.print(
                Panel(
                    "lsblk\n"
                    "sudo mkfs.ext4 /dev/sdb\n"
                    "sudo mkdir -p /mnt/data && sudo mount /dev/sdb /mnt/data",
                    title="Format and Mount Inside Guest OS (Verify Device Path With lsblk First)",
                    border_style="green",
                )
            )
        return 0


class VolumeBackupCommand(OciCommand):
    """List, create FULL backups, or delete Boot and Block Volume backups within the 5 Always Free cap."""

    name = "vol-backup"
    display_title = "Manage volume backups"
    aliases = ("backup-volume", "vol-backups")
    menu_group = "storage"
    crud_code = "C"
    order = 85
    summary = "List, create FULL, or delete boot/block backups (5 free)"

    @classmethod
    def add_arguments(cls, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--action", choices=["list", "create", "delete"], default=None, help="Backup operation")
        parser.add_argument("--volume-id", default=None, help="Source Boot or Block Volume OCID (for create)")
        parser.add_argument("--backup-id", default=None, help="Target Boot or Block Volume Backup OCID (for delete)")
        parser.add_argument("--name", default=None, help="Backup display name")
        parser.add_argument("--type", dest="backup_type", choices=["FULL", "INCREMENTAL"], default="FULL", help="Backup type")
        parser.add_argument("--dry-run", action="store_true", help="Preview without creating or deleting backups")
        parser.add_argument("--yes", action="store_true", help="Skip confirmation prompt")

    def resolve_inputs(self, ctx: CommandContext) -> Dict[str, Any]:
        with ctx.presenter.status("Discovering live volumes and volume backups..."):
            audit, _ = _get_session_audit(ctx.client, months=1)
            backups = _list_all_volume_backups(ctx.client, audit)
        volumes: List[VolumeRecord] = [v for v in audit.get("volumes", ()) if str(v.state or "").upper() != "TERMINATED"]

        action = getattr(ctx.args, "action", None)
        if not action:
            if not ctx.prompter.is_interactive:
                action = "list"
            else:
                create_dis = "no active volumes found" if not volumes else None
                delete_dis = "no volume backups found" if not backups else None
                action = ctx.prompter.select_one(
                    f"Select volume backup operation ({len(backups)}/5 Always Free backups used):",
                    [
                        (f"List boot and block volume backups ({len(backups)}/5 free)", "list"),
                        ("Create FULL backup of a boot or block volume", "create"),
                        ("Delete an existing volume backup", "delete"),
                    ],
                    default_index=0,
                    disabled_reasons=[None, create_dis, delete_dis],
                )

        if action == "list":
            return {"mode": "list", "backups": backups}

        if action == "create":
            if not volumes:
                return {"mode": "noop", "message": "No boot or block volumes found to back up."}
            vol_id = getattr(ctx.args, "volume_id", None)
            if vol_id:
                vol = next((v for v in volumes if v.id == vol_id), None)
                if not vol:
                    raise OciPermanentApiError([], 1, f"Volume OCID not found: {vol_id}")
            else:
                vol_opts = [
                    (
                        f"[{v.volume_type:<5}] {v.name} ({v.size_gb} GB | {v.attachment} | "
                        f"{AlwaysFreePolicyEngine.format_ad_short(v.ad)})",
                        v,
                    )
                    for v in volumes
                ]
                vol = ctx.prompter.select_one("Select volume to back up:", vol_opts, field_hint="--volume-id")
            btype = getattr(ctx.args, "backup_type", None) or "FULL"
            ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M")
            default_bname = f"{re.sub(r'[^a-zA-Z0-9._-]+', '-', vol.name).strip('-')}-{ts}"
            bname = getattr(ctx.args, "name", None)
            if not bname:
                bname = (
                    ctx.prompter.text_validated(
                        "Backup display name:",
                        lambda s: True if s.strip() else "Backup name is required.",
                        default=default_bname,
                        field_hint="--name",
                    )
                    if ctx.prompter.is_interactive
                    else default_bname
                )
            return {"mode": "create", "volume": vol, "backup_name": bname, "backup_type": btype, "backup_count": len(backups)}

        # delete
        if not backups:
            return {"mode": "noop", "message": "No boot or block volume backups found to delete."}
        bid = getattr(ctx.args, "backup_id", None)
        if bid:
            target = next((b for b in backups if b["id"] == bid), None)
            if not target:
                raise OciPermanentApiError([], 1, f"Volume backup OCID not found: {bid}")
        else:
            b_opts = [
                (
                    f"[{b['kind']:<5}] {b['name']} ({b['type']} | {b['size_gb']} GB | {b['state']} | {b['time_created']})",
                    b,
                )
                for b in backups
            ]
            target = ctx.prompter.select_one("Select volume backup to permanently delete:", b_opts, field_hint="--backup-id")
        return {"mode": "delete", "backup": target, "backup_count": len(backups)}

    def confirm_or_dry_run(self, ctx: CommandContext, plan: Dict[str, Any]) -> bool:
        if plan["mode"] == "noop":
            ctx.presenter.ok(plan["message"])
            return False
        if plan["mode"] == "list":
            return True
        if plan["mode"] == "create":
            vol: VolumeRecord = plan["volume"]
            cnt = plan["backup_count"]
            over_free = cnt >= 5
            if over_free:
                ctx.presenter.warn(
                    f"Always Free Backup Notice: Tenancy already has {cnt}/5 Always Free volume backups. "
                    "Creating another backup may incur Block Volume backup storage charges."
                )
            ctx.presenter.out.print(
                Panel(
                    f"Source Volume : [{vol.volume_type}] {vol.name} ({vol.size_gb} GB)\n"
                    f"Backup Name   : {plan['backup_name']}\n"
                    f"Backup Type   : {plan['backup_type']} (Crash-consistent disk snapshot)\n"
                    f"Backup Quota  : {cnt}/5 -> {cnt + 1}/5 Always Free backups\n"
                    f"Notice        : Stop stateful DB containers or run logical dumps (pg_dump) for app consistency.",
                    title="Planned Volume Backup Creation",
                    border_style="yellow" if over_free else "cyan",
                )
            )
            if getattr(ctx.args, "dry_run", False):
                ctx.presenter.info("[DRY-RUN] Preview complete. No backup created.")
                return False
            if getattr(ctx.args, "yes", False):
                return True
            return ctx.prompter.confirm(f"Create {plan['backup_type']} backup '{plan['backup_name']}' now?", default=(not over_free))

        b = plan["backup"]
        ctx.presenter.out.print(
            Panel(
                f"Backup Kind : {b['kind']} Volume Backup\n"
                f"Backup Name : [bold red]{b['name']}[/bold red]\n"
                f"Size / Type : {b['size_gb']} GB ({b['type']})\n"
                f"Backup OCID : {b['id']}",
                title="Permanent Volume Backup Deletion Preview",
                border_style="red",
            )
        )
        if getattr(ctx.args, "dry_run", False):
            ctx.presenter.info("[DRY-RUN] Preview complete. Backup untouched.")
            return False
        if getattr(ctx.args, "yes", False):
            return True
        return ctx.prompter.confirm(f"Permanently delete volume backup '{b['name']}'?", default=False)

    def apply_cloud(self, ctx: CommandContext, plan: Dict[str, Any]) -> int:
        if plan["mode"] == "list":
            backups = plan["backups"]
            tbl = Table(
                title=f"Boot & Block Volume Backups ({len(backups)}/5 Always Free)",
                box=box.SIMPLE_HEAD,
                padding=(0, 1),
            )
            tbl.add_column("Kind", no_wrap=True)
            tbl.add_column("Backup Name", style="bold")
            tbl.add_column("Type", no_wrap=True)
            tbl.add_column("Size", justify="right", no_wrap=True)
            tbl.add_column("State", no_wrap=True)
            tbl.add_column("Created", no_wrap=True)
            tbl.add_column("Backup OCID", overflow="fold")
            for b in backups:
                tbl.add_row(b["kind"], b["name"], b["type"], f"{b['size_gb']} GB", b["state"], b["time_created"], b["id"])
            if not backups:
                tbl.add_row("-", "[dim](no volume backups found)[/dim]", "-", "-", "-", "-", "-")
            ctx.presenter.out.print(tbl)
            return 0

        if plan["mode"] == "create":
            vol: VolumeRecord = plan["volume"]
            if vol.volume_type == "BOOT":
                cmd = [
                    "bv",
                    "boot-volume-backup",
                    "create",
                    "--boot-volume-id",
                    vol.id,
                    "--type",
                    plan["backup_type"],
                    "--display-name",
                    plan["backup_name"],
                    "--wait-for-state",
                    "AVAILABLE",
                ]
            else:
                cmd = [
                    "bv",
                    "backup",
                    "create",
                    "--volume-id",
                    vol.id,
                    "--type",
                    plan["backup_type"],
                    "--display-name",
                    plan["backup_name"],
                    "--wait-for-state",
                    "AVAILABLE",
                ]
            with ctx.presenter.status(f"Creating {plan['backup_type']} backup '{plan['backup_name']}'..."):
                res = ctx.client.run_json(cmd, timeout=600).get("data", {})
            ctx.presenter.ok(f"Created {vol.volume_type} volume backup '{plan['backup_name']}' ({res.get('id', '')}).")
            return 0

        b = plan["backup"]
        if b["kind"] == "BOOT":
            cmd = [
                "bv",
                "boot-volume-backup",
                "delete",
                "--boot-volume-backup-id",
                b["id"],
                "--force",
                "--wait-for-state",
                "TERMINATED",
            ]
        else:
            cmd = [
                "bv",
                "backup",
                "delete",
                "--volume-backup-id",
                b["id"],
                "--force",
                "--wait-for-state",
                "TERMINATED",
            ]
        with ctx.presenter.status(f"Deleting volume backup '{b['name']}'..."):
            ctx.client.run_json(cmd, timeout=300)
        ctx.presenter.ok(f"Deleted {b['kind']} volume backup '{b['name']}'.")
        return 0


class VolumeResizeCommand(OciCommand):
    """Expand a Boot or Block Volume online within the 200 GB Always Free storage pool."""

    name = "vol-resize"
    display_title = "Resize volume"
    aliases = ("vm-boot-resize", "vm-resize-bv")
    menu_group = "storage"
    crud_code = "U"
    order = 90
    summary = "Expand a boot or block volume online within the 200 GB pool"

    @classmethod
    def add_arguments(cls, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--instance-id", default=None, help="Target VM OCID (resolves its attached boot volume)")
        parser.add_argument("--volume-id", default=None, help="Target Boot or Block Volume OCID")
        parser.add_argument("--size-gb", type=int, default=None, help="New volume size in GB (>= 50 and > current)")
        parser.add_argument("--dry-run", action="store_true", help="Preview storage impact without resizing")
        parser.add_argument("--yes", action="store_true", help="Skip confirmation prompt")

    def resolve_inputs(self, ctx: CommandContext) -> Dict[str, Any]:
        with ctx.presenter.status("Loading boot/block volumes and storage quota..."):
            audit, was_cached = _get_session_audit(ctx.client, months=1)
        ctx.presenter.render_always_free_dashboard(audit, is_cached=was_cached)
        snapshot = ctx.policy.build_quota_snapshot(audit)
        instances: List[ComputeInstance] = list(audit.get("instances", ()))
        volumes: List[VolumeRecord] = [v for v in audit.get("volumes", ()) if str(v.state or "").upper() != "TERMINATED"]

        vol_id_arg = getattr(ctx.args, "volume_id", None)
        inst_id_arg = getattr(ctx.args, "instance_id", None)
        inst: Optional[ComputeInstance] = None
        target_vol: Optional[VolumeRecord] = None
        bv_raw: Optional[Dict[str, Any]] = None

        if vol_id_arg:
            target_vol = next((v for v in volumes if v.id == vol_id_arg), None)
            if not target_vol:
                raise OciPermanentApiError([], 1, f"Volume OCID not found: {vol_id_arg}")
            if target_vol.owner_instance_id:
                inst = next((i for i in instances if i.id == target_vol.owner_instance_id), None)
        elif inst_id_arg or (not volumes and instances):
            inst = _select_instance(ctx, "Select VM whose boot volume to expand:", instances=instances)
            bv_raw = ctx.client.get_instance_boot_volume(inst.compartment_id, inst.availability_domain, inst.id)
            if not bv_raw:
                raise OciPermanentApiError([], 1, f"Could not resolve attached boot volume for '{inst.display_name}'.")
            target_vol = VolumeRecord(
                id=bv_raw["id"],
                volume_type="BOOT",
                name=bv_raw.get("display-name") or f"{inst.display_name} (Boot Volume)",
                size_gb=int(bv_raw.get("size-in-gbs") or 47),
                vpu=bv_raw.get("vpus-per-gb"),
                state=bv_raw.get("lifecycle-state") or "AVAILABLE",
                owner_instance_id=inst.id,
                owner_instance_name=inst.display_name,
                attachment="ATTACHED",
                ad=inst.availability_domain,
                compartment_id=inst.compartment_id,
            )
        else:
            if not volumes:
                raise UserCancelled("No boot or block volumes found to resize.")
            vol_opts: List[Tuple[str, VolumeRecord]] = []
            vol_dis: List[Optional[str]] = []
            for v in volumes:
                owner_lbl = f"VM: {v.owner_instance_name}" if v.owner_instance_name else "UNUSED (ORPHAN)"
                vol_opts.append(
                    (
                        f"[{v.volume_type:<5}] {v.name} ({v.size_gb} GB | {owner_lbl} | "
                        f"{AlwaysFreePolicyEngine.format_ad_short(v.ad)})",
                        v,
                    )
                )
                vol_dis.append(None if str(v.state or "").upper() == "AVAILABLE" else f"state: {v.state}")
            target_vol = ctx.prompter.select_one(
                "Select boot or block volume to expand online:",
                vol_opts,
                default_index=0,
                disabled_reasons=vol_dis,
                field_hint="--volume-id or --instance-id",
            )
            if target_vol.owner_instance_id:
                inst = next((i for i in instances if i.id == target_vol.owner_instance_id), None)

        cur_gb = target_vol.size_gb or 47
        spare_free = max(0, snapshot.storage_free_limit_gb - snapshot.storage_used_gb)
        suggested = max(50, cur_gb + spare_free) if spare_free > 0 else max(50, cur_gb + 10)
        ctx.presenter.info(
            f"Current {target_vol.volume_type} volume: {cur_gb} GB | Pool usage: "
            f"{snapshot.storage_used_gb}/{snapshot.storage_free_limit_gb} GB ({spare_free} GB free headroom)"
        )

        new_gb = getattr(ctx.args, "size_gb", None)
        if new_gb is None:
            val_str = ctx.prompter.text_validated(
                f"Target volume size in GB (>= 50 and > {cur_gb}):",
                lambda v: (
                    True
                    if (v.strip().isdigit() and int(v.strip()) >= 50 and int(v.strip()) > cur_gb)
                    else f"Must be an integer >= 50 and strictly greater than {cur_gb}."
                ),
                default=str(suggested),
                field_hint="--size-gb",
            )
            new_gb = int(val_str)
        if new_gb < 50 or new_gb <= cur_gb:
            raise OciPermanentApiError([], 1, f"Invalid target size {new_gb} GB (must be >= 50 and > {cur_gb}).")
        return {
            "instance": inst,
            "volume": target_vol,
            "boot_volume": bv_raw or {"id": target_vol.id, "size-in-gbs": cur_gb},
            "current_gb": cur_gb,
            "target_gb": new_gb,
            "snapshot": snapshot,
        }

    def frame_quota(self, ctx: CommandContext, plan: Dict[str, Any]) -> None:
        vol: VolumeRecord = plan["volume"]
        delta = plan["target_gb"] - plan["current_gb"]
        tag_text, tag_style, tag_detail = ctx.policy.evaluate_quota_tag(plan["snapshot"], add_storage_gb=delta)
        owner_lbl = plan["instance"].display_name if plan.get("instance") else (vol.owner_instance_name or "UNUSED (ORPHAN)")
        ctx.presenter.out.print(
            Panel(
                f"Volume      : [{vol.volume_type}] {vol.name}\n"
                f"Owner VM    : {owner_lbl}\n"
                f"Volume OCID : {vol.id}\n"
                f"Resize      : {plan['current_gb']} GB -> {plan['target_gb']} GB (+{delta} GB, IRREVERSIBLE)\n"
                f"Quota Tag   : [{tag_style}]{tag_text}[/{tag_style}] {tag_detail}",
                title="Planned Online Volume Expansion",
                border_style="yellow",
            )
        )

    def confirm_or_dry_run(self, ctx: CommandContext, plan: Dict[str, Any]) -> bool:
        if getattr(ctx.args, "dry_run", False):
            ctx.presenter.info("[DRY-RUN] Preview complete. Volume unchanged.")
            return False
        if getattr(ctx.args, "yes", False):
            return True
        return ctx.prompter.confirm(
            f"Permanently expand {plan['volume'].volume_type} volume to {plan['target_gb']} GB (cannot be shrunk later)?",
            default=False,
        )

    def apply_cloud(self, ctx: CommandContext, plan: Dict[str, Any]) -> int:
        vol: VolumeRecord = plan["volume"]
        if vol.volume_type == "BOOT":
            cmd = [
                "bv",
                "boot-volume",
                "update",
                "--boot-volume-id",
                vol.id,
                "--size-in-gbs",
                str(plan["target_gb"]),
                "--wait-for-state",
                "AVAILABLE",
            ]
        else:
            cmd = [
                "bv",
                "volume",
                "update",
                "--volume-id",
                vol.id,
                "--size-in-gbs",
                str(plan["target_gb"]),
                "--wait-for-state",
                "AVAILABLE",
            ]
        with ctx.presenter.status(f"Expanding {vol.volume_type} volume to {plan['target_gb']} GB..."):
            ctx.client.run_json(cmd, timeout=300)
        ctx.presenter.ok(f"Expanded {vol.volume_type} volume '{vol.name}' to {plan['target_gb']} GB in OCI.")
        if vol.volume_type == "BOOT":
            inst = plan.get("instance")
            hint_str = ((inst.image_name or inst.display_name) if inst else vol.name).lower()
            is_ubuntu = "ubuntu" in hint_str
            guest_cmd = (
                "sudo apt-get update && sudo apt-get install -y cloud-guest-utils\n"
                "sudo growpart /dev/sda 1 && sudo resize2fs /dev/sda1"
                if is_ubuntu
                else "sudo /usr/libexec/oci-growfs -y"
            )
        else:
            guest_cmd = (
                "lsblk\n"
                "sudo resize2fs /dev/sdb    # ext4 filesystem\n"
                "# or: sudo xfs_growfs /mnt/data   # XFS filesystem"
            )
        ctx.presenter.out.print(
            Panel(guest_cmd, title="Run Inside Guest OS to Grow Filesystem", border_style="green")
        )
        return 0


VmResizeBootVolumeCommand = VolumeResizeCommand


class VolumeAttachCommand(OciCommand):
    """Attach a detached block volume to a same-AD VM or safely detach an attached block volume."""

    name = "vol-attach"
    display_title = "Attach or detach volume"
    aliases = ("vol-detach",)
    menu_group = "storage"
    crud_code = "U"
    order = 95
    summary = "Attach a block volume to a same-AD VM or detach it safely"

    @classmethod
    def add_arguments(cls, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--action", choices=["attach", "detach"], default=None, help="Attach or detach operation")
        parser.add_argument("--volume-id", default=None, help="Target Block Volume OCID")
        parser.add_argument("--instance-id", default=None, help="Target same-AD VM OCID (for attach)")
        parser.add_argument("--read-only", action="store_true", help="Attach block volume as read-only")
        parser.add_argument("--dry-run", action="store_true", help="Preview attachment change without modifying cloud state")
        parser.add_argument("--yes", action="store_true", help="Skip confirmation prompt")

    def resolve_inputs(self, ctx: CommandContext) -> Dict[str, Any]:
        with ctx.presenter.status("Checking block volumes and same-AD compute instances..."):
            audit, _ = _get_session_audit(ctx.client, months=1)
        state = evaluate_block_volume_attach_state(audit.get("volumes", ()), audit.get("instances", ()))
        action = getattr(ctx.args, "action", None)
        if not action:
            if state["attach_disabled_reason"] and state["detach_disabled_reason"]:
                return {
                    "mode": "noop",
                    "message": (
                        "No block volumes available to attach or detach "
                        f"({state['attach_disabled_reason']}; {state['detach_disabled_reason']}). "
                        "Use [C] Create block volume (vol-create) first."
                    ),
                }
            action = ctx.prompter.select_one(
                "Select block volume attachment operation:",
                [
                    ("Attach detached block volume to a same-AD VM (paravirtualized)", "attach"),
                    ("Detach an attached block volume from a VM", "detach"),
                ],
                default_index=0,
                disabled_reasons=[state["attach_disabled_reason"], state["detach_disabled_reason"]],
                field_hint="--action",
            )

        if action == "attach":
            vol_id = getattr(ctx.args, "volume_id", None)
            if vol_id:
                vol = next((v for v in state["detached_blocks"] if v.id == vol_id), None)
                if not vol:
                    raise OciPermanentApiError([], 1, f"Detached block volume OCID not found: {vol_id}")
            else:
                vol_opts: List[Tuple[str, VolumeRecord]] = []
                vol_dis: List[Optional[str]] = []
                for v in state["detached_blocks"]:
                    ad_s = AlwaysFreePolicyEngine.format_ad_short(v.ad)
                    vol_opts.append((f"{v.name} ({v.size_gb} GB | {ad_s})", v))
                    vol_dis.append(None if state["vms_by_ad"].get(v.ad) else f"no active VM in {ad_s}")
                vol = ctx.prompter.select_one(
                    "Select detached block volume to attach:",
                    vol_opts,
                    default_index=0,
                    disabled_reasons=vol_dis,
                    field_hint="--volume-id",
                )
            inst_id = getattr(ctx.args, "instance_id", None)
            if inst_id:
                vm = next((i for i in state["active_vms"] if i.id == inst_id), None)
                if not vm:
                    raise OciPermanentApiError([], 1, f"Active VM OCID not found: {inst_id}")
                if vm.availability_domain != vol.ad:
                    raise OciPermanentApiError(
                        [],
                        1,
                        f"Cross-AD attach blocked: volume is in {AlwaysFreePolicyEngine.format_ad_short(vol.ad)} "
                        f"while '{vm.display_name}' is in {AlwaysFreePolicyEngine.format_ad_short(vm.availability_domain)}.",
                    )
            else:
                vm_opts: List[Tuple[str, ComputeInstance]] = []
                vm_dis: List[Optional[str]] = []
                for i in state["active_vms"]:
                    i_ad = AlwaysFreePolicyEngine.format_ad_short(i.availability_domain)
                    vm_opts.append((f"{i.display_name} [{i.state}] ({i_ad} | {i.shape})", i))
                    vm_dis.append(
                        None
                        if i.availability_domain == vol.ad
                        else f"different AD ({i_ad} != {AlwaysFreePolicyEngine.format_ad_short(vol.ad)})"
                    )
                vm = ctx.prompter.select_one(
                    f"Select same-AD VM to attach '{vol.name}':",
                    vm_opts,
                    default_index=0,
                    disabled_reasons=vm_dis,
                    field_hint="--instance-id",
                )
            return {
                "mode": "attach",
                "volume": vol,
                "instance": vm,
                "read_only": bool(getattr(ctx.args, "read_only", False)),
            }

        # detach
        vol_id = getattr(ctx.args, "volume_id", None)
        if vol_id:
            vol = next((v for v in state["attached_blocks"] if v.id == vol_id), None)
            if not vol:
                raise OciPermanentApiError([], 1, f"Attached block volume OCID not found: {vol_id}")
        else:
            if not state["attached_blocks"]:
                return {"mode": "noop", "message": "No attached block volumes found to detach."}
            vol_opts = [
                (
                    f"{v.name} ({v.size_gb} GB | VM: {v.owner_instance_name or v.owner_instance_id} | "
                    f"{AlwaysFreePolicyEngine.format_ad_short(v.ad)})",
                    v,
                )
                for v in state["attached_blocks"]
            ]
            vol = ctx.prompter.select_one(
                "Select attached block volume to detach:", vol_opts, field_hint="--volume-id"
            )
        atts = ctx.client.run_json(
            [
                "compute",
                "volume-attachment",
                "list",
                "--compartment-id",
                vol.compartment_id or audit.get("tenancy_ocid", ""),
                "--volume-id",
                vol.id,
            ]
        ).get("data", [])
        active_att = next((a for a in atts if a.get("lifecycle-state") == "ATTACHED"), None)
        if not active_att:
            raise OciPermanentApiError([], 1, f"No active volume attachment record found for '{vol.name}'.")
        return {"mode": "detach", "volume": vol, "attachment_id": active_att["id"]}

    def confirm_or_dry_run(self, ctx: CommandContext, plan: Dict[str, Any]) -> bool:
        if plan["mode"] == "noop":
            ctx.presenter.ok(plan["message"])
            return False
        vol: VolumeRecord = plan["volume"]
        if plan["mode"] == "attach":
            vm: ComputeInstance = plan["instance"]
            ctx.presenter.out.print(
                Panel(
                    f"Volume      : {vol.name} ({vol.size_gb} GB | {AlwaysFreePolicyEngine.format_ad_short(vol.ad)})\n"
                    f"Target VM   : {vm.display_name} ({vm.id})\n"
                    f"Attachment  : paravirtualized (read_only={plan['read_only']})",
                    title="Planned Block Volume Attachment",
                    border_style="cyan",
                )
            )
            if getattr(ctx.args, "dry_run", False):
                ctx.presenter.info("[DRY-RUN] Preview complete. Volume not attached.")
                return False
            if getattr(ctx.args, "yes", False):
                return True
            return ctx.prompter.confirm(f"Attach '{vol.name}' to '{vm.display_name}' now?", default=True)

        ctx.presenter.warn(
            "Guest Filesystem Safety: Unmount the volume inside the guest OS (sudo umount /mnt/...) "
            "before detaching to prevent filesystem corruption."
        )
        ctx.presenter.out.print(
            Panel(
                f"Volume        : {vol.name} ({vol.size_gb} GB)\n"
                f"Current VM    : {vol.owner_instance_name or vol.owner_instance_id}\n"
                f"Attachment ID : {plan['attachment_id']}",
                title="Planned Block Volume Detachment",
                border_style="yellow",
            )
        )
        if getattr(ctx.args, "dry_run", False):
            ctx.presenter.info("[DRY-RUN] Preview complete. Volume remains attached.")
            return False
        if getattr(ctx.args, "yes", False):
            return True
        return ctx.prompter.confirm(f"Detach '{vol.name}' from '{vol.owner_instance_name or 'VM'}' now?", default=False)

    def apply_cloud(self, ctx: CommandContext, plan: Dict[str, Any]) -> int:
        vol: VolumeRecord = plan["volume"]
        if plan["mode"] == "attach":
            vm: ComputeInstance = plan["instance"]
            cmd = [
                "compute",
                "volume-attachment",
                "attach",
                "--type",
                "paravirtualized",
                "--instance-id",
                vm.id,
                "--volume-id",
                vol.id,
                "--wait-for-state",
                "ATTACHED",
            ]
            if plan["read_only"]:
                cmd.extend(["--is-read-only", "true"])
            with ctx.presenter.status(f"Attaching '{vol.name}' to '{vm.display_name}'..."):
                ctx.client.run_json(cmd, timeout=300)
            ctx.presenter.ok(f"Attached '{vol.name}' to '{vm.display_name}'.")
            return 0

        with ctx.presenter.status(f"Detaching '{vol.name}'..."):
            ctx.client.run_json(
                [
                    "compute",
                    "volume-attachment",
                    "detach",
                    "--volume-attachment-id",
                    plan["attachment_id"],
                    "--force",
                    "--wait-for-state",
                    "SUCCEEDED",
                ],
                timeout=300,
            )
        ctx.presenter.ok(f"Detached '{vol.name}'. It can now be attached to another same-AD VM or deleted via vol-delete.")
        return 0


class DeleteVolumeCommand(OciCommand):
    """Permanently delete an unused (orphan) Boot or Block Volume to reclaim Always Free storage quota."""

    name = "vol-delete"
    display_title = "Delete volume"
    aliases = ("delete-volume", "delete-bv")
    menu_group = "storage"
    crud_code = "D"
    order = 100
    summary = "Delete an unused (orphan) boot or block volume to free quota"

    @classmethod
    def add_arguments(cls, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--volume-id", default=None, help="Target unused Boot or Block Volume OCID")
        parser.add_argument("--dry-run", action="store_true", help="Preview storage reclamation without deleting")
        parser.add_argument("--yes", action="store_true", help="Skip typed volume-name confirmation")

    def resolve_inputs(self, ctx: CommandContext) -> Dict[str, Any]:
        with ctx.presenter.status("Scanning boot and block volumes for unused (orphan) disks..."):
            audit, was_cached = _get_session_audit(ctx.client, months=1)
        ctx.presenter.render_always_free_dashboard(audit, is_cached=was_cached)
        volumes: List[VolumeRecord] = list(audit.get("volumes", ()))
        orphans, ordered_entries = classify_volume_deletion_eligibility(volumes)

        vol_id_arg = getattr(ctx.args, "volume_id", None)
        if vol_id_arg:
            match = next(((v, dis) for v, dis in ordered_entries if v.id == vol_id_arg), None)
            if not match:
                raise OciPermanentApiError([], 1, f"Volume OCID not found: {vol_id_arg}")
            vol, dis_reason = match
            if dis_reason is not None:
                raise OciPermanentApiError(
                    [],
                    1,
                    f"Deletion blocked by safety policy: '{vol.name}' is {dis_reason}.",
                )
            return {"mode": "delete", "volume": vol, "audit": audit}

        if not orphans:
            return {
                "mode": "noop",
                "message": "No unused (orphan) boot or block volumes found. All active volumes are attached to VMs.",
            }

        opts: List[Tuple[str, VolumeRecord]] = []
        dis_reasons: List[Optional[str]] = []
        for v, dis in ordered_entries:
            ad_s = AlwaysFreePolicyEngine.format_ad_short(v.ad)
            st_lbl = "UNUSED (ORPHAN)" if dis is None else f"ATTACHED: {v.owner_instance_name or '-'}"
            opts.append((f"[{v.volume_type:<5}] {v.name} ({v.size_gb} GB | {ad_s} | {st_lbl} | {v.id[-12:]})", v))
            dis_reasons.append(dis)

        chosen = ctx.prompter.select_one(
            "Select unused (orphan) boot or block volume to permanently delete:",
            opts,
            default_index=0,
            disabled_reasons=dis_reasons,
            field_hint="--volume-id",
        )
        return {"mode": "delete", "volume": chosen, "audit": audit}

    def frame_quota(self, ctx: CommandContext, plan: Dict[str, Any]) -> None:
        if plan.get("mode") != "delete":
            return
        vol: VolumeRecord = plan["volume"]
        snapshot = ctx.policy.build_quota_snapshot(plan["audit"])
        after_gb = max(0, snapshot.storage_used_gb - vol.size_gb)
        ctx.presenter.out.print(
            Panel(
                f"Volume Type : {vol.volume_type} Volume (UNUSED / ORPHAN)\n"
                f"Volume Name : [bold red]{vol.name}[/bold red]\n"
                f"Domain      : {AlwaysFreePolicyEngine.format_ad_short(vol.ad)}\n"
                f"Volume OCID : {vol.id}\n"
                f"Storage     : Reclaims {vol.size_gb} GB ({snapshot.storage_used_gb}/{snapshot.storage_free_limit_gb} GB -> "
                f"{after_gb}/{snapshot.storage_free_limit_gb} GB)\n"
                f"Pre-Check   : Capture a free FULL backup via [C] vol-backup first if disk contents may still be needed.",
                title="Permanent Orphan Volume Deletion Preview",
                border_style="red",
            )
        )

    def confirm_or_dry_run(self, ctx: CommandContext, plan: Dict[str, Any]) -> bool:
        if plan.get("mode") == "noop":
            ctx.presenter.ok(plan["message"])
            return False
        if getattr(ctx.args, "dry_run", False):
            ctx.presenter.info("[DRY-RUN] Preview complete. Volume untouched.")
            return False
        if getattr(ctx.args, "yes", False):
            return True
        vol: VolumeRecord = plan["volume"]
        if not ctx.prompter.require_typed_confirmation(
            f"Type '{vol.name}' to permanently delete this orphan {vol.volume_type} volume:",
            vol.name,
        ):
            ctx.presenter.warn("Confirmation did not match. Deletion aborted.")
            return False
        return True

    def apply_cloud(self, ctx: CommandContext, plan: Dict[str, Any]) -> int:
        vol: VolumeRecord = plan["volume"]
        if vol.volume_type == "BOOT":
            cmd = [
                "bv",
                "boot-volume",
                "delete",
                "--boot-volume-id",
                vol.id,
                "--force",
                "--wait-for-state",
                "TERMINATED",
            ]
        else:
            cmd = [
                "bv",
                "volume",
                "delete",
                "--volume-id",
                vol.id,
                "--force",
                "--wait-for-state",
                "TERMINATED",
            ]
        with ctx.presenter.status(f"Deleting orphan {vol.volume_type} volume '{vol.name}' ({vol.size_gb} GB)..."):
            ctx.client.run_json(cmd, timeout=300)
        ctx.presenter.ok(f"Deleted orphan {vol.volume_type} volume '{vol.name}' and reclaimed {vol.size_gb} GB.")
        return 0


# =============================================================================
# [D] DELETE COMMANDS (Permanent Removal With Dependency & Local Key Sync)
# =============================================================================


class DeleteVmCommand(OciCommand):
    """Terminate a VM with boot-volume quota feedback, live workload warning, and ~/.ssh sync."""

    name = "vm-delete"
    display_title = "Terminate VM"
    aliases = ("delete-vm", "terminate")
    menu_group = "compute"
    crud_code = "D"
    order = 150
    summary = "Permanently terminate a VM and sync local ~/.ssh keys"

    @classmethod
    def add_arguments(cls, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--instance-id", default=None, help="Target instance OCID")
        parser.add_argument("--preserve-boot-volume", action="store_true", help="Keep boot volume after termination")
        parser.add_argument("--dry-run", action="store_true", help="Preview termination without deleting")
        parser.add_argument("--yes", action="store_true", help="Skip typed display-name confirmation")

    def resolve_inputs(self, ctx: CommandContext) -> Dict[str, Any]:
        with ctx.presenter.status("Loading compute instances and storage totals..."):
            audit, was_cached = _get_session_audit(ctx.client, months=1)
        ctx.presenter.render_always_free_dashboard(audit, is_cached=was_cached)
        instances: List[ComputeInstance] = audit.get("instances", [])
        inst = _select_instance(ctx, "Select VM to terminate:", instances=instances)
        preserve = bool(getattr(ctx.args, "preserve_boot_volume", False))
        if not preserve and ctx.prompter.is_interactive and not getattr(ctx.args, "yes", False):
            preserve = ctx.prompter.confirm("Preserve boot volume after termination (for backup or VCN migration)?", default=False)
        return {"instance": inst, "preserve": preserve, "audit": audit, "all_instances": instances}

    def frame_quota(self, ctx: CommandContext, plan: Dict[str, Any]) -> None:
        inst: ComputeInstance = plan["instance"]
        snapshot = ctx.policy.build_quota_snapshot(plan["audit"])
        bv_gb = inst.boot_volume_gb or 47
        reclaimed_msg = (
            f"Boot volume PRESERVED ({snapshot.storage_used_gb}/{snapshot.storage_free_limit_gb} GB unchanged)"
            if plan["preserve"]
            else f"Reclaims ~{bv_gb} GB ({snapshot.storage_used_gb}/{snapshot.storage_free_limit_gb} GB -> "
            f"{max(0, snapshot.storage_used_gb - bv_gb)}/{snapshot.storage_free_limit_gb} GB)"
        )
        ctx.presenter.out.print(
            Panel(
                f"VM Name      : [bold red]{inst.display_name}[/bold red]\n"
                f"Public IP(s) : {', '.join(inst.public_ips) or '-'}\n"
                f"Storage      : {reclaimed_msg}\n"
                "Pre-Check    : Confirm live containers/DBs are backed up (free FULL boot-volume backup available).",
                title="Permanent VM Termination Preview",
                border_style="red",
            )
        )

    def confirm_or_dry_run(self, ctx: CommandContext, plan: Dict[str, Any]) -> bool:
        if getattr(ctx.args, "dry_run", False):
            ctx.presenter.info("[DRY-RUN] Preview complete. VM was not terminated.")
            return False
        if getattr(ctx.args, "yes", False):
            return True
        name = plan["instance"].display_name
        if not ctx.prompter.require_typed_confirmation(f"Type '{name}' to permanently terminate:", name):
            ctx.presenter.warn("Name mismatch - termination aborted.")
            return False
        return True

    def apply_cloud(self, ctx: CommandContext, plan: Dict[str, Any]) -> Dict[str, Any]:
        inst: ComputeInstance = plan["instance"]
        with ctx.presenter.status(f"Terminating VM '{inst.display_name}'..."):
            ctx.client.terminate_instance(inst.id, preserve_boot_volume=bool(plan["preserve"]))
        ctx.presenter.ok(f"Terminated '{inst.display_name}' (preserve_boot_volume={plan['preserve']}).")
        return {"terminated_ips": inst.public_ips}

    def sync_local(self, ctx: CommandContext, plan: Dict[str, Any], result: Dict[str, Any]) -> None:
        inst: ComputeInstance = plan["instance"]
        other_active_ips = {
            ip
            for other in plan["all_instances"]
            if other.id != inst.id and other.state != "TERMINATED"
            for ip in other.public_ips
        }
        matched_files: List[Path] = []
        for ip in result.get("terminated_ips", ()):
            if ip in other_active_ips:
                continue
            matched_files.extend(ctx.store.find_keys_matching_ip(ip))
        _prompt_local_file_cleanup(ctx, matched_files, base_dir=ctx.store.ssh_dir, subject_label="~/.ssh")
        if ctx.prompter.is_interactive:
            for ip in result.get("terminated_ips", ()):
                if ip not in other_active_ips and ctx.prompter.confirm(
                    f"Remove stale host key for {ip} from ~/.ssh/known_hosts?", default=True
                ):
                    ctx.store.purge_known_host(ip)


class DeleteVcnCommand(OciCommand):
    """Delete a VCN with mandatory VM chain action (migrate via preserved BV or cascade delete)."""

    name = "vcn-delete"
    display_title = "Delete VCN"
    aliases = ("delete-vcn",)
    menu_group = "network"
    crud_code = "D"
    order = 70
    summary = "Delete a VCN with VM migration or cascade teardown"

    @classmethod
    def add_arguments(cls, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--vcn-id", default=None, help="Target VCN OCID to delete")
        parser.add_argument("--cascade", action="store_true", help="Cascade-terminate dependent VMs and tear down VCN")
        parser.add_argument("--migrate-to-subnet-id", default=None, help="Target subnet OCID for VM migration")
        parser.add_argument("--preserve-boot-volume", action="store_true", help="Keep boot volumes on cascade delete")
        parser.add_argument("--dry-run", action="store_true", help="Preview teardown chain without deleting")
        parser.add_argument("--yes", action="store_true", help="Skip confirmation prompt")

    def resolve_inputs(self, ctx: CommandContext) -> Dict[str, Any]:
        with ctx.presenter.status("Inspecting VCN dependency graph across compartments..."):
            audit, was_cached = _get_session_audit(ctx.client, months=1)
        ctx.presenter.render_always_free_dashboard(audit, is_cached=was_cached)
        networks = audit.get("networks", [])
        if not networks:
            raise OciPermanentApiError([], 1, "No VCNs found to delete.")

        vcn_id = getattr(ctx.args, "vcn_id", None)
        if vcn_id:
            target_net = next((n for n in networks if n["vcn"]["id"] == vcn_id), None)
            if not target_net:
                raise OciPermanentApiError([], 1, f"VCN OCID not found: {vcn_id}")
        else:
            opts = [
                (
                    f"{n['vcn'].get('display-name')} ({', '.join(n['vcn'].get('cidr-blocks') or [])} "
                    f"| {n['attached_instance_count']} VMs | {len(n['subnets'])} subnets)",
                    n,
                )
                for n in networks
            ]
            target_net = ctx.prompter.select_one("Select VCN to delete:", opts, field_hint="--vcn-id")

        vcn = target_net["vcn"]
        target_subnet_ids = {s["subnet"]["id"] for s in target_net["subnets"]}
        dependent_vms = [
            inst
            for inst in audit.get("instances", ())
            if inst.state != "TERMINATED" and any(sid in target_subnet_ids for sid in inst.subnet_ids)
        ]
        bastions = [
            b
            for b in ctx.client.list_bastions_in_compartments([vcn["compartment-id"]])
            if b.get("target-subnet-id") in target_subnet_ids
        ]

        chain_action = "empty"
        migrate_subnet: Optional[Dict[str, Any]] = None
        preserve_bv = bool(getattr(ctx.args, "preserve_boot_volume", False))

        if dependent_vms:
            ctx.presenter.warn(
                f"VCN '{vcn.get('display-name')}' hosts {len(dependent_vms)} active VM(s): "
                f"{', '.join(v.display_name for v in dependent_vms)}. "
                "OCI Primary VNICs cannot move directly across VCNs."
            )
            mig_sub_id = getattr(ctx.args, "migrate_to_subnet_id", None)
            if mig_sub_id:
                chain_action = "migrate"
                for net in networks:
                    if net["vcn"]["id"] == vcn["id"]:
                        continue
                    for s_item in net["subnets"]:
                        if s_item["subnet"]["id"] == mig_sub_id:
                            migrate_subnet = {"subnet": s_item["subnet"], "vcn": net["vcn"]}
                if not migrate_subnet:
                    raise OciPermanentApiError([], 1, f"Target migration subnet OCID not found: {mig_sub_id}")
            elif getattr(ctx.args, "cascade", False):
                chain_action = "cascade"
            else:
                other_subnets = [
                    {"subnet": s_item["subnet"], "vcn": net["vcn"]}
                    for net in networks
                    if net["vcn"]["id"] != vcn["id"]
                    for s_item in net["subnets"]
                ]
                chain_opts: List[Tuple[str, str]] = []
                if other_subnets:
                    chain_opts.append(
                        (
                            "Migrate VMs to another existing VCN (preserve boot volume & relaunch in same AD)",
                            "migrate",
                        )
                    )
                chain_opts.append(("Cascade Delete all dependent VMs + VCN permanently", "cascade"))
                chain_action = ctx.prompter.select_one(
                    "Choose mandatory chained action for dependent VMs:",
                    chain_opts,
                    default_index=0,
                    field_hint="--cascade or --migrate-to-subnet-id",
                )
                if chain_action == "migrate":
                    migrate_subnet = ctx.prompter.select_one(
                        "Select destination VCN / Subnet for migrated VMs:",
                        [
                            (
                                f"{r['vcn'].get('display-name')} / {r['subnet'].get('display-name')} "
                                f"({r['subnet'].get('cidr-block')})",
                                r,
                            )
                            for r in other_subnets
                        ],
                    )
                elif chain_action == "cascade":
                    preserve_bv = ctx.prompter.confirm(
                        "Preserve VM boot volumes during cascade delete?", default=False
                    )

        return {
            "target_net": target_net,
            "dependent_vms": dependent_vms,
            "bastions": bastions,
            "chain_action": chain_action,
            "migrate_subnet": migrate_subnet,
            "preserve_bv": preserve_bv,
            "all_instances": audit.get("instances", ()),
        }

    def frame_quota(self, ctx: CommandContext, plan: Dict[str, Any]) -> None:
        vcn = plan["target_net"]["vcn"]
        lines = [
            f"Target VCN       : [bold red]{vcn.get('display-name')}[/bold red] ({vcn['id']})",
            f"Dependent VMs    : {len(plan['dependent_vms'])} (Action: {plan['chain_action'].upper()})",
            f"Attached Bastions: {len(plan['bastions'])}",
            f"Subnets / LPGs   : {len(plan['target_net']['subnets'])} subnets, "
            f"{len(plan['target_net'].get('local_peering_gateways', []))} LPGs, "
            f"{len(plan['target_net'].get('nsgs', []))} NSGs",
        ]
        if plan["chain_action"] == "migrate" and plan["migrate_subnet"]:
            lines.append(
                f"Migration Target : {plan['migrate_subnet']['vcn'].get('display-name')} / "
                f"{plan['migrate_subnet']['subnet'].get('display-name')} (ephemeral Public IPs will rotate!)"
            )
        ctx.presenter.out.print(Panel("\n".join(lines), title="Chained VCN Teardown Preview", border_style="red"))

    def confirm_or_dry_run(self, ctx: CommandContext, plan: Dict[str, Any]) -> bool:
        if getattr(ctx.args, "dry_run", False):
            ctx.presenter.info("[DRY-RUN] Preview complete. Zero resources modified.")
            return False
        if getattr(ctx.args, "yes", False):
            return True
        name = plan["target_net"]["vcn"].get("display-name", "")
        if not ctx.prompter.require_typed_confirmation(f"Type '{name}' to execute VCN teardown:", name):
            ctx.presenter.warn("Name mismatch - VCN deletion aborted.")
            return False
        return True

    def apply_cloud(self, ctx: CommandContext, plan: Dict[str, Any]) -> Dict[str, Any]:
        net = plan["target_net"]
        vcn = net["vcn"]
        migrated_ips: List[Tuple[str, str]] = []
        deleted_ips: List[str] = []

        # 1. Resolve dependent VMs via migration or cascade termination
        if plan["chain_action"] == "migrate":
            dest_sub = plan["migrate_subnet"]["subnet"]
            dest_vcn = plan["migrate_subnet"]["vcn"]
            for vm in plan["dependent_vms"]:
                bv = ctx.client.get_instance_boot_volume(vm.compartment_id, vm.availability_domain, vm.id)
                if not bv:
                    raise OciPermanentApiError([], 1, f"Cannot migrate '{vm.display_name}': boot volume not found.")
                old_ip = vm.primary_public_ip
                with ctx.presenter.status(f"Terminating '{vm.display_name}' while preserving boot volume..."):
                    ctx.client.terminate_instance(vm.id, preserve_boot_volume=True)
                shape_meta = {"shape": vm.shape, "is-flexible": vm.ocpus is not None and "Flex" in vm.shape}
                strat = create_shape_strategy(shape_meta)
                with tempfile.TemporaryDirectory(prefix="oci_mig_") as tmp_dir:
                    sc_file = Path(tmp_dir) / "shape_config.json"
                    args, payload = strat.build_launch_args(
                        compartment_id=dest_vcn["compartment-id"],
                        availability_domain=vm.availability_domain,
                        display_name=vm.display_name,
                        subnet_id=dest_sub["id"],
                        pv_encryption=True,
                        assign_public_ip=not bool(dest_sub.get("prohibit-public-ip-on-vnic")),
                        source_boot_volume_id=bv["id"],
                        ocpus=vm.ocpus,
                        memory_gb=vm.memory_gb,
                        shape_config_file=sc_file if payload_needed(shape_meta) else None,
                    )
                    if payload is not None:
                        sc_file.write_text(json.dumps(payload), encoding="utf-8")
                    args.extend(["--wait-for-state", "RUNNING"])
                    with ctx.presenter.status(f"Relaunching '{vm.display_name}' into '{dest_vcn.get('display-name')}'..."):
                        new_inst = ctx.client.run_json(args, timeout=420).get("data", {})
                vnics = _safe_call(
                    lambda iid=new_inst["id"]: ctx.client.run_json(
                        ["compute", "instance", "list-vnics", "--instance-id", iid]
                    ).get("data", []),
                    default=[],
                )
                new_ip = next((v.get("public-ip") for v in vnics if v.get("public-ip")), None)
                if old_ip and new_ip:
                    migrated_ips.append((old_ip, new_ip))
                ctx.presenter.ok(f"Migrated '{vm.display_name}' -> Public IP {new_ip or 'private-only'}.")
        elif plan["chain_action"] == "cascade":
            for vm in plan["dependent_vms"]:
                deleted_ips.extend(vm.public_ips)
                with ctx.presenter.status(f"Cascade-terminating '{vm.display_name}'..."):
                    ctx.client.terminate_instance(vm.id, preserve_boot_volume=bool(plan["preserve_bv"]))

        # 2. Tear down OCI Bastions attached to VCN subnets
        for b in plan["bastions"]:
            with ctx.presenter.status(f"Deleting attached Bastion '{b.get('name')}'..."):
                ctx.client.delete_bastion(b["id"])

        # 3. Clear route rules referencing gateways/LPGs before deleting gateways and subnets
        for rt_item in net.get("route_tables", []):
            rt = rt_item["route_table"]
            if rt.get("route-rules"):
                ctx.client.run_json_with_temp_files(
                    lambda p, rid=rt["id"]: [
                        "network",
                        "route-table",
                        "update",
                        "--rt-id",
                        rid,
                        "--route-rules",
                        f"file://{p['r'].as_posix()}",
                        "--force",
                    ],
                    {"r": []},
                )

        # 4. Delete subnets, LPGs, IGW/NAT/SGW, NSGs, custom Route Tables & Security Lists, then VCN
        with ctx.presenter.status(f"Tearing down VCN '{vcn.get('display-name')}' in reverse dependency order..."):
            wait_term = ["--wait-for-state", "TERMINATED", "--wait-interval-seconds", "5"]
            for s_item in net.get("subnets", []):
                ctx.client.run_json(
                    ["network", "subnet", "delete", "--subnet-id", s_item["subnet"]["id"], "--force", *wait_term],
                    timeout=180,
                )
            for lpg in net.get("local_peering_gateways", []):
                ctx.client.run_json(
                    [
                        "network",
                        "local-peering-gateway",
                        "delete",
                        "--local-peering-gateway-id",
                        lpg["id"],
                        "--force",
                        *wait_term,
                    ],
                    timeout=180,
                )
            for igw in net.get("internet_gateways", []):
                ctx.client.run_json(
                    ["network", "internet-gateway", "delete", "--ig-id", igw["id"], "--force", *wait_term],
                    timeout=180,
                )
            for nat in net.get("nat_gateways", []):
                ctx.client.run_json(
                    ["network", "nat-gateway", "delete", "--nat-gateway-id", nat["id"], "--force", *wait_term],
                    timeout=180,
                )
            for sgw in net.get("service_gateways", []):
                ctx.client.run_json(
                    ["network", "service-gateway", "delete", "--service-gateway-id", sgw["id"], "--force", *wait_term],
                    timeout=180,
                )
            for nsg in net.get("nsgs", []):
                ctx.client.run_json(
                    ["network", "nsg", "delete", "--nsg-id", nsg["id"], "--force", *wait_term],
                    timeout=180,
                )
            def_rt = vcn.get("default-route-table-id")
            def_sl = vcn.get("default-security-list-id")
            for rt_item in net.get("route_tables", []):
                rid = rt_item["route_table"]["id"]
                if rid != def_rt:
                    ctx.client.run_json(
                        ["network", "route-table", "delete", "--rt-id", rid, "--force", *wait_term],
                        timeout=180,
                    )
            for sl_item in net.get("security_lists", []):
                sid = sl_item["security_list"]["id"]
                if sid != def_sl:
                    ctx.client.run_json(
                        ["network", "security-list", "delete", "--security-list-id", sid, "--force", *wait_term],
                        timeout=180,
                    )
            ctx.client.run_json(
                ["network", "vcn", "delete", "--vcn-id", vcn["id"], "--force", *wait_term],
                timeout=180,
            )

        ctx.presenter.ok(f"Deleted VCN '{vcn.get('display-name')}' cleanly.")
        return {"migrated_ips": migrated_ips, "deleted_ips": deleted_ips}

    def sync_local(self, ctx: CommandContext, plan: Dict[str, Any], result: Dict[str, Any]) -> None:
        for old_ip, new_ip in result.get("migrated_ips", []):
            renamed = ctx.store.rename_vm_keys_for_ip(old_ip, new_ip)
            ctx.store.purge_known_host(old_ip)
            for src, dst in renamed:
                ctx.presenter.ok(f"Renamed local key: {src.name} -> {dst.name}")
        if result.get("deleted_ips"):
            matched: List[Path] = []
            for ip in result["deleted_ips"]:
                matched.extend(ctx.store.find_keys_matching_ip(ip))
            _prompt_local_file_cleanup(ctx, matched, base_dir=ctx.store.ssh_dir, subject_label="~/.ssh")
            for ip in result["deleted_ips"]:
                ctx.store.purge_known_host(ip)


class DeleteApiKeyCommand(OciCommand):
    """Delete an unused OCI IAM API signing key and optionally sync local ~/.oci .pem files."""

    name = "apikey-delete"
    display_title = "Delete IAM API key"
    aliases = ("delete-apikey", "delete-key", "keys")
    menu_group = "tenancy"
    crud_code = "D"
    order = 30
    summary = "Delete an unused IAM API key and sync local ~/.oci .pem files"

    @classmethod
    def add_arguments(cls, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--delete-fingerprint", default=None, help="Non-active IAM API key fingerprint to delete")
        parser.add_argument("--json", dest="json_output", action="store_true", help="Emit IAM keys as JSON")
        parser.add_argument("--yes", action="store_true", help="Skip deletion confirmation")

    def resolve_inputs(self, ctx: CommandContext) -> Dict[str, Any]:
        keys = ctx.client.run_json(["iam", "user", "api-key", "list", "--user-id", ctx.client.user_ocid]).get("data", [])
        if getattr(ctx.args, "json_output", False):
            return {"mode": "json_only", "keys": keys}

        active_fp = ctx.client.active_fingerprint.lower()
        ctx.presenter.render_api_keys({"api_keys": keys}, ctx.client.active_fingerprint)
        deletable = [k for k in keys if (k.get("fingerprint") or "").lower() != active_fp]

        fp = getattr(ctx.args, "delete_fingerprint", None)
        if fp:
            if fp.lower() == active_fp:
                raise OciPermanentApiError([], 1, "Refusing to delete the active profile API signing key.")
            return {"mode": "delete", "fingerprint": fp}
        if not deletable:
            ctx.presenter.info("No unused IAM API signing keys to delete (only active key exists).")
            return {"mode": "noop"}

        selected_fp = ctx.prompter.select_one(
            "Select unused IAM API key to delete:",
            [(f"{k.get('fingerprint')} (created {(k.get('time-created') or '')[:19]})", k["fingerprint"]) for k in deletable],
            field_hint="--delete-fingerprint",
        )
        return {"mode": "delete", "fingerprint": selected_fp}

    def confirm_or_dry_run(self, ctx: CommandContext, plan: Dict[str, Any]) -> bool:
        if plan.get("mode") == "noop":
            return False
        if plan.get("mode") == "json_only":
            return True
        if getattr(ctx.args, "yes", False):
            return True
        return ctx.prompter.confirm(f"Permanently delete IAM API key {plan['fingerprint']}?", default=False)

    def apply_cloud(self, ctx: CommandContext, plan: Dict[str, Any]) -> Any:
        if plan.get("mode") == "json_only":
            print(json.dumps(plan["keys"], indent=2))
            return 0
        with ctx.presenter.status(f"Deleting IAM API key {plan['fingerprint']}..."):
            ctx.client.run_json(
                [
                    "iam",
                    "user",
                    "api-key",
                    "delete",
                    "--user-id",
                    ctx.client.user_ocid,
                    "--fingerprint",
                    plan["fingerprint"],
                    "--force",
                ]
            )
        ctx.presenter.ok(f"Deleted IAM API key: {plan['fingerprint']}")
        return {"fingerprint": plan["fingerprint"]}

    def sync_local(self, ctx: CommandContext, plan: Dict[str, Any], result: Any) -> None:
        if plan.get("mode") != "delete" or not isinstance(result, dict):
            return
        active_key = ctx.client.env_status.key_file_path if ctx.client.env_status else None
        matched_pems = ctx.store.find_oci_pems_by_fingerprint(result["fingerprint"], exclude_path=active_key)
        _prompt_local_file_cleanup(ctx, matched_pems, base_dir=ctx.store.oci_dir, subject_label="~/.oci .pem")


# =============================================================================
# LAYER 5 - CLI BOOTSTRAP AND SINGLE-SOURCE INTERACTIVE MENU
# =============================================================================


def build_registry() -> CommandRegistry:
    """Instantiate and register all 17 commands in natural four-domain CRUD dependency order."""
    registry = CommandRegistry()
    for cmd_cls in (
        AuditTenancyCommand,
        DoctorLocalCommand,
        DeleteApiKeyCommand,
        CreateVcnCommand,
        PeerVcnsCommand,
        VcnFirewallCommand,
        DeleteVcnCommand,
        CreateVolumeCommand,
        VolumeBackupCommand,
        VolumeResizeCommand,
        VolumeAttachCommand,
        DeleteVolumeCommand,
        LaunchVmCommand,
        VmPowerCommand,
        VmEnrollKeyCommand,
        VmConsoleCommand,
        DeleteVmCommand,
    ):
        registry.register(cmd_cls())
    return registry


def build_parser(registry: CommandRegistry) -> argparse.ArgumentParser:
    """Build top-level argparse parser directly from the single-source CommandRegistry."""
    parser = argparse.ArgumentParser(
        prog="uv run ydjs-oci",
        description="Tier-adaptive OCI local control plane CLI manager.",
    )
    parser.add_argument("--config-file", type=Path, default=None, help="Path to OCI config file")
    parser.add_argument("--profile", default=None, help="OCI config profile name")
    parser.add_argument("--region", default=None, help="Override OCI region identifier")

    sub = parser.add_subparsers(dest="command")
    for cmd in registry.ordered_commands():
        sub_p = sub.add_parser(
            cmd.name,
            aliases=list(cmd.aliases),
            help=f"[{cmd.crud_code}] {cmd.summary}",
        )
        cmd.add_arguments(sub_p)
    return parser


def ensure_environment_ready(
    client: OciCliClient,
    presenter: RichPresenter,
    prompter: InteractivePrompter,
    *,
    interactive_offer_bat: bool = False,
) -> bool:
    """Run local pre-flight diagnostic gate and optionally hand off to scripts/vm-oci.bat."""
    status = client.diagnose(check_live_auth=True)
    if status.is_ready:
        return True
    presenter.render_env_status(status)
    bat_path = Path(__file__).resolve().parents[2] / "scripts" / "vm-oci.bat"
    if interactive_offer_bat and prompter.is_interactive and os.name == "nt" and bat_path.is_file():
        if prompter.confirm("Launch scripts\\vm-oci.bat setup wizard now?", default=True):
            env = dict(os.environ, OCI_LAUNCHED_FROM_SCRIPT="1")
            subprocess.run(["cmd", "/c", str(bat_path)], env=env)
            status = client.diagnose(check_live_auth=True)
            return status.is_ready
    return False


# [6] Styled Questionary Menu Palette: separates CRUD risk badge, bold sentence-case label,
# dimmed description, and muted CLI subcommand token per Questionary and Microsoft Style Guide.
INTERACTIVE_MENU_STYLE = questionary.Style(
    [
        ("pointer", "fg:#ff9d00 bold"),
        ("separator", "fg:#5f87af bold"),
        ("crud_r", "fg:#00afaf bold"),
        ("crud_c", "fg:#5faf5f bold"),
        ("crud_u", "fg:#d7af00 bold"),
        ("crud_d", "fg:#d75f5f bold"),
        ("cmd_label", "bold"),
        ("cmd_desc", "fg:#808080"),
        ("cmd_token", "fg:#5f8787"),
    ]
)

MENU_GROUP_HEADERS: Dict[str, str] = {
    "tenancy": "--- [1] Tenancy, billing, and IAM diagnostics ---",
    "network": "--- [2] Networking (VCNs, peering, and security rules) ---",
    "storage": "--- [3] Storage (boot volumes, block volumes, and backups) ---",
    "compute": "--- [4] Compute instances and access (VMs, Bastion, and console) ---",
}

_CRUD_STYLE_CLASS: Dict[str, str] = {
    "R": "class:crud_r",
    "C": "class:crud_c",
    "U": "class:crud_u",
    "D": "class:crud_d",
}


def build_interactive_menu_choices(registry: CommandRegistry) -> List[Any]:
    """Build grouped Questionary Choice items with sentence-case labels, dimmed summaries, and CLI hints."""
    choices: List[Any] = []
    last_group: Optional[str] = None
    for cmd in registry.ordered_commands():
        if cmd.menu_group != last_group:
            choices.append(questionary.Separator(MENU_GROUP_HEADERS[cmd.menu_group]))
            last_group = cmd.menu_group
        label = cmd.display_title or cmd.name
        crud_cls = _CRUD_STYLE_CLASS.get(cmd.crud_code, "class:text")
        styled_title = [
            (crud_cls, f"  [{cmd.crud_code}] "),
            ("class:cmd_label", f"{label:<26}"),
            ("class:cmd_desc", f" - {cmd.summary} "),
            ("class:cmd_token", f"[{cmd.name}]"),
        ]
        choices.append(questionary.Choice(title=styled_title, value=cmd))
    choices.append(questionary.Separator("-" * 72))
    choices.append(questionary.Choice(title=[("class:text", "  Exit")], value=_CANCEL_SENTINEL))
    return choices


def run_interactive_menu(
    client: OciCliClient,
    store: LocalCredentialStore,
    policy: AlwaysFreePolicyEngine,
    prompter: InteractivePrompter,
    presenter: RichPresenter,
    registry: CommandRegistry,
) -> int:
    """Run single-letter CRUD interactive management menu built directly from CommandRegistry."""
    if not prompter.is_interactive:
        presenter.error_panel(
            "Interactive Terminal Required",
            "No subcommand supplied in non-interactive mode. Run with --help to see headless subcommands.",
        )
        return 2
    if not ensure_environment_ready(client, presenter, prompter, interactive_offer_bat=True):
        return client.env_status.exit_code if client.env_status else 2

    while True:
        try:
            with presenter.status("Loading tenancy status dashboard..."):
                dash_audit, was_cached = _get_session_audit(client, months=1)
            presenter.render_always_free_dashboard(dash_audit, is_cached=was_cached)
            presenter.out.print()
        except Exception as exc:
            presenter.warn(f"Could not refresh Always Free dashboard: {exc}")

        choices = build_interactive_menu_choices(registry)
        selected = questionary.select(
            "Select OCI management action:",
            choices=choices,
            style=INTERACTIVE_MENU_STYLE,
        ).ask()
        if selected is None or selected is _CANCEL_SENTINEL:
            presenter.info("Goodbye.")
            return 0

        cmd: OciCommand = selected
        default_ns = build_parser(registry).parse_args([cmd.name])
        ctx = CommandContext(
            client=client,
            store=store,
            policy=policy,
            prompter=prompter,
            presenter=presenter,
            args=default_ns,
        )
        try:
            cmd.run(ctx)
        except KeyboardInterrupt:
            presenter.warn("Interrupted by user.")
        except OciError as exc:
            presenter.error_panel("OCI CLI Error", str(exc))
        except Exception as exc:
            presenter.error_panel("Unexpected Error", str(exc))
        presenter.out.print()


def main(argv: Optional[List[str]] = None) -> int:
    """Entry point orchestrating environment detection and CLI command dispatch."""
    registry = build_registry()
    parser = build_parser(registry)
    args = parser.parse_args(argv)

    client = OciCliClient(
        config_file=args.config_file,
        profile=args.profile,
        region_override=args.region,
    )
    store = LocalCredentialStore()
    policy = AlwaysFreePolicyEngine()
    presenter = RichPresenter()
    prompter = InteractivePrompter()

    if not args.command:
        return run_interactive_menu(client, store, policy, prompter, presenter, registry)

    cmd = registry.get(args.command)
    if cmd is None:
        presenter.error_panel("Unknown Command", f"Command not found: {args.command}")
        return 2

    if cmd.requires_auth and not ensure_environment_ready(client, presenter, prompter, interactive_offer_bat=False):
        return client.env_status.exit_code if client.env_status else 2

    ctx = CommandContext(
        client=client,
        store=store,
        policy=policy,
        prompter=prompter,
        presenter=presenter,
        args=args,
    )
    try:
        return cmd.run(ctx)
    except KeyboardInterrupt:
        presenter.warn("\nInterrupted by user.")
        return 130
    except OciError as exc:
        presenter.error_panel("OCI CLI Error", str(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())
