"""Nmap recon connector (M9 feature C): attack-surface enrichment for the Approach.

It sits behind the existing `OsintConnector` interface. The default `MockNmapConnector` reads the
maintainer's synthetic scan (`fixtures/osint/synthetic_nmap.json`: fictional Grey Holdings hosts on
RFC 5737 documentation IPs). It runs no scan and opens no socket. It answers only for an `org`
target whose `domain` attribute is the scan's target, and reports the exposure (open services and
the surface notes) as cited dossier findings. This enriches the human attack surface; it is not a
network-pentest capability, so there is no port-scanning, service-probing or exploitation code here.

A real adapter would be env-gated (`JACKAL_NMAP_CONNECTOR=nmap`) and still run only behind the
authorization gate. It is a stub in `connectors/real.py`.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.connectors.base import OsintFinding, TargetRef

SCHEMA = "jackal.osint.synthetic_nmap.v1"
SOURCE = "Nmap (synthetic scan)"
SERVICE = "exposed_service"
NOTE = "surface_note"
CITATION = "fixtures/osint/synthetic_nmap.json (synthetic, offline; not a live scan)"
# The fixed shape of an exposed-service finding's value, so the attack-surface view can group it.
SERVICE_VALUE = re.compile(
    r"^(?P<hostname>\S+) \((?P<ip>[\d.]+)\) (?P<port>\d+)/tcp (?P<service>\S+) (?P<state>\S+)"
    r"(?: — (?P<note>.*))?$"
)


@dataclass(frozen=True)
class Port:
    port: int
    service: str
    state: str
    note: str = ""


@dataclass(frozen=True)
class Host:
    ip: str
    hostname: str
    ports: list[Port] = field(default_factory=list)


def service_value(h: Host, p: Port) -> str:
    base = f"{h.hostname} ({h.ip}) {p.port}/tcp {p.service} {p.state}"
    return f"{base} — {p.note}" if p.note else base


def parse_service_value(value: str) -> tuple[Host, Port] | None:
    m = SERVICE_VALUE.match(value)
    if m is None:
        return None
    return Host(m["ip"], m["hostname"]), Port(
        int(m["port"]), m["service"], m["state"], m["note"] or ""
    )


class MockNmapConnector:
    """Serves the synthetic scan for the fictional org's domain. Offline; scans nothing."""

    name = "mock-nmap"

    def __init__(self, fixtures_dir: Path) -> None:
        self._path = fixtures_dir / "osint" / "synthetic_nmap.json"

    def _load(self) -> dict[str, Any]:
        if not self._path.exists():
            return {}
        data: dict[str, Any] = json.loads(self._path.read_text(encoding="utf-8"))
        if data.get("schema") != SCHEMA:
            raise ValueError(f"unexpected Nmap fixture schema {data.get('schema')!r}")
        return data

    def hosts(self, domain: str) -> tuple[list[Host], list[str]]:
        data = self._load()
        if not data or data.get("target") != domain:
            return [], []
        hosts = [
            Host(
                ip=str(h["ip"]),
                hostname=str(h["hostname"]),
                ports=[
                    Port(int(p["port"]), str(p["service"]), str(p["state"]), str(p.get("note", "")))
                    for p in h.get("ports", [])
                ],
            )
            for h in data.get("hosts", [])
        ]
        return hosts, [str(n) for n in data.get("surface_notes", [])]

    def collect(self, target: TargetRef) -> list[OsintFinding]:
        domain = str(target.attributes.get("domain", ""))
        if target.kind != "org" or not domain:
            return []
        hosts, notes = self.hosts(domain)
        out = [
            OsintFinding(SOURCE, SERVICE, service_value(h, p), 0.9, CITATION)
            for h in hosts
            for p in h.ports
            if p.state == "open"
        ]
        out += [OsintFinding(SOURCE, NOTE, n, 0.7, CITATION) for n in notes]
        return out
