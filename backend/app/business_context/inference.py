"""
Suggested business context, from what v0cday already knows of a client:
the ports a scan found open on a target, its name, how it was scanned; the
operating system and the user of a managed device; the directory roles of
an account.

Every suggestion carries the reasons a person reads before accepting it. A
suggested criticality of 4 or 5 waits for a person (status "suggested");
a lower one, an exposure or an environment applies at once (decision of
2026-12-07). Pure: no database (app.business_context.suggestions gathers
the facts and stores the suggestions).
"""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass

from app.business_context.domain import ContextStatus, ContextValues, Environment, Exposure
from app.business_context.index import target_network
from app.identity.domain import GLOBAL_ADMINISTRATOR, PRIVILEGED_ROLES

NEEDS_VALIDATION_FROM = 4


@dataclass(frozen=True)
class Suggestion:
    values: ContextValues
    reasons: tuple[str, ...]

    @property
    def status(self) -> ContextStatus:
        criticality = self.values.criticality
        if criticality is not None and criticality >= NEEDS_VALIDATION_FROM:
            return ContextStatus.SUGGESTED
        return ContextStatus.VALIDATED

    @property
    def reason_text(self) -> str:
        return "\n".join(self.reasons)


@dataclass(frozen=True)
class Role:
    label: str
    criticality: int


DOMAIN_CONTROLLER = Role("a domain controller", 5)
HYPERVISOR = Role("a hypervisor or its management", 5)
BACKUP = Role("a backup server", 5)
DATABASE = Role("a database server", 4)
FIREWALL = Role("a firewall or network appliance", 4)
MAIL = Role("a mail server", 4)
SERVER = Role("a server", 4)
ADMIN_DEVICE = Role("an administrator's device", 4)
PRINTER = Role("a printer", 2)

PORT_NAMES = {
    25: "SMTP", 88: "Kerberos", 110: "POP3", 143: "IMAP", 389: "LDAP", 515: "LPD", 587: "SMTP submission",
    636: "LDAPS", 902: "VMware ESXi", 993: "IMAPS", 995: "POP3S", 1433: "SQL Server", 1521: "Oracle",
    1556: "NetBackup", 2179: "Hyper-V", 3268: "Global Catalog", 3269: "Global Catalog", 3306: "MySQL",
    5432: "PostgreSQL", 5480: "vCenter appliance", 5984: "CouchDB", 6160: "Veeam", 6379: "Redis",
    8006: "Proxmox VE", 8400: "Commvault", 9100: "raw printing", 9101: "Bacula", 9102: "Bacula", 9103: "Bacula",
    9200: "Elasticsearch", 9392: "Veeam", 9401: "Veeam", 13724: "NetBackup", 27017: "MongoDB", 50000: "Db2",
}


@dataclass(frozen=True)
class PortRule:
    role: Role
    any_of: frozenset[int]
    and_one_of: frozenset[int] = frozenset()  # also needed, when not empty

    def matches(self, ports: frozenset[int]) -> tuple[int, ...]:
        """The ports that show the role, or () when it is not shown."""
        first = self.any_of & ports
        second = self.and_one_of & ports
        if not first or (self.and_one_of and not second):
            return ()
        return tuple(sorted(first | second))


PORT_RULES = (
    PortRule(DOMAIN_CONTROLLER, frozenset({88}), frozenset({389, 636, 3268, 3269})),
    PortRule(HYPERVISOR, frozenset({902, 2179, 5480, 8006})),
    PortRule(BACKUP, frozenset({1556, 6160, 8400, 9101, 9102, 9103, 9392, 9401, 13724})),
    PortRule(DATABASE, frozenset({1433, 1521, 3306, 5432, 5984, 6379, 9200, 27017, 50000})),
    PortRule(MAIL, frozenset({25}), frozenset({110, 143, 587, 993, 995})),
    PortRule(PRINTER, frozenset({515, 9100})),
)

# Words of a host name or an alias that tell a role. Words of three letters
# or less must be whole ("dc" in "srv-dc01"); longer ones may start a word
# ("veeam" in "veeamprod").
NAME_RULES = (
    (DOMAIN_CONTROLLER, ("dc", "ad", "adds", "pdc", "rodc")),
    (HYPERVISOR, ("esx", "esxi", "vcenter", "vcsa", "hyperv", "proxmox", "pve")),
    (BACKUP, ("veeam", "backup", "bkp", "sauvegarde")),
    (DATABASE, ("db", "sql", "mssql", "oracle", "pgsql", "postgres", "mysql", "mariadb", "mongo")),
    (FIREWALL, ("fw", "firewall", "fortigate", "pfsense", "opnsense", "paloalto")),
)
ENVIRONMENT_RULES = (
    (Environment.TEST, ("test", "tst", "dev", "lab", "sandbox", "demo")),
    (Environment.STAGING, ("preprod", "staging", "stg", "recette", "rec", "uat", "qualif")),
)

# Roles that can take the whole tenant: Global, Privileged Role and
# Privileged Authentication Administrators.
TENANT_TAKEOVER_ROLES = frozenset({
    GLOBAL_ADMINISTRATOR, "e8611ab8-c189-46e8-94e1-60213ab1f814", "7be44c8a-adaf-4e2a-84d6-ab2649e08a13",
})


# ── Facts ────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class TargetFacts:
    target: str
    alias: str | None = None
    open_ports: frozenset[int] = frozenset()
    scanned_external: bool = False


@dataclass(frozen=True)
class AccountRole:
    name: str
    template_id: str

    @property
    def takes_tenant(self) -> bool:
        return self.template_id.lower() in TENANT_TAKEOVER_ROLES

    @property
    def is_privileged(self) -> bool:
        return self.template_id.lower() in PRIVILEGED_ROLES


@dataclass(frozen=True)
class DeviceFacts:
    name: str
    os_name: str = ""
    user: str | None = None
    user_roles: tuple[AccountRole, ...] = ()


@dataclass(frozen=True)
class AccountFacts:
    roles: tuple[AccountRole, ...] = ()


# ── Rules ────────────────────────────────────────────────────────────────────

def suggest_for_target(facts: TargetFacts) -> Suggestion | None:
    """Role from the open ports and the names, exposure from the address or
    the way it was scanned, environment from the names."""
    found: list[tuple[Role, str]] = []
    for rule in PORT_RULES:
        ports = rule.matches(facts.open_ports)
        if ports:
            found.append((rule.role, f"{_ports_text(ports)} open: looks like {rule.role.label}."))
    for name in _names(facts):
        for role in _roles_in_name(name):
            found.append((role, f'Its name "{name}" suggests {role.label}.'))

    reasons: list[str] = []
    criticality = None
    if found:
        criticality = max(role.criticality for role, _ in found)
        reasons += [reason for role, reason in found if role.criticality == criticality]

    exposure = None
    address = _single_address(facts.target)
    if address is not None and address.is_global:
        exposure = Exposure.INTERNET
        reasons.append(f"Public address {address}: reachable from the internet.")
    elif facts.scanned_external:
        exposure = Exposure.INTERNET
        reasons.append("Scanned as an external (internet-facing) target.")

    environment = None
    for name in _names(facts):
        environment = _environment_in_name(name)
        if environment is not None:
            reasons.append(f'Its name "{name}" suggests a {environment.value} environment.')
            break

    return _suggestion(criticality, exposure, environment, reasons)


def suggest_for_device(facts: DeviceFacts) -> Suggestion | None:
    found: list[tuple[Role, str]] = []
    if "server" in (facts.os_name or "").lower():
        found.append((SERVER, f"Runs {facts.os_name}: {SERVER.label}, not a workstation."))
    privileged = [role.name for role in facts.user_roles if role.is_privileged]
    if privileged:
        found.append((ADMIN_DEVICE, f"Its user {facts.user} holds {_names_text(privileged)}: {ADMIN_DEVICE.label}."))
    if not found:
        return None
    criticality = max(role.criticality for role, _ in found)
    return _suggestion(criticality, None, None, [reason for _, reason in found])


def suggest_for_account(facts: AccountFacts) -> Suggestion | None:
    takeover = sorted({role.name for role in facts.roles if role.takes_tenant})
    if takeover:
        return _suggestion(5, None, None, [f"Holds {_names_text(takeover)}: can take over the whole tenant."])
    privileged = sorted({role.name for role in facts.roles if role.is_privileged})
    if privileged:
        return _suggestion(4, None, None, [f"Holds {_names_text(privileged)}: can take over users, mail or applications."])
    return None


# ── Helpers ──────────────────────────────────────────────────────────────────

def open_ports_in(plugin_id: str, evidence: str | None) -> frozenset[int]:
    """The open ports a port-scan finding reports: "open_ports=[22, 80]"
    (built-in scanner) or "  22/tcp  open" lines (nmap)."""
    text = evidence or ""
    ports: set[int] = set()
    if plugin_id == "ext.nmap":
        ports.update(int(p) for p in re.findall(r"^\s*(\d{1,5})/tcp\s+open\b", text, re.M))
    else:
        match = re.search(r"\bopen_ports=\[([\d,\s]*)\]", text)
        if match:
            ports.update(int(p) for p in re.findall(r"\d{1,5}", match.group(1)))
    return frozenset(p for p in ports if 0 < p < 65536)


def _suggestion(criticality, exposure, environment, reasons) -> Suggestion | None:
    values = ContextValues(criticality=criticality, exposure=exposure, environment=environment)
    return None if values.is_empty else Suggestion(values, tuple(reasons))


def _ports_text(ports: Iterable[int]) -> str:
    named = [f"{p} ({PORT_NAMES[p]})" if p in PORT_NAMES else str(p) for p in ports]
    return ("Port " if len(named) == 1 else "Ports ") + ", ".join(named)


def _names_text(names: list[str]) -> str:
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def _single_address(target: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    network = target_network(target)
    if network is None or network.num_addresses != 1:
        return None
    return network.network_address


def _names(facts: TargetFacts) -> list[str]:
    """The host name of the target (not an address) and its alias."""
    names = []
    host = _host_of(facts.target)
    if host and target_network(host) is None:
        names.append(host)
    if facts.alias and facts.alias.strip() and facts.alias.strip().lower() != (host or "").lower():
        names.append(facts.alias.strip())
    return names


def _host_of(target: str) -> str:
    text = (target or "").strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0]
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text


def _words(name: str) -> list[str]:
    """Words of the first label of a host name, or of an alias: "srv-dc01.corp" → ["srv", "dc"]."""
    first = name.split(".", 1)[0] if " " not in name else name
    return re.findall(r"[a-z]+", first.lower())


def _says(words: list[str], keywords: Iterable[str]) -> bool:
    return any(
        word == key or (len(key) > 3 and word.startswith(key))
        for word in words for key in keywords
    )


def _roles_in_name(name: str) -> list[Role]:
    words = _words(name)
    return [role for role, keywords in NAME_RULES if _says(words, keywords)]


def _environment_in_name(name: str) -> Environment | None:
    words = _words(name)
    return next((env for env, keywords in ENVIRONMENT_RULES if _says(words, keywords)), None)


def account_roles(raw: Iterable[dict] | None) -> tuple[AccountRole, ...]:
    """Roles as stored on a directory account (roles_json)."""
    roles = []
    for item in raw or ():
        if isinstance(item, dict) and item.get("template_id"):
            roles.append(AccountRole(str(item.get("name") or item["template_id"]), str(item["template_id"])))
    return tuple(roles)


def is_single_host(target: str) -> bool:
    """A scan of one host (not a range): only those get a suggestion."""
    network = target_network(target)
    return network is None or network.num_addresses == 1
