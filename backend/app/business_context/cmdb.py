"""
CMDB import: reads a client's CMDB export (CSV or Excel, from GLPI,
ServiceNow, iTop or a spreadsheet), guesses which column says what, reads
each configuration item (CI) and finds what v0cday knows of it (scan
targets, managed devices).

Pure: no database (app.business_context.cmdb_store keeps the items and the
"cmdb" entries they give to the subjects they match).
"""
from __future__ import annotations

import csv
import io
import ipaddress
import re
import unicodedata
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field

from app.business_context.domain import (
    MAX_TEXT_LENGTH,
    ContextValues,
    Environment,
    Exposure,
    Subject,
)

MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_ROWS = 5000
MAX_CELL = 1000

FIELDS = ("name", "address", "serial", "criticality", "environment", "exposure", "business_service", "owner")
ASCENDING, DESCENDING = "ascending", "descending"  # 5 is the most critical / 1 is (ServiceNow)


class CmdbFileError(ValueError):
    """The file cannot be read as a CMDB export."""


# ── Reading the file ─────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Table:
    headers: tuple[str, ...]
    rows: tuple[tuple[str, ...], ...]


def read_table(file_name: str, content: bytes) -> Table:
    """The first sheet of an .xlsx, or a CSV (comma, semicolon, tab or pipe;
    UTF-8 or Windows-1252, as GLPI and Excel write them). The first non-empty
    row holds the column names."""
    if len(content) > MAX_FILE_BYTES:
        raise CmdbFileError(f"The file is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB.")
    if not content.strip():
        raise CmdbFileError("The file is empty.")
    name = (file_name or "").lower()
    if name.endswith((".xlsx", ".xlsm")) or content[:4] == b"PK\x03\x04":
        raw_rows = _xlsx_rows(content)
    elif name.endswith(".xls"):
        raise CmdbFileError("Old Excel files (.xls) are not read: save the export as .xlsx or CSV.")
    else:
        raw_rows = _csv_rows(content)
    rows = [tuple(_cell(value) for value in row) for row in raw_rows]
    rows = [row for row in rows if any(row)]
    if not rows:
        raise CmdbFileError("The file has no rows.")
    headers, data = rows[0], rows[1:]
    if len(data) > MAX_ROWS:
        raise CmdbFileError(f"The file has more than {MAX_ROWS} rows.")
    width = len(headers)
    headers = tuple(h or f"Column {i + 1}" for i, h in enumerate(headers))
    return Table(headers, tuple(tuple((row + ("",) * width)[:width]) for row in data))


def _csv_rows(content: bytes) -> list[list[str]]:
    for encoding in ("utf-8-sig", "cp1252", "latin-1"):  # latin-1 reads any byte
        try:
            text = content.decode(encoding)
            break
        except UnicodeDecodeError:
            continue
    sample = text[:20000]
    try:
        dialect = csv.Sniffer().sniff(sample.split("\n", 1)[0] if "\n" in sample else sample, delimiters=",;\t|")
        delimiter = dialect.delimiter
    except csv.Error:
        delimiter = ","
    return list(csv.reader(io.StringIO(text), delimiter=delimiter))


def _xlsx_rows(content: bytes) -> list[tuple]:
    from openpyxl import load_workbook

    try:
        workbook = load_workbook(io.BytesIO(content), read_only=True, data_only=True)
    except Exception as exc:  # openpyxl raises many kinds for a broken file
        raise CmdbFileError(f"The Excel file cannot be read ({type(exc).__name__}).") from None
    try:
        sheet = workbook.worksheets[0]
        rows = []
        for row in sheet.iter_rows(values_only=True):
            rows.append(row)
            if len(rows) > MAX_ROWS + 50:
                break
        return rows
    finally:
        workbook.close()


def _cell(value) -> str:
    if value is None:
        return ""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    return str(value).strip()[:MAX_CELL]


# ── Which column says what ───────────────────────────────────────────────────

_HEADER_ALIASES: dict[str, tuple[str, ...]] = {
    "name": (
        "name", "nom", "hostname", "host name", "host", "computer", "computer name", "ordinateur", "device name",
        "ci", "ci name", "asset name", "fqdn", "dns name", "nom dns", "nom de l ordinateur", "machine", "server",
        "serveur", "equipement", "item name", "element", "display name",
    ),
    "address": (
        "ip", "ip address", "ip addresses", "adresse ip", "adresses ip", "ipv4", "ipv4 address", "addresses",
        "network address", "network port ip", "network ip", "management ip", "ip de gestion", "adresse",
    ),
    "serial": ("serial", "serial number", "numero de serie", "n de serie", "no de serie", "sn"),
    "criticality": (
        "criticality", "criticite", "business criticality", "criticite metier", "niveau de criticite", "impact",
        "business impact", "impact metier", "importance", "classification", "criticity", "dic", "besoin de disponibilite",
    ),
    "environment": ("environment", "environnement", "env", "used for", "usage", "stage", "lifecycle"),
    "exposure": ("exposure", "exposition", "network zone", "zone", "zone reseau", "internet facing", "exposed"),
    "business_service": (
        "business service", "service", "service metier", "application", "business application", "app",
        "applications", "services", "service name", "processus", "process",
    ),
    "owner": (
        "owner", "proprietaire", "responsable", "managed by", "technician in charge", "technicien en charge",
        "group in charge", "groupe en charge", "support group", "groupe de support", "assigned to", "contact",
        "business owner", "owned by", "technicien en charge du materiel", "technician in charge of the hardware",
        "groupe en charge du materiel", "group in charge of the hardware",
    ),
}


def normalize(text: str) -> str:
    """Lower case, no accents, words separated by single spaces."""
    text = unicodedata.normalize("NFKD", text or "")
    text = "".join(c for c in text if not unicodedata.combining(c)).lower()
    return " ".join(re.findall(r"[a-z0-9]+", text))


def slug(text: str, limit: int = 60) -> str:
    """For a file name: "Société Łódź" → "societe-odz"."""
    return normalize(text).replace(" ", "-")[:limit].strip("-")


def guess_mapping(headers: Sequence[str]) -> dict[str, int | None]:
    """For each field, the index of the column that seems to hold it (each
    column used once; GLPI's "Item - Name" style prefixes are tolerated)."""
    normalized = [normalize(h) for h in headers]
    mapping: dict[str, int | None] = dict.fromkeys(FIELDS)
    used: set[int] = set()
    exact = lambda h, aliases: h in aliases  # noqa: E731
    last_words = lambda h, aliases: any(h.endswith(" " + a) for a in aliases)  # noqa: E731 "Item - Name"
    for fits in (exact, last_words):  # every exact header first: "Service name" is the service
        for name in FIELDS:
            if mapping[name] is None:
                index = next((i for i, h in enumerate(normalized) if i not in used and fits(h, _HEADER_ALIASES[name])), None)
                if index is not None:
                    mapping[name] = index
                    used.add(index)
    return mapping


def check_mapping(mapping: Mapping[str, int | None], width: int) -> dict[str, int | None]:
    """The mapping a person confirmed: known fields, real columns, a column
    to recognize each item by."""
    clean: dict[str, int | None] = {}
    for name in FIELDS:
        index = mapping.get(name)
        if index is not None and (isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < width):
            raise CmdbFileError(f"Column of {name} is not in the file.")
        clean[name] = index
    if all(clean[f] is None for f in ("name", "address", "serial")):
        raise CmdbFileError("Choose the column of the name, the IP address or the serial number.")
    return clean


# ── Reading the values ───────────────────────────────────────────────────────

_CRITICALITY_WORDS = (  # longest first: "very high" before "high"
    ("mission critical", 5), ("most critical", 5), ("somewhat critical", 4), ("less critical", 3),
    ("not critical", 2), ("tres haute", 5), ("tres eleve", 5), ("tres elevee", 5), ("very high", 5),
    ("tres basse", 1), ("tres faible", 1), ("very low", 1),
    ("vital", 5), ("critical", 5), ("critique", 5), ("maximal", 5), ("maximum", 5),
    ("high", 4), ("haute", 4), ("haut", 4), ("eleve", 4), ("elevee", 4), ("important", 4), ("importante", 4),
    ("majeur", 4), ("majeure", 4),
    ("medium", 3), ("moyen", 3), ("moyenne", 3), ("normal", 3), ("normale", 3), ("modere", 3), ("moderee", 3),
    ("standard", 3),
    ("low", 2), ("basse", 2), ("bas", 2), ("faible", 2), ("mineur", 2), ("mineure", 2),
    ("minimal", 1), ("minimale", 1), ("negligeable", 1), ("none", 1), ("aucune", 1),
)
_ENVIRONMENT_WORDS = (
    (Environment.PRODUCTION, ("production", "prod", "prd", "live", "en production")),
    (Environment.STAGING, (
        "preprod", "pre production", "pre prod", "preproduction", "staging", "recette", "rec", "uat", "qualif",
        "qualification", "homologation", "integration",
    )),
    (Environment.TEST, ("test", "tests", "dev", "development", "developpement", "lab", "qa", "sandbox", "demo")),
)
_EXPOSURE_WORDS = (
    (Exposure.INTERNET, ("internet", "dmz", "public", "exposed", "expose", "externe", "external", "internet facing")),
    (Exposure.ISOLATED, ("isolated", "isole", "isolee", "ot", "scada", "air gap", "air gapped", "airgap", "offline")),
    (Exposure.INTERNAL, ("internal", "interne", "lan", "private", "prive", "privee", "intranet")),
)


def guess_scale(values: Iterable[str]) -> str:
    """ServiceNow writes "1 - most critical": 1 is then the most critical."""
    for value in values:
        if re.match(r"^\s*[1-4]\s*-\s*(most|somewhat|less|not) critical", value or "", re.I):
            return DESCENDING
    return ASCENDING


def parse_criticality(value: str, scale: str = ASCENDING) -> int | None:
    text = normalize(value)
    if not text:
        return None
    padded = f" {text} "
    for words, level in _CRITICALITY_WORDS:
        if f" {words} " in padded:
            return level
    number = re.fullmatch(r"(\d)(?: \d+)?", text)  # "4", "4.0" read as "4 0"
    if number and 1 <= int(number.group(1)) <= 5:
        level = int(number.group(1))
        return 6 - level if scale == DESCENDING else level
    return None


def _word_value(value: str, table):
    padded = f" {normalize(value)} "
    if padded.strip() == "":
        return None
    for result, words in table:
        if any(f" {word} " in padded for word in words):
            return result
    return None


def parse_environment(value: str) -> Environment | None:
    return _word_value(value, _ENVIRONMENT_WORDS)


def parse_exposure(value: str) -> Exposure | None:
    return _word_value(value, _EXPOSURE_WORDS)


def parse_addresses(value: str) -> tuple[str, ...]:
    """Every IP address in the cell (GLPI lists them, comma or line separated)."""
    found = []
    for token in re.split(r"[\s,;|]+", value or ""):
        token = token.strip("[]()")
        try:
            address = str(ipaddress.ip_address(token))
        except ValueError:
            continue
        if address not in found:
            found.append(address)
    return tuple(found)


# ── Items ────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class CmdbRecord:
    row: int                                  # 1-based, header excluded
    name: str | None = None
    addresses: tuple[str, ...] = ()
    serial: str | None = None
    criticality: int | None = None
    environment: Environment | None = None
    exposure: Exposure | None = None
    business_service: str | None = None
    owner: str | None = None
    problems: tuple[str, ...] = ()

    @property
    def values(self) -> ContextValues:
        return ContextValues(
            criticality=self.criticality, exposure=self.exposure, environment=self.environment,
            business_service=self.business_service, owner=self.owner,
        )

    @property
    def label(self) -> str:
        return self.name or (self.addresses[0] if self.addresses else None) or self.serial or f"row {self.row}"


@dataclass(frozen=True)
class ParsedTable:
    records: tuple[CmdbRecord, ...]
    skipped: tuple[str, ...] = ()        # rows left out, and why


def parse_records(table: Table, mapping: Mapping[str, int | None], scale: str = ASCENDING) -> ParsedTable:
    records, skipped = [], []
    for number, row in enumerate(table.rows, start=1):
        def cell(name: str) -> str:
            index = mapping.get(name)
            return row[index] if index is not None else ""

        name = _text(cell("name"))
        addresses = parse_addresses(cell("address"))
        if name and not addresses:
            addresses = parse_addresses(name)  # an IP in the name column
        serial = _text(cell("serial"))
        if not (name or addresses or serial):
            skipped.append(f"Row {number}: no name, IP address or serial number.")
            continue
        problems = []
        criticality = parse_criticality(cell("criticality"), scale)
        if cell("criticality") and criticality is None:
            problems.append(f'Criticality "{cell("criticality")}" not understood.')
        environment = parse_environment(cell("environment"))
        if cell("environment") and environment is None:
            problems.append(f'Environment "{cell("environment")}" not understood.')
        exposure = parse_exposure(cell("exposure"))
        if cell("exposure") and exposure is None:
            problems.append(f'Exposure "{cell("exposure")}" not understood.')
        records.append(CmdbRecord(
            row=number, name=name, addresses=addresses, serial=serial, criticality=criticality,
            environment=environment, exposure=exposure, business_service=_text(cell("business_service")),
            owner=_text(cell("owner")), problems=tuple(problems),
        ))
    return ParsedTable(tuple(records), tuple(skipped))


def _text(value: str) -> str | None:
    value = (value or "").strip()
    return value[:MAX_TEXT_LENGTH] or None


# ── Matching items with what v0cday knows ────────────────────────────────────

@dataclass(frozen=True)
class Candidate:
    """A subject a CI may describe, with what recognizes it."""

    subject: Subject
    keys: frozenset[str]


def name_keys(name: str | None) -> set[str]:
    """"SRV-DC01.corp.local" → fqdn and short name keys; an IP gives none."""
    text = (name or "").strip().lower().rstrip(".")
    if not text or parse_addresses(text):
        return set()
    keys = {f"name:{text.split('.', 1)[0]}"}
    if "." in text:
        keys.add(f"fqdn:{text}")
    return keys


def record_keys(record: CmdbRecord) -> set[str]:
    keys = name_keys(record.name)
    keys.update(f"ip:{address}" for address in record.addresses)
    if record.serial:
        keys.add(f"serial:{record.serial.strip().lower()}")
    return keys


@dataclass(frozen=True)
class Matches:
    by_record: dict[int, tuple[Subject, ...]] = field(default_factory=dict)   # record index → subjects
    by_subject: dict[Subject, int] = field(default_factory=dict)              # subject → record index


def match(records: Sequence[CmdbRecord], candidates: Iterable[Candidate]) -> Matches:
    """Which subjects each CI describes. An IP address, an FQDN or a serial
    number recognizes a subject; a short host name too, unless several CIs
    share it. A subject several CIs claim goes to the one recognized by a
    stronger key, then to the most critical."""
    keys = [record_keys(r) for r in records]
    shared = {k for k, n in Counter(k for ks in keys for k in ks if k.startswith("name:")).items() if n > 1}
    index: dict[str, list[int]] = defaultdict(list)
    for i, ks in enumerate(keys):
        for key in ks - shared:
            index[key].append(i)

    claims: dict[Subject, list[tuple[int, int, int]]] = defaultdict(list)  # (strength, criticality, -i)
    for candidate in candidates:
        for key in candidate.keys:
            for i in index.get(key, ()):
                strength = 0 if key.startswith("name:") else 1
                claims[candidate.subject].append((strength, records[i].criticality or 0, -i))
    by_subject = {subject: -max(found)[2] for subject, found in claims.items()}
    by_record: dict[int, list[Subject]] = defaultdict(list)
    for subject, i in by_subject.items():
        by_record[i].append(subject)
    return Matches({i: tuple(s) for i, s in by_record.items()}, by_subject)


def target_host(target: str) -> str:
    """The host of a scan target: "https://[fe80::1]:8443/x" → "fe80::1"."""
    text = (target or "").strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0]
    if text.startswith("[") and "]" in text:
        text = text[1:text.index("]")]
    elif text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text


def target_keys(target: str) -> set[str]:
    """What recognizes a scan target: its address, or its host name."""
    text = target_host(target)
    addresses = parse_addresses(text)
    if addresses:
        return {f"ip:{addresses[0]}"}
    return name_keys(text)


def device_keys(name: str | None, serial: str | None) -> set[str]:
    keys = name_keys(name)
    if serial and serial.strip():
        keys.add(f"serial:{serial.strip().lower()}")
    return keys
