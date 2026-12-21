"""
The validated live queries: what a technician asks a client's devices, one
SQL statement per system. Nothing here reads a sensitive table or the
arguments of processes (they may hold passwords); a test prepares every
statement against osquery's schema.

A query may take one value, typed by the person who asks. It is checked
against its kind, then written as an SQL string: it never changes the
statement.
"""
from __future__ import annotations

import ipaddress
from collections.abc import Mapping
from dataclasses import dataclass

from app.osquery.live.sql import LINUX, MACOS, WINDOWS

TEXT, PATH, ADDRESS = "text", "path", "address"
_MAX_LENGTH = {TEXT: 100, PATH: 400, ADDRESS: 45}
VALUE = "{value}"

SOFTWARE, EXPOSURE, ACCOUNTS, PROTECTION, HUNTING, SYSTEM = (
    "Software", "Exposure", "Accounts", "Protection", "Search", "System")


class InvalidValue(ValueError):
    pass


@dataclass(frozen=True)
class Parameter:
    label: str
    kind: str = TEXT
    placeholder: str = ""


@dataclass(frozen=True)
class LiveQuery:
    id: str
    title: str
    description: str
    category: str
    sql: Mapping[str, str]  # by system
    parameter: Parameter | None = None

    def statements(self, value: str | None = None) -> dict[str, str]:
        """The SQL to send, by system."""
        if self.parameter is None:
            return dict(self.sql)
        literal = _literal(checked_value(self.parameter, value))
        return {system: sql.replace(VALUE, literal) for system, sql in self.sql.items()}


def checked_value(parameter: Parameter, value: str | None) -> str:
    text = (value or "").strip()
    if not text:
        raise InvalidValue(f"{parameter.label}: a value is needed")
    if len(text) > _MAX_LENGTH[parameter.kind]:
        raise InvalidValue(f"{parameter.label}: {_MAX_LENGTH[parameter.kind]} characters at most")
    if not text.isprintable():
        raise InvalidValue(f"{parameter.label}: invalid characters")
    if parameter.kind == ADDRESS:
        try:
            return str(ipaddress.ip_address(text))
        except ValueError:
            raise InvalidValue(f"{parameter.label}: not an IP address") from None
    return text


def _literal(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def _everywhere(sql: str) -> dict[str, str]:
    return {WINDOWS: sql, MACOS: sql, LINUX: sql}


def _contains(column: str) -> str:
    return f"instr(lower({column}), lower({VALUE})) > 0"


_OWNER = "LEFT JOIN users u ON u.uid = p.uid"
_LINUX_PACKAGES = (
    "SELECT name, version, 'deb' AS format FROM deb_packages WHERE {0} "
    "UNION ALL SELECT name, version || '-' || release, 'rpm' FROM rpm_packages WHERE {0} ORDER BY name"
)
_REMOTE_TOOLS = (
    "teamviewer", "anydesk", "rustdesk", "screenconnect", "connectwise", "splashtop", "logmein", "atera", "ngrok",
    "supremo", "dwagent", "meshagent", "ultraviewer", "tightvnc", "winvnc", "vncserver", "radmin", "remoteutilities",
)
_ADMIN_GROUPS = (
    "SELECT u.username, u.uid, g.groupname, u.shell FROM user_groups ug JOIN groups g ON g.gid = ug.gid "
    "JOIN users u ON u.uid = ug.uid WHERE g.groupname IN ({0}) ORDER BY u.username"
)

QUERIES: tuple[LiveQuery, ...] = (
    LiveQuery(
        "software_by_name", "Find an application", "Where an application is installed, and in which version.", SOFTWARE,
        {WINDOWS: f"SELECT name, version, publisher, install_date FROM programs WHERE {_contains('name')} ORDER BY name",
         MACOS: f"SELECT name, bundle_short_version AS version, bundle_identifier, path FROM apps WHERE {_contains('name')} ORDER BY name",
         LINUX: _LINUX_PACKAGES.format(_contains("name"))},
        Parameter("Application name contains", placeholder="openssl"),
    ),
    LiveQuery(
        "browser_extension_by_name", "Find a browser extension", "Chrome, Edge and Brave profiles having an extension.", SOFTWARE,
        _everywhere(f"SELECT u.username, e.browser_type, e.name, e.version, e.identifier, e.state FROM users u "
                    f"CROSS JOIN chrome_extensions e USING (uid) WHERE {_contains('e.name')} ORDER BY u.username, e.name"),
        Parameter("Extension name contains", placeholder="translate"),
    ),
    LiveQuery(
        "windows_patches", "Windows updates installed", "The updates (KB) Windows lists as installed.", SOFTWARE,
        {WINDOWS: "SELECT hotfix_id, description, installed_on, installed_by FROM patches ORDER BY hotfix_id"},
    ),
    LiveQuery(
        "listening_ports", "Ports open to the network", "Programs waiting for connections from other machines.", EXPOSURE,
        _everywhere("SELECT DISTINCT l.port, CASE l.protocol WHEN 6 THEN 'tcp' WHEN 17 THEN 'udp' ELSE l.protocol END AS protocol, "
                    "l.address, p.name AS program, p.path FROM listening_ports l LEFT JOIN processes p ON p.pid = l.pid "
                    "WHERE l.port > 0 AND l.address NOT LIKE '127.%' AND l.address <> '::1' ORDER BY l.port"),
    ),
    LiveQuery(
        "connections_to_address", "Connections to an address", "Programs connected to an IP address right now.", EXPOSURE,
        _everywhere("SELECT s.remote_address, s.remote_port, s.local_port, s.state, p.name AS program, p.path "
                    f"FROM process_open_sockets s LEFT JOIN processes p ON p.pid = s.pid WHERE s.remote_address = {VALUE} ORDER BY p.name"),
        Parameter("IP address", ADDRESS, "203.0.113.7"),
    ),
    LiveQuery(
        "remote_access_tools", "Remote access tools running", "TeamViewer, AnyDesk, RustDesk, ScreenConnect, VNC, ngrok…", EXPOSURE,
        _everywhere("SELECT p.name, p.path, u.username FROM processes p " + _OWNER + " WHERE "
                    + " OR ".join(f"instr(lower(p.name), '{tool}') > 0" for tool in _REMOTE_TOOLS) + " ORDER BY p.name"),
    ),
    LiveQuery(
        "hosts_file", "Entries of the hosts file", "Names redirected on the device itself.", EXPOSURE,
        _everywhere("SELECT address, hostnames FROM etc_hosts WHERE hostnames NOT IN ('localhost', 'broadcasthost') ORDER BY address"),
    ),
    LiveQuery(
        "administrators", "Local administrators", "Accounts with full rights on the device.", ACCOUNTS,
        {WINDOWS: "SELECT u.username, u.type, u.description, g.groupname FROM user_groups ug JOIN groups g ON g.gid = ug.gid "
                  "JOIN users u ON u.uid = ug.uid WHERE g.group_sid = 'S-1-5-32-544' ORDER BY u.username",
         MACOS: _ADMIN_GROUPS.format("'admin'"),
         LINUX: _ADMIN_GROUPS.format("'sudo', 'wheel', 'root', 'admin'")},
    ),
    LiveQuery(
        "local_accounts", "Accounts that can sign in", "The device's own accounts.", ACCOUNTS,
        {WINDOWS: "SELECT username, uid, type, description, directory FROM users WHERE type = 'local' ORDER BY username",
         MACOS: "SELECT username, uid, shell, directory FROM users WHERE uid >= 500 AND username NOT LIKE '\\_%' ESCAPE '\\' ORDER BY username",
         LINUX: "SELECT username, uid, shell, directory FROM users WHERE shell NOT LIKE '%nologin' AND shell NOT LIKE '%/false' "
                "AND shell NOT LIKE '%/sync' ORDER BY username"},
    ),
    LiveQuery(
        "signed_in", "Who is signed in", "Sessions open right now, and where they come from.", ACCOUNTS,
        _everywhere("SELECT user, type, tty, host, datetime(time, 'unixepoch') AS since_utc FROM logged_in_users "
                    "WHERE type IN ('user', 'active', 'disconnected') ORDER BY user"),
    ),
    LiveQuery(
        "ssh_keys", "SSH keys allowed in", "Public keys that open a session on the device.", ACCOUNTS,
        {system: "SELECT u.username, k.algorithm, k.comment, k.key_file FROM users u CROSS JOIN authorized_keys k USING (uid) ORDER BY u.username"
         for system in (MACOS, LINUX)},
    ),
    LiveQuery(
        "disk_encryption", "Disk encryption", "BitLocker, FileVault or LUKS on the device's disks.", PROTECTION,
        {WINDOWS: "SELECT drive_letter, protection_status, conversion_status, encryption_method, percentage_encrypted FROM bitlocker_info",
         MACOS: "SELECT name, encrypted, type, filevault_status FROM disk_encryption",
         LINUX: "SELECT name, encrypted, type FROM disk_encryption"},
    ),
    LiveQuery(
        "firewall_antivirus", "Firewall and antivirus", "What the system says of its own protections.", PROTECTION,
        {WINDOWS: "SELECT firewall, antivirus, autoupdate, user_account_control FROM windows_security_center",
         MACOS: "SELECT CASE a.global_state WHEN 0 THEN 'off' ELSE 'on' END AS firewall, a.stealth_enabled, g.assessments_enabled AS gatekeeper, "
                "s.enabled AS system_integrity_protection FROM alf a, gatekeeper g, sip_config s WHERE s.config_flag = 'sip'",
         LINUX: "SELECT id AS service, active_state, unit_file_state FROM systemd_units WHERE id IN "
                "('ufw.service', 'firewalld.service', 'nftables.service', 'clamav-daemon.service', 'falcon-sensor.service', 'mdatp.service')"},
    ),
    LiveQuery(
        "process_by_name", "Find a running program", "Where a program is running, since when and for whom.", HUNTING,
        _everywhere("SELECT p.pid, p.name, p.path, u.username, datetime(p.start_time, 'unixepoch') AS started_utc "
                    f"FROM processes p {_OWNER} WHERE {_contains('p.name')} ORDER BY p.name"),
        Parameter("Program name contains", placeholder="chrome"),
    ),
    LiveQuery(
        "file_by_path", "Find a file", "Whether a file exists at this exact path, with its SHA-256.", HUNTING,
        _everywhere("SELECT f.path, f.size, datetime(f.mtime, 'unixepoch') AS modified_utc, h.sha256 FROM file f "
                    f"LEFT JOIN hash h ON h.path = f.path WHERE f.path = {VALUE}"),
        Parameter("Full path", PATH, "/usr/bin/ssh"),
    ),
    LiveQuery(
        "startup_items", "Programs started with the device", "Start-up entries of the system and of its users.", HUNTING,
        _everywhere("SELECT name, path, type, status, username FROM startup_items ORDER BY name"),
    ),
    LiveQuery(
        "scheduled_tasks", "Scheduled tasks", "Tasks other than those Windows ships with; cron jobs on macOS and Linux.", HUNTING,
        {WINDOWS: "SELECT name, path, enabled, datetime(last_run_time, 'unixepoch') AS last_run_utc FROM scheduled_tasks "
                  "WHERE path NOT LIKE '\\Microsoft\\%' ORDER BY path",
         **{system: "SELECT path, minute, hour, day_of_month, month, day_of_week, event FROM crontab ORDER BY path" for system in (MACOS, LINUX)}},
    ),
    LiveQuery(
        "uptime", "Time since the last restart", "Devices that have not restarted for long miss updates.", SYSTEM,
        _everywhere("SELECT days, hours, minutes FROM uptime"),
    ),
    LiveQuery(
        "disk_space", "Free disk space", "Free space of the device's disks, in GB.", SYSTEM,
        {WINDOWS: "SELECT device_id AS disk, round(free_space / 1e9, 1) AS free_gb, round(size / 1e9, 1) AS size_gb FROM logical_drives WHERE size > 0",
         **{system: "SELECT path AS disk, round(1.0 * blocks_available * blocks_size / 1e9, 1) AS free_gb, "
                    "round(1.0 * blocks * blocks_size / 1e9, 1) AS size_gb FROM mounts WHERE blocks > 0 AND device LIKE '/dev/%' ORDER BY path"
            for system in (MACOS, LINUX)}},
    ),
    LiveQuery(
        "network_addresses", "Network addresses", "The device's IP addresses.", SYSTEM,
        _everywhere("SELECT interface, friendly_name, address, mask FROM interface_addresses "
                    "WHERE address NOT LIKE '127.%' AND address <> '::1' ORDER BY interface"),
    ),
)
BY_ID = {query.id: query for query in QUERIES}
