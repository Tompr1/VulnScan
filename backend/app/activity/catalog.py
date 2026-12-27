"""
The name of every action the activity log records.

A request is named after its route ("POST /scan/jobs" is "scan.launched"),
so the log reads as actions and not as URLs. Every route that changes
something must be listed here, in ``ACTIONS`` or in ``UNRECORDED``: a test
discovers the application's routes and fails on a missing one. Of the routes
that only read, the log keeps the files taken out of the platform and the
records of one machine, device, account or scan; not the lists and dashboards.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Category(str, Enum):
    SESSION = "session"  # signing in and out, changing one's password
    CLIENT = "client"  # opening a client or Root, managing the clients
    SCAN = "scan"  # scans, discoveries, schedules
    DATA = "data"  # what a client's technicians maintain: assets, context, findings
    ACCESS = "access"  # accounts, groups, grants
    SETTINGS = "settings"  # settings, credentials, connections, shared datasets
    PROBE = "probe"
    VIEW = "view"  # reading a sensitive record; its page polls, so it is recorded once in a while
    EXPORT = "export"  # data leaving the platform as a file
    ALERT = "alert"  # raised by app.activity.watch
    OTHER = "other"


@dataclass(frozen=True)
class Action:
    code: str  # stable: stored in the log
    label: str  # shown to people
    category: Category
    subject: str = ""  # type of the thing acted on
    subject_params: tuple[str, ...] = ()  # path parameters naming it


# A request to change something at an address the application does not have.
UNKNOWN = Action("request.unknown", "Request to an unknown address", Category.OTHER)

_S, _C, _N, _D, _A, _P, _B, _V, _E = (
    Category.SESSION, Category.CLIENT, Category.SCAN, Category.DATA, Category.ACCESS, Category.SETTINGS, Category.PROBE,
    Category.VIEW, Category.EXPORT,
)

ACTIONS: dict[tuple[str, str], Action] = {
    # Sessions
    ("POST", "/auth/login"): Action("session.login", "Sign-in", _S, "user"),
    ("POST", "/auth/logout"): Action("session.logout", "Signed out", _S),
    ("DELETE", "/access/sessions/{session_id}"): Action("session.revoked", "Ended a session", _S, "session", ("session_id",)),
    ("PUT", "/settings/users/me/password"): Action("session.password_changed", "Changed own password", _S, "user"),

    # Clients
    ("POST", "/auth/select-client/{client_id}"): Action("client.opened", "Opened a client", _C, "client", ("client_id",)),
    ("POST", "/auth/select-root"): Action("client.root_opened", "Opened Root", _C),
    ("POST", "/access/clients"): Action("client.created", "Created a client", _C, "client"),
    ("PATCH", "/access/clients/{client_id}"): Action("client.renamed", "Renamed a client", _C, "client", ("client_id",)),
    ("DELETE", "/access/clients/{client_id}"): Action("client.deleted", "Deleted a client", _C, "client", ("client_id",)),
    ("POST", "/access/client-groups"): Action("client_group.created", "Created a client group", _C, "client_group"),
    ("PATCH", "/access/client-groups/{group_id}"): Action("client_group.updated", "Updated a client group", _C, "client_group", ("group_id",)),
    ("DELETE", "/access/client-groups/{group_id}"): Action("client_group.deleted", "Deleted a client group", _C, "client_group", ("group_id",)),

    # Scans
    ("POST", "/scan/jobs"): Action("scan.launched", "Launched a scan", _N, "scan"),
    ("POST", "/scan/api-scanner/jobs"): Action("scan.api_launched", "Launched an API scan", _N, "scan"),
    ("POST", "/scan/iac/jobs"): Action("scan.iac_launched", "Launched an IaC scan", _N, "scan"),
    ("POST", "/scan/jobs/{job_id}/rescan"): Action("scan.relaunched", "Relaunched a scan", _N, "scan", ("job_id",)),
    ("POST", "/analytics/reverify"): Action("scan.reverified", "Launched a re-check of findings", _N, "scan"),
    ("POST", "/scan/jobs/{job_id}/cancel"): Action("scan.cancelled", "Cancelled a scan", _N, "scan", ("job_id",)),
    ("DELETE", "/scan/jobs/{job_id}"): Action("scan.deleted", "Deleted a scan", _N, "scan", ("job_id",)),
    ("POST", "/scan/schedules"): Action("schedule.created", "Scheduled a scan", _N, "schedule"),
    ("PUT", "/scan/schedules/{sched_id}/toggle"): Action("schedule.toggled", "Turned a scan schedule on or off", _N, "schedule", ("sched_id",)),
    ("DELETE", "/scan/schedules/{sched_id}"): Action("schedule.deleted", "Deleted a scan schedule", _N, "schedule", ("sched_id",)),
    ("POST", "/analytics/discover"): Action("discovery.launched", "Launched a network discovery", _N, "discovery"),
    ("POST", "/analytics/discover/jobs/{discovery_id}/cancel"): Action("discovery.cancelled", "Cancelled a network discovery", _N, "discovery", ("discovery_id",)),
    ("POST", "/scan/profiles"): Action("scan_profile.created", "Created a scan profile", _N, "scan_profile"),
    ("PUT", "/scan/profiles/{profile_id}"): Action("scan_profile.updated", "Updated a scan profile", _N, "scan_profile", ("profile_id",)),
    ("DELETE", "/scan/profiles/{profile_id}"): Action("scan_profile.deleted", "Deleted a scan profile", _N, "scan_profile", ("profile_id",)),
    ("POST", "/scan/api-scanner/parse"): Action("scan.api_spec_previewed", "Previewed an API specification", _N),
    ("POST", "/scan/iac/parse"): Action("scan.iac_previewed", "Previewed an IaC upload", _N),
    ("POST", "/scan/web-auth/inspect"): Action("scan.login_page_inspected", "Inspected a login page", _N),
    ("POST", "/scan/web-auth/test-login"): Action("scan.login_tested", "Tested a scan login", _N),

    # Data of a client
    ("POST", "/assets"): Action("asset.created", "Created an asset folder", _D, "asset"),
    ("POST", "/assets/from-hosts"): Action("asset.hosts_added", "Added discovered hosts to the assets", _D, "asset"),
    ("PATCH", "/assets/{asset_id}"): Action("asset.updated", "Updated an asset folder", _D, "asset", ("asset_id",)),
    ("DELETE", "/assets/{asset_id}"): Action("asset.deleted", "Deleted an asset folder", _D, "asset", ("asset_id",)),
    ("PUT", "/assets/{asset_id}/device"): Action("device.declared", "Set up a network device", _D, "network_device", ("asset_id",)),
    ("DELETE", "/assets/devices/{network_device_id}"): Action("device.removed", "Removed the network device settings of a target", _D, "network_device", ("network_device_id",)),
    ("POST", "/assets/devices/check"): Action("device.several_read", "Read several network devices", _N, "network_device"),
    ("PUT", "/assets/devices/schedule"): Action("device.schedule_set", "Scheduled the readings of network devices", _D, "network_device"),
    ("GET", "/assets/devices/report"): Action("device.report_downloaded", "Downloaded the report of the network devices", _V, "network_device"),
    ("POST", "/assets/devices/{network_device_id}/check"): Action("device.connection_tested", "Tested the connection to a network device", _N, "network_device", ("network_device_id",)),
    ("POST", "/assets/devices/{network_device_id}/host-key"): Action("device.host_key_approved", "Approved the SSH host key of a network device", _D, "network_device", ("network_device_id",)),
    ("GET", "/assets/devices/{network_device_id}/configurations/{configuration_id}"): Action("device.configuration_viewed", "Viewed the configuration of a network device", _V, "network_device", ("network_device_id",)),
    ("GET", "/assets/devices/{network_device_id}/configurations/{configuration_id}/assessment"): Action("device.configuration_assessed", "Viewed the diagnosis of a network device's configuration", _V, "network_device", ("network_device_id",)),
    ("GET", "/assets/devices/{network_device_id}/configurations/{configuration_id}/changes"): Action("device.configuration_compared", "Compared two configurations of a network device", _V, "network_device", ("network_device_id",)),
    ("PATCH", "/assets/{asset_id}/targets"): Action("asset.target_renamed", "Renamed a target", _D, "asset", ("asset_id",)),
    ("POST", "/scan/suppress"): Action("finding.suppressed", "Suppressed a finding", _D, "finding"),
    ("POST", "/ai/analyze"): Action("ai.analysis_started", "Started an AI analysis", _D, "scan"),
    ("POST", "/ai/poc"): Action("ai.poc_generated", "Generated a proof of concept", _D, "finding"),
    ("POST", "/graph/sync"): Action("graph.synced", "Rebuilt the attack graph", _D),
    ("POST", "/reports/templates"): Action("report_template.created", "Created a report template", _D, "report_template"),
    ("PATCH", "/reports/templates/{tpl_id}"): Action("report_template.updated", "Updated a report template", _D, "report_template", ("tpl_id",)),
    ("POST", "/reports/templates/{tpl_id}/clone"): Action("report_template.cloned", "Cloned a report template", _D, "report_template", ("tpl_id",)),
    ("DELETE", "/reports/templates/{tpl_id}"): Action("report_template.deleted", "Deleted a report template", _D, "report_template", ("tpl_id",)),
    ("PUT", "/business-context/profile"): Action("business.profile_updated", "Updated the client's business profile", _D),
    ("POST", "/business-context/services"): Action("business.service_created", "Created a critical service", _D, "asset"),
    ("POST", "/business-context/services/{asset_id}/targets"): Action("business.service_targets_added", "Added targets to a service", _D, "asset", ("asset_id",)),
    ("POST", "/business-context/zones"): Action("business.zone_created", "Created a network zone", _D, "network_zone"),
    ("PATCH", "/business-context/zones/{zone_id}"): Action("business.zone_updated", "Updated a network zone", _D, "network_zone", ("zone_id",)),
    ("DELETE", "/business-context/zones/{zone_id}"): Action("business.zone_deleted", "Deleted a network zone", _D, "network_zone", ("zone_id",)),
    ("POST", "/business-context/suggestions/refresh"): Action("business.suggestions_refreshed", "Refreshed the context suggestions", _D),
    ("POST", "/business-context/suggestions/decide"): Action("business.suggestions_decided", "Accepted or rejected context suggestions", _D),
    ("PUT", "/business-context/{subject_kind}/{subject_id}"): Action("business.context_set", "Set a business context", _D, "business_context", ("subject_kind", "subject_id")),
    ("DELETE", "/business-context/{subject_kind}/{subject_id}"): Action("business.context_cleared", "Cleared a business context", _D, "business_context", ("subject_kind", "subject_id")),
    ("POST", "/business-context/cmdb/preview"): Action("cmdb.previewed", "Previewed a CMDB export", _D),
    ("POST", "/business-context/cmdb/import"): Action("cmdb.imported", "Imported a CMDB", _D),
    ("DELETE", "/business-context/cmdb"): Action("cmdb.deleted", "Deleted the imported CMDB", _D),
    ("POST", "/business-context/cmdb/add-targets"): Action("cmdb.targets_added", "Added CMDB items as targets", _D),

    # Sensitive records read
    ("GET", "/scan/jobs/{job_id}"): Action("scan.viewed", "Viewed a scan", _V, "scan", ("job_id",)),
    ("GET", "/assets/targets/overview"): Action("target.viewed", "Viewed a machine", _V, "target"),
    ("GET", "/inventory/devices/{device_id}"): Action("device.viewed", "Viewed a device", _V, "device", ("device_id",)),
    ("GET", "/inventory/identities/{account_id}"): Action("identity.viewed", "Viewed a directory account", _V, "identity", ("account_id",)),

    # Files taken out of the platform
    ("GET", "/reports/{job_id}/download"): Action("report.downloaded", "Downloaded a scan report", _E, "scan", ("job_id",)),
    ("GET", "/business-context/services/report"): Action("business.service_report_downloaded", "Downloaded the report of a service", _E, "business_service"),
    ("GET", "/business-context/cmdb/export"): Action("cmdb.exported", "Exported the CMDB", _E),
    ("GET", "/activity/export"): Action("activity.exported", "Exported the activity log", _E),

    # Accounts and rights
    ("POST", "/access/users"): Action("user.created", "Created an account", _A, "user"),
    ("PATCH", "/access/users/{user_id}"): Action("user.updated", "Updated an account", _A, "user", ("user_id",)),
    ("DELETE", "/access/users/{user_id}"): Action("user.deleted", "Deleted an account", _A, "user", ("user_id",)),
    ("POST", "/settings/users"): Action("user.created", "Created an account", _A, "user"),
    ("DELETE", "/settings/users/{user_id}"): Action("user.deleted", "Deleted an account", _A, "user", ("user_id",)),
    ("PUT", "/settings/users/{user_id}/password"): Action("user.password_reset", "Reset an account's password", _A, "user", ("user_id",)),
    ("POST", "/access/user-groups"): Action("user_group.created", "Created a user group", _A, "user_group"),
    ("PATCH", "/access/user-groups/{group_id}"): Action("user_group.updated", "Updated a user group", _A, "user_group", ("group_id",)),
    ("DELETE", "/access/user-groups/{group_id}"): Action("user_group.deleted", "Deleted a user group", _A, "user_group", ("group_id",)),
    ("POST", "/access/grants"): Action("grant.created", "Gave access to a client", _A, "grant"),
    ("PATCH", "/access/grants/{grant_id}"): Action("grant.role_changed", "Changed the role of an access", _A, "grant", ("grant_id",)),
    ("DELETE", "/access/grants/{grant_id}"): Action("grant.deleted", "Removed an access", _A, "grant", ("grant_id",)),

    # Settings of a client
    ("POST", "/credentials"): Action("credential.created", "Added a scan credential", _P, "credential"),
    ("PUT", "/credentials/{cred_id}"): Action("credential.updated", "Updated a scan credential", _P, "credential", ("cred_id",)),
    ("DELETE", "/credentials/{cred_id}"): Action("credential.deleted", "Deleted a scan credential", _P, "credential", ("cred_id",)),
    ("PUT", "/settings/allowlist"): Action("settings.allowlist_updated", "Updated the scan allowlist", _P),
    ("PUT", "/settings/sla"): Action("settings.sla_updated", "Updated the remediation deadlines", _P),
    ("POST", "/settings/sla/reset"): Action("settings.sla_reset", "Reset the remediation deadlines", _P),
    ("PUT", "/settings/sla-alert"): Action("settings.sla_alert_updated", "Updated the deadline alerts", _P),
    ("PUT", "/settings/notifications"): Action("settings.notifications_updated", "Updated the notifications", _P),
    ("POST", "/settings/notifications/reset"): Action("settings.notifications_reset", "Reset the notifications", _P),
    ("PUT", "/settings/auto-ai"): Action("settings.auto_ai_updated", "Updated the automatic AI analysis", _P),
    ("PUT", "/settings/auto-report"): Action("settings.auto_report_updated", "Updated the automatic reports", _P),
    ("PUT", "/inventory/alert-settings"): Action("settings.inventory_alerts_updated", "Updated the device alerts", _P),
    ("PUT", "/inventory/identities/audit-policy"): Action("settings.identity_policy_updated", "Updated the identity audit policy", _P),
    ("POST", "/settings/integrations/test"): Action("integration.tested", "Tested an integration", _P, "integration"),
    ("POST", "/integrations/{provider}"): Action("integration.saved", "Saved an integration", _P, "integration", ("provider",)),
    ("POST", "/integrations/{provider}/test"): Action("integration.tested", "Tested an integration", _P, "integration", ("provider",)),
    ("DELETE", "/integrations/{provider}"): Action("integration.deleted", "Deleted an integration", _P, "integration", ("provider",)),
    ("POST", "/ai/providers"): Action("ai_provider.created", "Added an AI provider", _P, "ai_provider"),
    ("PUT", "/ai/providers/{provider_id}"): Action("ai_provider.updated", "Updated an AI provider", _P, "ai_provider", ("provider_id",)),
    ("DELETE", "/ai/providers/{provider_id}"): Action("ai_provider.deleted", "Deleted an AI provider", _P, "ai_provider", ("provider_id",)),
    ("POST", "/ai/providers/{provider_id}/test"): Action("ai_provider.tested", "Tested an AI provider", _P, "ai_provider", ("provider_id",)),
    ("POST", "/ai/providers/gemini/models"): Action("ai_provider.models_listed", "Listed the models of an AI key", _P),
    ("POST", "/inventory/connections"): Action("inventory_connection.created", "Added an inventory connection", _P, "inventory_connection"),
    ("PUT", "/inventory/connections/{connection_id}"): Action("inventory_connection.updated", "Updated an inventory connection", _P, "inventory_connection", ("connection_id",)),
    ("DELETE", "/inventory/connections/{connection_id}"): Action("inventory_connection.deleted", "Deleted an inventory connection", _P, "inventory_connection", ("connection_id",)),
    ("POST", "/inventory/connections/{connection_id}/test"): Action("inventory_connection.tested", "Tested an inventory connection", _P, "inventory_connection", ("connection_id",)),
    ("POST", "/inventory/connections/{connection_id}/sync"): Action("inventory_connection.synced", "Started an inventory sync", _P, "inventory_connection", ("connection_id",)),
    ("PUT", "/business-context/cmdb/glpi"): Action("glpi.saved", "Saved the GLPI connection", _P),
    ("DELETE", "/business-context/cmdb/glpi"): Action("glpi.deleted", "Deleted the GLPI connection", _P),
    ("POST", "/business-context/cmdb/glpi/test"): Action("glpi.tested", "Tested the GLPI connection", _P),
    ("POST", "/business-context/cmdb/glpi/sync"): Action("glpi.synced", "Started a GLPI sync", _P),

    # What every client shares
    ("POST", "/datasets"): Action("dataset.created", "Added a reference dataset", _P, "dataset"),
    ("POST", "/datasets/upload"): Action("dataset.uploaded", "Uploaded a reference dataset", _P, "dataset"),
    ("PATCH", "/datasets/{ds_id}"): Action("dataset.updated", "Updated a reference dataset", _P, "dataset", ("ds_id",)),
    ("PATCH", "/datasets/{ds_id}/toggle"): Action("dataset.toggled", "Turned a reference dataset on or off", _P, "dataset", ("ds_id",)),
    ("DELETE", "/datasets/{ds_id}"): Action("dataset.deleted", "Deleted a reference dataset", _P, "dataset", ("ds_id",)),
    ("POST", "/datasets/refresh"): Action("dataset.refresh_started", "Started a refresh of the reference datasets", _P),
    ("POST", "/datasets/refresh/cancel"): Action("dataset.refresh_cancelled", "Cancelled the refresh of the reference datasets", _P),
    ("PUT", "/settings/dataset-refresh"): Action("dataset.schedule_updated", "Updated the dataset refresh schedule", _P),
    ("POST", "/threat-intel/refresh"): Action("threat_intel.refreshed", "Rebuilt Threat Intel", _P),
    ("PUT", "/settings/leak-sources"): Action("leak_sources.updated", "Updated the leak sources", _P),
    ("POST", "/settings/leak-sources/check"): Action("leak_sources.checked", "Checked the leak sources", _P),
    ("PUT", "/activity/alert-channels/{provider}"): Action("alert_channel.saved", "Saved an alert channel", _P, "alert_channel", ("provider",)),
    ("DELETE", "/activity/alert-channels/{provider}"): Action("alert_channel.deleted", "Deleted an alert channel", _P, "alert_channel", ("provider",)),
    ("POST", "/activity/alert-channels/{provider}/test"): Action("alert_channel.tested", "Tested an alert channel", _P, "alert_channel", ("provider",)),
    ("POST", "/settings/update/trigger"): Action("platform.update_started", "Started a platform update", _P),

    # Probes
    ("POST", "/probes"): Action("probe.created", "Created a probe", _B, "probe"),
    ("POST", "/probes/{probe_id}/enrollment"): Action("probe.enrollment_renewed", "Renewed a probe's enrollment token", _B, "probe", ("probe_id",)),
    ("POST", "/probes/{probe_id}/revoke"): Action("probe.revoked", "Revoked a probe", _B, "probe", ("probe_id",)),
    ("DELETE", "/probes/{probe_id}"): Action("probe.deleted", "Deleted a probe", _B, "probe", ("probe_id",)),
    ("POST", "/probes/{probe_id}/update"): Action("probe.update_requested", "Requested a probe update", _B, "probe", ("probe_id",)),
    ("POST", "/probes/update-all"): Action("probe.update_all_requested", "Requested the update of every probe", _B),
    ("PUT", "/probes/clients/{workspace_id}/execution"): Action("probe.client_execution_updated", "Changed where a client's scans run", _B, "client", ("workspace_id",)),
    ("PUT", "/probes/clients/{workspace_id}/allowlist"): Action("probe.client_networks_updated", "Changed the networks a client's scans may reach", _B, "client", ("workspace_id",)),
    ("POST", "/probe/v1/enroll"): Action("probe.enrolled", "A probe enrolled", _B, "probe"),

    # osquery agents (the devices enroll through the agent gateway, a process of its own)
    ("PUT", "/osquery/settings"): Action("osquery.settings_updated", "Changed the osquery settings", _P),
    ("GET", "/osquery/settings/enroll-secret"): Action("osquery.secret_read", "Read the osquery enrollment secret", _P),
    ("POST", "/osquery/settings/rotate-secret"): Action("osquery.secret_rotated", "Replaced the osquery enrollment secret", _P),
    ("POST", "/osquery/nodes/{node_id}/approve"): Action("osquery.device_approved", "Approved an osquery device", _D, "osquery_device", ("node_id",)),
    ("POST", "/osquery/nodes/{node_id}/block"): Action("osquery.device_blocked", "Blocked an osquery device", _D, "osquery_device", ("node_id",)),
    ("DELETE", "/osquery/nodes/{node_id}"): Action("osquery.device_forgotten", "Deleted an osquery device for good", _D, "osquery_device", ("node_id",)),
    ("POST", "/osquery/nodes/{node_id}/trash"): Action("osquery.device_trashed", "Put an osquery device in the trash", _D, "osquery_device", ("node_id",)),
    ("POST", "/osquery/nodes/{node_id}/restore"): Action("osquery.device_restored", "Restored an osquery device from the trash", _D, "osquery_device", ("node_id",)),
    ("PUT", "/osquery/nodes/{node_id}/pilot"): Action("osquery.pilot_changed", "Changed whether an osquery device updates first", _D, "osquery_device", ("node_id",)),
    ("POST", "/osquery/nodes/{node_id}/update"): Action("osquery.update_asked", "Asked a device to update osquery", _D, "osquery_device", ("node_id",)),
    ("DELETE", "/osquery/nodes/{node_id}/update"): Action("osquery.update_cancelled", "Cancelled a device's osquery update", _D, "osquery_device", ("node_id",)),
    ("POST", "/osquery/rollout/resume"): Action("osquery.rollout_resumed", "Resumed the osquery updates", _D),
    ("POST", "/osquery/rollout/everyone"): Action("osquery.rollout_opened", "Opened the osquery updates to every device", _D),
    ("GET", "/osquery/installers/{platform}"): Action("osquery.installer_downloaded", "Downloaded an osquery installer", _E, "osquery_installer", ("platform",)),
    ("GET", "/osquery/uninstallers/{platform}"): Action("osquery.uninstaller_downloaded", "Downloaded an osquery uninstaller", _E, "osquery_uninstaller", ("platform",)),
    ("POST", "/osquery/links"): Action("osquery.link_created", "Created an osquery download link", _P, "osquery_link"),
    ("DELETE", "/osquery/links/{link_id}"): Action("osquery.link_revoked", "Revoked an osquery download link", _P, "osquery_link", ("link_id",)),
    ("POST", "/osquery/live/queries"): Action("osquery.query_asked", "Asked devices a live query", _D, "osquery_query"),
    ("POST", "/osquery/live/sql"): Action("osquery.sql_asked", "Ran their own SQL on devices", _D, "osquery_query"),
    ("POST", "/osquery/live/queries/{query_id}/cancel"): Action("osquery.query_cancelled", "Cancelled a live query", _D, "osquery_query", ("query_id",)),
    ("GET", "/osquery/live/queries/{query_id}/export"): Action("osquery.answers_exported", "Exported the answers to a live query", _E, "osquery_query", ("query_id",)),
    ("POST", "/osquery/shared/installer"): Action("osquery.installer_downloaded_by_link", "Downloaded an osquery installer through a link", _E, "osquery_installer"),
    ("POST", "/osquery/shared/uninstaller"): Action("osquery.uninstaller_downloaded_by_link", "Downloaded an osquery uninstaller through a link", _E, "osquery_uninstaller"),
    ("POST", "/probe/v1/jobs/{job_id}/report"): Action("probe.scan_reported", "A probe reported a scan", _B, "scan", ("job_id",)),
    ("POST", "/probe/v1/discoveries/{discovery_id}/report"): Action("probe.discovery_reported", "A probe reported a discovery", _B, "discovery", ("discovery_id",)),
    ("POST", "/probe/v1/device-checks/{check_id}/report"): Action("probe.device_check_reported", "A probe reported a connection test", _B, "network_device"),
}

# What the platform does on its own, on no one's request.
SCHEDULED_SCAN = Action("scan.schedule_ran", "A schedule launched a scan", _N, "scan")
SCHEDULED_DEVICE_READING = Action("device.schedule_ran", "A schedule read a network device", _N, "network_device")
SIGN_IN_FAILURES = Action("alert.sign_in_failures", "Repeated refused sign-ins", Category.ALERT, "sign_in")
NEW_ADDRESS = Action("alert.new_address", "Super admin at a new address", Category.ALERT, "user")
LOG_TRIMMED = Action("activity.trimmed", "Deleted the activity past its retention", Category.OTHER)
PURGED = Action("platform.purged", "Purged every client and account", _C)  # python -m app.purge
BACKGROUND_ACTIONS: tuple[Action, ...] = (SCHEDULED_SCAN, SCHEDULED_DEVICE_READING, SIGN_IN_FAILURES, NEW_ADDRESS, LOG_TRIMMED, PURGED)

# Several routes may stand for one action (an account is created from two places).
ACTIONS_BY_CODE: dict[str, Action] = {a.code: a for a in (*ACTIONS.values(), *BACKGROUND_ACTIONS, UNKNOWN)}

# The routine calls of the scan probes, every few seconds: no one's action.
UNRECORDED: frozenset[tuple[str, str]] = frozenset({
    # Opening a download link's page: its downloads are recorded.
    ("POST", "/osquery/shared/info"),
    ("POST", "/probe/v1/heartbeat"),
    ("POST", "/probe/v1/update-report"),
    ("POST", "/probe/v1/jobs/{job_id}/progress"),
    ("POST", "/probe/v1/discoveries/{discovery_id}/progress"),
    ("POST", "/probe/v1/reference/cve-records"),
})

_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def action_of(method: str, route_path: str | None) -> Action | None:
    """The action a request stands for, None when the log does not record it.
    ``route_path`` is the template of the route that answered ("/scan/jobs/
    {job_id}"), None when no route matched."""
    key = (method, route_path or "")
    if key in ACTIONS:
        return ACTIONS[key]
    if method not in _CHANGING_METHODS or key in UNRECORDED:
        return None
    return UNKNOWN
