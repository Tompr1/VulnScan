"""
osquery tables no one may read on a client's devices, administrators
included. They are turned off in the agent (--disable_tables, set by the
installer), so that even the platform cannot use them, and refused in SQL
before it is sent.
"""
from __future__ import annotations

# The device would call an address of the query's choosing, or its cloud's
# metadata service (which hands out credentials).
NETWORK_TABLES = (
    "curl", "curl_certificate", "prometheus_metrics",
    "ec2_instance_metadata", "ec2_instance_tags", "azure_instance_metadata", "azure_instance_tags", "ycloud_instance_metadata",
)
# The contents of files, whole or in part.
FILE_TABLES = ("carves", "yara", "yara_file", "yara_process", "yara_events", "augeas", "plist", "preferences", "windows_search")
# Secrets in clear: environment variables, typed commands, firmware settings, password entries.
SECRET_TABLES = (
    "process_envs", "docker_containers", "docker_container_envs", "lxd_instance_config", "shell_history", "powershell_events",
    "nvram", "shadow",
)
SENSITIVE_TABLES = frozenset(NETWORK_TABLES + FILE_TABLES + SECRET_TABLES)
