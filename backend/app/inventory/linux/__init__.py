"""
Known CVEs of a Linux distribution's packages, from the distribution's own
security advisories.

A distribution fixes a vulnerability in the version it ships, without moving
to the upstream version that fixes it: compared with NVD's upstream ranges,
an up-to-date Debian would look full of holes. Its advisories give, for each
package and CVE, the package version that contains the fix.

- releases: which distribution release a device runs, thus which advisories
- versions: package version order, as dpkg and rpm define it
- feeds: Debian security tracker, Ubuntu OVAL, OSV (Red Hat, Rocky, Alma)
- advisories: storage and daily refresh, only for the releases in use
- packages: installed packages -> CVEs
"""
