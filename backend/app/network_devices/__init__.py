"""
Network devices (firewalls, switches…) of the Assets: a scan target with a
vendor, an SSH port, a credential and the SSH host key people approved.

    domain       vendors, kinds, outcomes of a connection test (pure)
    commands     the closed list of display commands, per operating system (pure)
    assignment   what the platform and a probe exchange about a test
    identity     reads the version, the model… in what a device answers (pure)
    drivers      per vendor, which commands to send for it
    shell        the interactive session: prompts, pagers, delays
    ssh          the test itself, run by the client's probe
    checks       platform side: declare a device, ask a test, read its result
"""
