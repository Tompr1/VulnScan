"""
What is missing in a device's configuration, and its score from A to F.

    reading.py     the masked text -> blocks (Fortinet) or lines (the others)
    model.py       a rule, what it answers, the score
    common.py      the rules several vendors share, with their own settings
    fortinet.py    the rules of FortiOS and FortiSwitchOS
    aruba.py       the rules of the HPE Aruba systems
    cisco.py       the rules of IOS, IOS XE, NX-OS and ASA
    assessment.py  runs those of a system on a configuration

Devices show what differs from their factory settings: a rule on something
absent must know the factory value, from the vendor's reference. When the
configuration cannot tell, the rule answers "unknown" and does not count.
"""
