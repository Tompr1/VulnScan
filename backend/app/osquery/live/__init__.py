"""
Live queries: a question asked now to one device, some of them or all of a
client's, and the answers as they arrive.

- ``catalog``  — the validated queries anyone but a viewer may run;
- ``sql``      — what an administrator's own SQL may say: it is prepared
                 against osquery's published schema before it reaches a device;
- ``service``  — asking, following and reading (the platform's side);
- ``delivery`` — handing the questions over and taking the answers back (the
                 agent gateway's side).

Devices come and ask for their questions every minute; nothing connects to
them. A question expires: a device that was off does not run it days later.
The tables that would read secrets, take files away or reach the network
from the device are turned off in the agents themselves (sensitive.py), and
refused here as well.
"""
