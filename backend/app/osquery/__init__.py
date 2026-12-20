"""
osquery agents installed on the clients' devices (PCs, Macs, Linux).

Devices talk to the platform itself, never to the clients' probes, through
the agent gateway: a process of its own (``gateway_app``) that holds no
platform secret and reaches the database with a role limited to these
tables. Each client is cut off from the others four times over:

1. its own address: /agent/<public_id>/… (``public_id`` is random);
2. its own enrollment secret, refused on another client's address;
3. one node key per device, bound to the client that enrolled it;
4. PostgreSQL row-level security: once the gateway has resolved the client
   from the address, its database role only sees that client's devices.

- ``keys``           — secrets, node keys, public ids (stored as digests);
- ``enrollment``     — who may enroll, and in which state (pure rules);
- ``gateway``        — what the gateway does with the database;
- ``administration`` — what a client's administrators do (settings, approvals);
- ``database``       — the gateway's database role and row-level security.
"""
