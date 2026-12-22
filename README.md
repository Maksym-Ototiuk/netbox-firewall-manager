# NetBox Firewall Manager

A [NetBox](https://github.com/netbox-community/netbox) plugin for central
management of host firewall policies. The first supported platform is Ubuntu
with **UFW** or **nftables**, deployed with the Ansible roles
[ansible-role-ufw](https://github.com/Maksym-Ototiuk/ansible-role-ufw) and
[ansible-role-nft](https://github.com/Maksym-Ototiuk/ansible-role-nft).

> **Status: alpha.** Version 0.3.0 contains the building blocks of policies:
> **objects, groups and personal access methods**. Policies, rules,
> rendering and deployment are planned (see [TODO](#todo)). Until version 1.0
> the database schema can change without a migration path, see
> [Upgrading](#upgrading-before-10).

## What problems it solves

Host firewalls are usually configured server by server, with addresses and
ports copied into each configuration. NetBox already knows the addresses of
devices, virtual machines, interfaces and prefixes. Firewall Manager uses
them directly: a group can contain a device or an interface, and it follows
the IP addresses that NetBox has for them.

The plugin keeps the firewall catalog in one place, like the object catalogs
of FortiManager or Check Point:

- **address objects** (hosts, networks, ranges, wildcard masks);
- **service objects** (TCP, UDP and TCP/UDP ports, ICMP, IP protocols);
- **targets**, the servers whose firewall is managed;
- **groups** of these objects and of NetBox objects, which can be nested.

Each user keeps their own **access methods** (SSH keys, API tokens) for the
targets, encrypted and hidden from everybody else, administrators included.

For every group the plugin shows whether each firewall technology can
express it (**compliance**), which values are duplicated, and what the group
resolves to.

## Features

- Menu **Firewall Manager (beta)** with the sections *Objects & Groups*,
  *Access* and *Settings*.
- Address objects: host, network, range and IPv4 wildcard (non-contiguous
  mask), IPv4 and IPv6.
- Service objects: TCP, UDP or TCP/UDP with one list of ports, ICMP and
  ICMPv6 (type and code), IP protocol number.
- Targets: firewall (UFW or nftables), optional link to a device or virtual
  machine, management address and port.
- Interface objects: names of network interfaces that are not in NetBox,
  for the interface of rules.
- Optional object names: an object without a name is shown by its value.
- Bulk create from one pattern, as in NetBox, for example
  `10.0.[1-3].0/24`, `6[1-3]00` or `Gi0/[1-3]`: one object per value.
- A default address group **Internet**: any IPv4 and IPv6 address except
  private, special-purpose and reserved networks.
- Address groups with address objects, NetBox IP addresses, prefixes,
  interfaces, VM interfaces, devices and virtual machines, nested address
  groups and excluded members (*except*).
- Service groups, target groups and interface groups (interface objects and
  NetBox interfaces), nested.
- IPv4 / IPv6 switches per address group.
- Automatic compliance with UFW and nftables, duplicate detection and a
  content hash, recalculated when a member changes, including changes of
  NetBox objects (for example an IP address moved to another interface).
- Roles with colors for objects and groups.
- Filters for compliance, duplicates and unused objects and groups.
- Bulk import, export, edit and delete; global search; REST API and GraphQL.
- Access methods: personal SSH keys and API tokens, encrypted at rest, and
  the choice of the SSH key per target.

## Usage

### Objects

Go to *Firewall Manager (beta) → Objects* and click *Add*. Choose the type
first: the form shows the fields of that type.

| Type      | Kind     | Value                                                    |
| --------- | -------- | -------------------------------------------------------- |
| Address   | Host     | `10.0.0.1` or `2001:db8::1`                              |
| Address   | Network  | `10.0.0.0/24`; host bits must be zero                    |
| Address   | Range    | first and last address, `10.0.0.10` – `10.0.0.20`        |
| Address   | Wildcard | IPv4 address and wildcard mask, `10.0.0.1` / `0.0.255.0` |
| Service   | TCP      | ports: `80,443,8000-8100`, `6[1-3]00`                    |
| Service   | UDP      | ports, as for TCP                                        |
| Service   | TCP/UDP  | ports, the same for TCP and UDP (for example DNS: `53`)  |
| Service   | ICMP     | ICMP or ICMPv6, optional type and code                   |
| Service   | IP       | IP protocol number, for example `47` (GRE)               |
| Target    | –        | firewall, device or VM, management address, port         |
| Interface | –        | an interface name, for example `wg0` or `Gi0/1`          |

A service with several ports, or a TCP/UDP service, is shown with an
*Expanded* note: it becomes one rule entry per protocol and port.

The management address of a target is, in this order: the selected NetBox IP
address or host object, otherwise the primary IP address of the linked
device or virtual machine. The default management port is 22.

The type of an object cannot be changed after it is created.

**Names** are optional and need not be unique. An object without a name is
shown by its value: the first value, followed by `,...` when it has more
(`TCP 80,...`); a target by its device or virtual machine. Selection lists
show the description of each object under its name, and the member table of
a group has a description column: describe objects that share a name. In
CSV import, the host object of a target (`address_object`) is given by its
ID.

**Interface objects** give the interface of rules (`in on wg0` in UFW,
`iifname` / `oifname` in nftables) for interfaces that are not in NetBox.
An interface of a NetBox device or virtual machine needs no object: put it
into an interface group, or (planned) directly into a rule. The name is
any text of 1 to 64 characters, as the name of a NetBox interface, for
example `wg0`, `port1` or `GigabitEthernet0/1`. The plugin does not check
that the device accepts the name (Linux: up to 15 characters, without
spaces, `/` or `:`): as with an address, a wrong name makes a rule that does
not work. Wildcards such as `eth*` are not supported.

### Bulk create

*Bulk Create* creates many addresses, services or interfaces at once. Open
it with the tab *Bulk Create* of the add form (the button *Add* next to
*Objects* in the menu or on the object list). Enter one pattern, as when
NetBox creates interfaces or IP addresses; each value it expands to becomes
one object. Lists and ranges go inside square brackets:

- addresses: `10.0.[1-3].1` creates three hosts; with the address type
  *Network*, `10.[1-2].0.0/16` creates two networks;
- services: `6[1-3]00` creates three TCP, UDP or TCP/UDP services, one per
  port; `8000-8100` creates one service with the range;
- interfaces: `wg[0-3]` creates `wg0` to `wg3`, `Gi0/[1-3]` creates `Gi0/1`
  to `Gi0/3`, `[ge,xe]-0/0/[0-1]` four interfaces.

Text outside square brackets is taken as it is: `tun0, wg0` is not a list
but one interface name.

The name is optional. Use `{value}` in it (and `{protocol}` for services:
`tcp`, `udp` or `tcp-udp`), for example `web-{value}` or
`{protocol}-{value}`; without a name, each object is shown by its value.
Patterns are accepted only here; the address field of the normal form takes
one value.

### Groups

Go to *Firewall Manager (beta) → Groups* and click *Add*. A group has a type:

- **Address group**: address objects, address groups, and NetBox IP
  addresses, prefixes, interfaces (all their IP addresses), VM interfaces,
  devices and virtual machines (their primary IPv4 and IPv6 addresses).
  Members can be **excluded** (*except*).
- **Service group**: service objects and service groups.
- **Target group**: targets and target groups.
- **Interface group**: interface objects, interface groups, and NetBox
  interfaces and VM interfaces. A NetBox interface stands for the interface
  itself here (in an address group, for its IP addresses); a policy will
  apply it only on the target of its device or virtual machine, so one group
  can hold, for example, the uplinks of several servers. Renaming or moving
  an interface recalculates the group.

NetBox objects that are members of a group cannot be deleted: IP addresses,
prefixes, interfaces, VM interfaces, devices and virtual machines. NetBox
refuses with the list of the group memberships that depend on the object
(in the REST API: 409 Conflict); remove it from the groups first. A device
or virtual machine cannot be deleted either while one of its interfaces, or
an IP address of its interfaces, is a member: NetBox would delete them with
it. So a group never shrinks silently when NetBox objects are deleted.
What a member passes on can still change: an IP address deleted from a
member interface, or a new primary IP of a member device, changes the group,
which is recalculated.

Groups can be nested, but not in a loop: the form explains which groups
already contain each other. The type of a group cannot be changed while the
group has members or is a member of another group.

An address group has the switches **IPv4** and **IPv6** (both on by
default, at least one required). Along nested groups the switches are
intersected: a nested group can only narrow what its parent passes on. A
member whose addresses are all filtered out is shown in red with a tooltip.

The group page shows:

- on the left, the attributes and the **compliance** with UFW and nftables
  (✓ / ✗, the tooltip explains the criteria);
- on the right, the tags, comments, and a **summary** per member kind in the
  form *direct members / resolved values*;
- at the bottom, the **members** with their type, name, value (for a
  device, its primary IP addresses) and description: one row per direct
  member, a nested group is one row with its number of values. Click a
  column header to sort by it (again for the reverse order): addresses sort
  by value, IPv4 before IPv6, names in natural order (`host9` before
  `host10`). The **quick search** above the table finds members by name,
  value or description (part of the text, case ignored); it does not look
  into the values of nested groups.

Excluded members of nested groups are not subtracted from the values of the
parent group on its page; they are counted instead: the summary row
*Excluded in nested groups*, and for a nested group in the member table, for
example *2 values, 27 excluded*. The rules of policies will apply them.

The row *Duplicates* tells whether the group contains a value more than
once: *None*, or an orange row that lists the values in its tooltip. In the
group list, the column *Duplicates* marks such groups in orange. A note also
tells when an object or group is not used in any group; both can be found
with the list filters.

### The group *Internet*

When the plugin tables are created, the plugin creates the address group
**Internet**: the objects *Any IPv4* (`0.0.0.0/0`) and *Any IPv6* (`::/0`),
except the networks that are not reachable on the Internet (IANA
special-purpose registries, RFC 6890):

- IPv4: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`,
  `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`,
  `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`,
  `224.0.0.0/4`, `240.0.0.0/4`;
- IPv6: `::/128`, `::1/128`, `::ffff:0:0/96`, `64:ff9b:1::/48`, `100::/64`,
  `2001:2::/48`, `2001:db8::/32`, `3fff::/20`, `5f00::/16`, `fc00::/7`,
  `fe80::/10`, `fec0::/10`, `ff00::/8`.

Each network is an address object with the RFC in its description. The
group and the objects are ordinary objects: change or delete them as you
like; they are not created again. Because the group uses *except*, it is
compliant with nftables only. The setting `create_default_objects` turns
this off.

### Access methods

*Firewall Manager (beta) → Access Methods* lists your own access methods. Every
user who can log in manages their own; no permission is needed.

- **SSH key**: the SSH user, how the deployment becomes root, and the whole
  private key file (OpenSSH or PEM format). The key must be protected by a
  passphrase (setting `require_ssh_key_passphrase`). The passphrase will be
  asked for at deployment and is never stored. Ed25519, ECDSA and RSA keys
  (2048 bits or more) are accepted. Not accepted: DSA keys, security keys (FIDO,
  `sk-ssh-ed25519`, `sk-ecdsa-sha2-nistp256`), RSA keys shorter than 2048
  bits, public keys and keys in the PuTTY format (`.ppk`). Convert a PuTTY
  key with `puttygen key.ppk -O private-openssh -o key`. The form shows
  this list in the tooltip of the key field.

  **Privilege escalation**, for the deployment, which needs root on the
  targets: *sudo without password* (default), *sudo with password* (the
  password is asked for at deployment and never stored, like the
  passphrase), or *none* when the SSH user is `root`.
- **API token**: for management systems (planned), with an optional user
  name.

The secret is encrypted with the key from the setting `encryption_key` and
is never shown again, not even to its owner; to replace it, upload it again.
The page of an SSH key shows its type, fingerprint and public key.

Access methods are personal:

- other users do not see them;
- superusers see that they exist (name, type, owner, dates), but cannot see
  their details, change or delete them;
- deleting a user deletes their access methods (this is how access is
  revoked);
- the change log records who created, changed or deleted an access method,
  without the secret, the SSH user, the privilege escalation and the key
  details. Which key a user selects for a target is not recorded.

**SSH key per target.** Mark one SSH key as *default*: it is used for all
targets. To use another key for some targets, select them in the form of
that key, or use the panel *My access method* on the page of a target
(*Change*). Each user makes their own choice.

### Compliance

| Technology | Address group                              | Service group                                         | Target group                | Interface group |
| ---------- | ------------------------------------------ | ----------------------------------------------------- | --------------------------- | --------------- |
| UFW        | no wildcards, no ranges, no excluded members | TCP, UDP and the IP protocols ESP, AH, GRE, IGMP, IPv6 | all targets use UFW        | always (one rule per interface) |
| nftables   | always                                     | always                                                | all targets use nftables    | always          |

Nested groups count: a group is compliant only if everything it resolves to
is compliant.

## Limitations

- Duplicates are exact values only; overlapping networks are not detected
  yet.
- Members of groups cannot be imported from CSV yet; import creates groups
  with their own fields only.
- Objects and groups that are members of a group cannot be deleted; remove
  them from the group first. The same holds for NetBox IP addresses,
  prefixes, interfaces, VM interfaces, devices and virtual machines.
- Interface names are not checked against the rules of the device (for
  Linux: up to 15 characters, without spaces, `/` or `:`); wildcards
  (`veth*`) are not supported.
- Groups are recalculated in the request that changes them. Very large group
  hierarchies can make such requests slower.
- No policies, rules or deployment yet: access methods are stored, but not
  used yet.
- Access methods have no REST API and no GraphQL: secrets are entered in the
  web interface only.

## Compatibility

| Plugin | NetBox        | Python      |
| ------ | ------------- | ----------- |
| 0.1.x  | 4.7.7 – 4.7.x | 3.12 – 3.14 |
| 0.2.x  | 4.7.7 – 4.7.x | 3.12 – 3.14 |
| 0.3.x  | 4.7.7 – 4.7.x | 3.12 – 3.14 |

## Installation

Activate the NetBox virtual environment and install the package:

```shell
source /opt/netbox/venv/bin/activate
pip install netbox-firewall-manager
```

To keep the plugin installed after NetBox upgrades, add it to
`local_requirements.txt`:

```shell
echo netbox-firewall-manager >> /opt/netbox/local_requirements.txt
```

To try the latest code that is not released yet, install it from GitHub
instead:

```shell
pip install git+https://github.com/Maksym-Ototiuk/netbox-firewall-manager
```

Enable the plugin in `/opt/netbox/netbox/netbox/configuration.py` and set
the key that encrypts the secrets of access methods (see
[Settings](#settings)):

```python
PLUGINS = [
    'netbox_firewall_manager',
]

PLUGINS_CONFIG = {
    'netbox_firewall_manager': {
        'encryption_key': '<a random string of at least 32 characters>',
    },
}
```

Apply the database migrations, collect the static files (the scripts of
the plugin), update the search index and restart NetBox:

```shell
cd /opt/netbox/netbox
python3 manage.py migrate netbox_firewall_manager
python3 manage.py collectstatic --no-input
python3 manage.py reindex --lazy
sudo systemctl restart netbox netbox-rq
```

## Upgrading (before 1.0)

Until version 1.0 the initial migration is rewritten instead of adding new
migrations. When a version changes the database schema, its entry in the
[CHANGELOG](CHANGELOG.md) says so, and **the plugin data is deleted on that
upgrade**. Before you install such a version, remove the plugin tables with
the version that is installed:

```shell
cd /opt/netbox/netbox
python3 manage.py migrate netbox_firewall_manager zero
```

Then install the new version, apply the migrations and restart NetBox as
described in [Installation](#installation). A version without such a note
is installed over the previous one, and the data is kept.

## Settings

Settings go to `PLUGINS_CONFIG['netbox_firewall_manager']` in the NetBox
configuration.

| Setting                      | Default | Meaning |
| ---------------------------- | ------- | ------- |
| `encryption_key`             | none    | Key that encrypts the secrets of access methods, at least 32 characters. Without it, access methods cannot be added. |
| `previous_encryption_keys`   | `[]`    | Former keys, used only to decrypt secrets while the key is changed. |
| `require_ssh_key_passphrase` | `True`  | SSH keys must be protected by a passphrase. |
| `create_default_objects`     | `True`  | Create the group *Internet* and its objects when the plugin tables are created. |

All settings with their default values:

```python
PLUGINS_CONFIG = {
    'netbox_firewall_manager': {
        # Key that encrypts the secrets of access methods, at least 32
        # characters. Without it, access methods cannot be added.
        'encryption_key': None,
        # Former keys: only decrypt secrets while the key is changed
        'previous_encryption_keys': [],
        # SSH keys must be protected by a passphrase
        'require_ssh_key_passphrase': True,
        # Create the group Internet and its objects when the plugin tables
        # are created
        'create_default_objects': True,
    },
}
```

Generate the encryption key once and keep it with the NetBox configuration
(it is not stored in the database, so a database dump alone does not reveal
the secrets; without the key, the secrets are lost):

```shell
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
```

To change the key: set the new key as `encryption_key`, move the old one to
`previous_encryption_keys`, restart NetBox and run

```shell
python3 manage.py firewall_manager_reencrypt
```

then remove the old key from `previous_encryption_keys`.

## REST API and GraphQL

REST API endpoints, under `/api/plugins/firewall-manager/`:

| Endpoint          | Objects                    |
| ----------------- | -------------------------- |
| `roles/`          | roles                      |
| `objects/`        | address, service, target and interface objects |
| `groups/`         | groups                     |
| `group-members/`  | members of groups          |

Port lists are written as lists of inclusive ranges, like VLAN ID ranges in
NetBox: `"ports": [[80, 80], [8000, 8100]]`. The calculated fields of
groups (`compliant_ufw`, `compliant_nftables`, `has_duplicates`,
`content_hash`) are read-only.

GraphQL query fields: `firewall_role`, `firewall_object`, `firewall_group`,
`firewall_group_member` and their `_list` variants.

Access methods are not available in the REST API and GraphQL.

## Development

The tests run under NetBox with PostgreSQL and Redis. With a NetBox
development checkout:

```shell
pip install -e .
ln -s "$(pwd)/testing/configuration_testing.py" /path/to/netbox/netbox/netbox/configuration.py
cd /path/to/netbox/netbox
python3 manage.py makemigrations netbox_firewall_manager --check
python3 manage.py test netbox_firewall_manager.tests
```

The test configuration reads `NETBOX_DB_HOST`, `NETBOX_DB_PORT`,
`NETBOX_REDIS_HOST` and `NETBOX_REDIS_PORT` from the environment. Set
`NETBOX_DEVELOPER=1` to allow `makemigrations`.

Lint with [ruff](https://docs.astral.sh/ruff/) 0.15:

```shell
ruff check netbox_firewall_manager testing scripts
```

### Releases

A release is published to PyPI by GitHub Actions (`publish.yaml`) when a tag
`v<version>` is pushed:

1. Set the version in `netbox_firewall_manager/version.py`,
   `netbox_firewall_manager/tests/test_load.py` and `pyproject.toml`.
2. Give the version its section in `CHANGELOG.md`, for example
   `## 0.1.0 (2026-12-12)`.
3. Commit, then tag and push: `git tag v0.1.0 && git push origin main v0.1.0`.

The workflow checks that the versions match, runs the lint and the tests,
publishes the package and creates a GitHub release with the CHANGELOG
section.

## TODO

Planned work, in this order:

1. **Policies and rules**: policies assigned to targets and target groups,
   stacked by weight, with a compliance type, rules that can be disabled,
   IPv4 / IPv6 switches per rule, and a note on groups with the number of
   policies that wait for recalculation.
2. **Rendering**: variables for the UFW and nftables roles, a revision hash
   (installed and current), recalculation after changes and on a schedule.
3. **Deployment** with Ansible from the NetBox server, in queues and workers
   of its own, each run isolated (own ssh-agent, own connection and data
   directories), with the access method of the user who deploys; the
   passphrase of the SSH key is asked for at deployment and never stored.
4. Best practices document.
5. Import of group members; detection of overlapping networks; NetBox IP
   ranges, NetBox services and FQDNs as members.

## Roadmap

On request, open an
[issue](https://github.com/Maksym-Ototiuk/netbox-firewall-manager/issues):

- external runners (AWX / Ansible Automation Platform);
- FortiManager, Check Point SMS, FortiGate, Cisco and Windows firewalls.

## Version history

See [CHANGELOG.md](CHANGELOG.md).

## License

[Apache License 2.0](LICENSE).
