# NetBox Firewall Manager

A [NetBox](https://github.com/netbox-community/netbox) plugin for central
management of host firewall policies. The first supported platform is Ubuntu
with **UFW** or **nftables**, deployed with the Ansible roles
[ansible-role-ufw](https://github.com/Maksym-Ototiuk/ansible-role-ufw) and
[ansible-role-nft](https://github.com/Maksym-Ototiuk/ansible-role-nft).

> **Status: alpha.** Version 0.1.0 contains the building blocks of policies:
> **objects and groups**. Policies, rules, rendering and deployment are
> planned (see [TODO](#todo)). Until version 1.0 the database schema can
> change without a migration path, see [Upgrading](#upgrading-before-10).

## What problems it solves

Host firewalls are usually configured server by server, with addresses and
ports copied into each configuration. NetBox already knows the addresses of
devices, virtual machines, interfaces and prefixes. Firewall Manager uses
them directly: a group can contain a device or an interface, and it follows
the IP addresses that NetBox has for them.

The plugin keeps the firewall catalog in one place, like the object catalogs
of FortiManager or Check Point:

- **address objects** (hosts, networks, ranges, wildcard masks);
- **service objects** (TCP/UDP ports, ICMP, IP protocols);
- **targets**, the servers whose firewall is managed;
- **groups** of these objects and of NetBox objects, which can be nested.

For every group the plugin shows whether each firewall technology can
express it (**compliance**), which values are duplicated, and what the group
resolves to.

## Features

- Menu **Firewall Manager** with the sections *Objects & Groups* and
  *Organization*.
- Address objects: host, network, range and IPv4 wildcard (non-contiguous
  mask), IPv4 and IPv6.
- Service objects: TCP/UDP (TCP and UDP port lists in one service), ICMP and
  ICMPv6 (type and code), IP protocol number.
- Targets: firewall (UFW or nftables), platform (Ubuntu 24.04 or 26.04),
  optional link to a device or virtual machine, management address and port.
- Bulk create with patterns, for example `10.0.[1-3].0/24` or `6[1-3]00`:
  one object per value.
- Address groups with address objects, NetBox IP addresses, prefixes,
  interfaces, VM interfaces, devices and virtual machines, nested address
  groups and excluded members (*except*).
- Service groups and target groups, nested.
- IPv4 / IPv6 switches per address group.
- Automatic compliance with UFW and nftables, duplicate detection and a
  content hash, recalculated when a member changes, including changes of
  NetBox objects (for example an IP address moved to another interface).
- Roles with colors for objects and groups.
- Filters for compliance, duplicates and unused objects and groups.
- Bulk import, export, edit and delete; global search; REST API and GraphQL.

## Usage

### Objects

Go to *Firewall Manager → Objects* and click *Add*. Choose the type first:
the form shows the fields of that type.

| Type    | Kind      | Value                                                        |
| ------- | --------- | ------------------------------------------------------------ |
| Address | Host      | `10.0.0.1` or `2001:db8::1`                                  |
| Address | Network   | `10.0.0.0/24`; host bits must be zero                        |
| Address | Range     | first and last address, `10.0.0.10` – `10.0.0.20`            |
| Address | Wildcard  | IPv4 address and wildcard mask, `10.0.0.1` / `0.0.255.0`     |
| Service | TCP/UDP   | TCP ports and/or UDP ports: `80,443,8000-8100`, `6[1-3]00`   |
| Service | ICMP      | ICMP or ICMPv6, optional type and code                       |
| Service | IP        | IP protocol number, for example `47` (GRE)                   |
| Target  | –         | firewall, platform, device or VM, management address, port  |

A service with several ports is shown with an *Expanded* note: it becomes
one rule entry per protocol and port.

The management address of a target is, in this order: the selected NetBox IP
address or host object, otherwise the primary IP address of the linked
device or virtual machine. The default management port is 22.

The type of an object cannot be changed after it is created.

### Bulk create

On the *Bulk Create* tab of the object form you create many addresses or
services at once. Enter a pattern; each value becomes one object:

- addresses: `10.0.[1-3].1` creates three hosts; with the address type
  *Network*, `10.[1-2].0.0/16` creates two networks;
- services: `6[1-3]00, 8000-8100` creates one TCP (or UDP) service per port
  or range.

Use `{value}` in the name (and `{protocol}` for services), for example
`web-{value}` or `{protocol}-{value}`. Patterns are accepted only on this
tab; the address field of the normal form takes one value.

### Groups

Go to *Firewall Manager → Groups* and click *Add*. A group has a type:

- **Address group**: address objects, address groups, and NetBox IP
  addresses, prefixes, interfaces (all their IP addresses), VM interfaces,
  devices and virtual machines (their primary IPv4 and IPv6 addresses).
  Members can be **excluded** (*except*).
- **Service group**: service objects and service groups.
- **Target group**: targets and target groups.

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
- at the bottom, the **members** with their type, name and value (for a
  device, its primary IP addresses).

An orange note lists values that the group contains more than once
(duplicates). A note also tells when an object or group is not used in any
group; both can be found with the list filters.

### Compliance

| Technology | Address group                              | Service group                                         | Target group                |
| ---------- | ------------------------------------------ | ----------------------------------------------------- | --------------------------- |
| UFW        | no wildcards, no ranges, no excluded members | TCP/UDP and the IP protocols ESP, AH, GRE, IGMP, IPv6 | all targets use UFW         |
| nftables   | always                                     | always                                                | all targets use nftables    |

Nested groups count: a group is compliant only if everything it resolves to
is compliant.

## Limitations

- Duplicates are exact values only; overlapping networks are not detected
  yet.
- Members of groups cannot be imported from CSV yet; import creates groups
  with their own fields only.
- Objects and groups that are members of a group cannot be deleted; remove
  them from the group first.
- Groups are recalculated in the request that changes them. Very large group
  hierarchies can make such requests slower.
- No policies, rules or deployment yet.

## Compatibility

| Plugin | NetBox        | Python      |
| ------ | ------------- | ----------- |
| 0.1.x  | 4.7.7 – 4.7.x | 3.12 – 3.14 |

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

Enable the plugin in `/opt/netbox/netbox/netbox/configuration.py`:

```python
PLUGINS = [
    'netbox_firewall_manager',
]
```

Apply the database migrations, update the search index and restart NetBox:

```shell
cd /opt/netbox/netbox
python3 manage.py migrate netbox_firewall_manager
python3 manage.py reindex --lazy
sudo systemctl restart netbox netbox-rq
```

## Upgrading (before 1.0)

Until version 1.0 the initial migration is rewritten instead of adding new
migrations. **The plugin data is deleted on every upgrade.** Before you
install a new version, remove the plugin tables with the version that is
installed:

```shell
cd /opt/netbox/netbox
python3 manage.py migrate netbox_firewall_manager zero
```

Then install the new version, apply the migrations and restart NetBox as
described in [Installation](#installation).

## Settings

Version 0.1.0 has no settings.

## REST API and GraphQL

REST API endpoints, under `/api/plugins/firewall-manager/`:

| Endpoint          | Objects                    |
| ----------------- | -------------------------- |
| `roles/`          | roles                      |
| `objects/`        | address, service and target objects |
| `groups/`         | groups                     |
| `group-members/`  | members of groups          |

Port lists are written as lists of inclusive ranges, like VLAN ID ranges in
NetBox: `"tcp_ports": [[80, 80], [8000, 8100]]`. The calculated fields of
groups (`compliant_ufw`, `compliant_nftables`, `has_duplicates`,
`content_hash`) are read-only.

GraphQL query fields: `firewall_role`, `firewall_object`, `firewall_group`,
`firewall_group_member` and their `_list` variants.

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

1. **Access methods**: personal SSH keys and API tokens of each user,
   encrypted, visible to their owner only (administrators can see only that
   a secret exists). An SSH key must have a passphrase; the passphrase is
   asked for at deployment and never stored.
2. **Policies and rules**: policies assigned to targets and target groups,
   stacked by weight, with a compliance type, rules that can be disabled,
   IPv4 / IPv6 switches per rule, and a note on groups with the number of
   policies that wait for recalculation.
3. **Rendering**: variables for the UFW and nftables roles, a revision hash
   (installed and current), recalculation after changes and on a schedule.
4. **Deployment** with Ansible from the NetBox server, in queues and workers
   of its own, each run isolated (own ssh-agent, own connection and data
   directories).
5. Best practices document.
6. Import of group members; detection of overlapping networks; NetBox IP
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
