# NetBox Firewall Manager

A [NetBox](https://github.com/netbox-community/netbox) plugin for central
management of host firewall policies. The first supported platform is Ubuntu
with **UFW** or **nftables**, deployed with the Ansible roles
[ansible-role-ufw](https://github.com/Maksym-Ototiuk/ansible-role-ufw) and
[ansible-role-nft](https://github.com/Maksym-Ototiuk/ansible-role-nft).

> **Status: alpha.** The plugin keeps **objects, groups, personal access
> methods, policies and NAT policies** with their rules and assignments, and
> checks what each firewall can express. Rendering the firewall configuration and
> deployment are planned (see [TODO](#todo)): nothing is installed on the
> targets yet. Until version 1.0 the database schema can change without a
> migration path, see [Upgrading](#upgrading-before-10).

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

**Policies** are ordered lists of rules built from these objects and groups,
assigned to targets and target groups. One policy can be written for several
firewalls at once (for example UFW and nftables) and installed on targets of
each of them. **NAT policies** hold address translation rules (masquerade,
SNAT, DNAT, redirect) for nftables targets, built from the same objects and
groups.

Each user keeps their own **access methods** (SSH keys, API tokens) for the
targets, encrypted and hidden from everybody else, administrators included.

For every group and policy the plugin shows whether each firewall technology
can express it (**compliance**); for groups also which values are
duplicated and what the group resolves to; for policies which rules would
not be installed and why.

## Features

- Menu **Firewall Manager (beta)** with the sections *Objects & Groups*,
  *Policies*, *NAT Policies*, *Access* and *Settings*.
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
- Policies for one or more firewalls, with ordered rules: direction
  (inbound, outbound, forwarded), action (allow, deny, reject), logging,
  IPv4 / IPv6 switches, explicit *any*, several objects and groups per
  field, interface objects, interface groups and NetBox interfaces.
- Rules that can be disabled; rules that a firewall of the policy cannot
  express cannot be enabled.
- Assignments of policies to targets and target groups, stacked by weight.
- NAT policies for nftables targets: masquerade, SNAT, DNAT (with an
  automatic permission of the forwarded connections) and redirect, with the
  match fields of rules and a translated address and port.
- Highlighted rules that would not be installed (empty groups, IP versions
  filtered out) and warnings about NetBox interfaces of other devices, which
  each user can hide for themselves.
- A content hash per policy, recalculated when anything it uses changes,
  including NetBox objects; *Recalculate now*, and on group pages the number
  of policies that wait for recalculation.
- Roles with colors for objects, groups, policies and NAT policies.
- Filters for compliance, duplicates and unused objects and groups, and for
  policies by group, object, target and pending recalculation.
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
into an interface group, or directly into a rule. The name is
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
  itself here (in an address group, for its IP addresses); a policy applies
  it only on the target of its device or virtual machine, so one group can
  hold, for example, the uplinks of several servers. Renaming or moving an
  interface recalculates the group and the policies that use it.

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
tells when an object or group is not used anywhere (in no group, rule or
policy assignment, and for a host not as the address of a target); both can
be found with the list filters. The panel *Used in* lists the groups, rules
and assignments that use it.

When a change of the group made policies wait for recalculation, the group
page says how many, with a link to the list of these policies.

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

### Policies

Go to *Firewall Manager (beta) → Policies* and click *Add*. A policy has a
name, an optional role, and the **firewalls** it is written for: UFW,
nftables or both.

- The enabled rules of the policy must be compliant with **all** its
  firewalls.
- The policy can be assigned to targets of **any** of its firewalls.

So one policy written for UFW and nftables is installed on the targets of
both. Adding a firewall to a policy disables its rules that the new firewall
cannot express (the page says which); removing a firewall is refused while
the policy is assigned directly to a target that uses it. nftables can
express everything UFW can.

The policy page shows:

- on the left, the attributes and the compliance with UFW and nftables
  (required for the firewalls of the policy, informative for the others);
- on the right, the **assignments** (targets and target groups, with their
  weight, and the targets they resolve to) and the **warnings**;
- at the bottom, the **rules** in their order, with their values and flags.

Rules that would not be installed are red, rules with warnings orange; the
tooltip of the row says why.

There is no default rule and no default policy: the plugin installs only
the rules of the policies assigned to a target. The default policies of the
firewall itself (what UFW or nftables do with traffic that no rule matches)
are not changed.

### Rules

Add rules on the policy page (*Add rule*) or under *Firewall Manager (beta) →
Rules*. Rules are evaluated in the order of their **position**; the first
rule that matches decides. A rule without a position goes after the last
one (positions step by 10, so a rule can be put in between later).

| Field       | Values |
| ----------- | ------ |
| Direction   | *Inbound* (to the target), *Outbound* (from the target) or *Forwarded* (through the target) |
| Action      | *Allow*, *Deny* (drop) or *Reject* |
| Log         | log the packets the rule matches |
| IPv4, IPv6  | install the rule for IPv4, IPv6 or both |
| Source      | *any*, or address objects and address groups |
| Destination | *any*, or address objects and address groups |
| Service     | *any*, or service objects and service groups |
| Incoming interface | inbound and forwarded rules: interface objects, interface groups, NetBox interfaces and VM interfaces |
| Outgoing interface | outbound and forwarded rules, as the incoming interface |

Each field takes several values. **"Any" is explicit**: tick *Any* for the
source, the destination or the service, or select values; a field with
neither is refused. An empty group never means *any*: a rule whose field
resolves to nothing (for example an empty group) is not installed, and it
is shown in red. The interface fields are different: without values the
rule matches any interface.

The IPv4 / IPv6 switches of the rule filter the addresses of the source and
the destination, together with the switches of the groups. A rule is not
installed when nothing is left: all addresses of a field are of a disabled
IP version, or the source, the destination and the service have no IP
version in common (for example an IPv4 source with an ICMPv6 service).

A **NetBox interface** in a rule applies only on the target of its device or
virtual machine; on other targets the plugin skips it. When a rule keeps no
interface on a target, it is ignored there. The policy page warns about
both. Each user can hide such a warning for themselves (*Don't show
again*); other users still see it, and a new conflict (another interface,
another target) shows it again. Hidden warnings are listed under the
warnings, with *Show again*. An interface object (a name) applies on every
target.

A **disabled** rule is kept but not installed, and it may contain what the
firewalls of the policy cannot express. Rules that are not compliant with a
firewall of their policy cannot be enabled.

The **flags** of a rule mark what it contains: *any*, *wildcard*, *range*,
*except*, *ICMP*, *IP protocol* (other than ESP, AH, GRE, IGMP and IPv6),
*NetBox interface*, and the problems *empty* and *filtered*. The flags of
the enabled rules are also the flags of the policy; the lists of policies
and rules can be filtered by flag.

Objects, groups and NetBox interfaces used in rules cannot be deleted, as
members of groups; nor can the device or virtual machine of such an
interface.

In CSV import, the values of a field are given by ID (objects, NetBox
interfaces) or by name (groups), separated by commas, in the columns
`<field>_objects`, `<field>_groups`, `<field>_interfaces` and
`<field>_vm_interfaces`, for example `destination_groups` or
`in_interface_interfaces`. When an import updates rules, the fields without
columns keep their values; values given without the column `<field>_any`
make the field not *any*.

### Assignments

Assign a policy on its page (*Assign*), on the page of a target, or under
*Firewall Manager (beta) → Assignments*. An assignment links a policy to a
**target** or a **target group** (nested groups included), with a
**weight** from 1 to 65535 (default 1000).

Several policies on a target are **stacked by weight**: the rules of the
policy with the lowest weight come first. A target that gets the same policy
more than once (directly and through groups) keeps the lowest weight. The
page of a target lists its policies in this order.

A policy can be assigned directly only to targets of its firewalls. A
target group can contain targets of other firewalls: the policy is not
installed on them, and the policy page and the target page say so.

Targets and target groups with assignments cannot be deleted; delete the
assignments first.

### Recalculation

The plugin calculates for every policy and rule the compliance, the flags
and a **content hash** of the enabled rules: what they resolve to, and the
firewalls of the policy. They are recalculated after every change of the
policy, its rules, and everything they use: groups (nested groups
included), objects and NetBox objects, for example an IP address moved to
another interface or a renamed interface.

The **revision hash** is the content hash at the last recalculation. A
policy whose content changed since then **waits for recalculation**: the
policy page says so, the list of policies has a column and a filter for it,
and the page of a group tells how many policies that use the group wait.
*Recalculate now* on the policy page (permission to change the policy)
takes the current content as the new revision. Rendering the configuration
of the targets from it is planned.

### NAT policies

*Firewall Manager (beta) → NAT Policies* holds the address translation of
nftables targets: **NAT policies** with their **NAT rules** and **NAT
assignments**. They work like policies, rules and assignments: ordered
rules, values from objects and groups, assignments to targets and target
groups stacked by weight, the same highlighting, warnings, flags,
recalculation and *Recalculate now*.

NAT policies are installed on **nftables targets only**: UFW, as managed by
ansible-role-ufw, has no NAT. They can be assigned directly only to
nftables targets; the other targets of an assigned target group are
skipped, and the pages of the NAT policy and of the target say so.

A NAT rule has a **type**:

| Type       | What it does | Interface | Translation |
| ---------- | ------------ | --------- | ----------- |
| Masquerade | packets that leave get the address of the outgoing interface as their source | outgoing | none |
| SNAT       | packets that leave get the translated address (and port) as their source | outgoing | address, optional port |
| DNAT       | packets that arrive are sent to the translated address (and port) | incoming | address, optional port |
| Redirect   | packets that arrive are sent to a port of the target itself | incoming | optional port |

- The **match fields** are those of rules: source, destination and service
  (*any* or values) and the interface of the type (without values: any
  interface).
- The **translated address** is a host object or a NetBox IP address. Its
  IP version is the IP version of an SNAT or DNAT rule: the IPv4 / IPv6
  switches apply to masquerade and redirect only.
- A **translated port** needs a service of TCP or UDP ports only (not
  *any*): such a rule is not compliant with nftables otherwise, and it
  cannot be enabled.
- What the type does not use is cleared when the rule is saved, for
  example the translated address of a masquerade rule, and changing the type
  removes the values of the interface field the new type does not have.
- **Allow forwarding** (DNAT, on by default): the forwarded connections the
  rule translates are allowed, before the rules of the filter policies.
  Without it, add a forwarded rule to a policy of the target.

The plugin does not enable IP forwarding on the targets
(`net.ipv4.ip_forward`, `net.ipv6.conf.all.forwarding`). NAT of traffic
that passes through the target (masquerade, SNAT and DNAT for other hosts)
needs it: set it on the target.

Host objects and NetBox IP addresses used as a translated address cannot be
deleted, as the values of rules. In CSV import, the type is `masquerade`,
`snat`, `dnat` or `redirect`, the translated address is given by the ID of
the host object (`translated_address`) or of the NetBox IP address
(`translated_ip_address`), and the values as for rules.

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

A rule is compliant with UFW when its values contain no wildcard addresses,
no address ranges, no excluded members (*except*), no ICMP and no IP
protocols other than ESP, AH, GRE, IGMP and IPv6; a policy, when all its
enabled rules are. Rules are always compliant with nftables. The compliance
of target groups does not matter for policies: the firewalls of the policy
decide on which targets it is installed.

NAT rules are compliant with nftables when a translated port comes with a
service of TCP or UDP ports only, and the translated address of SNAT and
DNAT has an IP address. They are never compliant with UFW.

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
- Groups and policies are recalculated in the request that changes them.
  Very large group hierarchies and policies can make such requests slower.
- Nothing is rendered or deployed yet: policies are calculated, but not
  installed on the targets, and access methods are stored, but not used.
- NAT is supported on nftables targets only; NAT of clouds (for example
  Azure NAT Gateway) is not supported yet.
- Rules have no rate limits (UFW `limit`) and no connection state options;
  the firewalls' own default policies are not managed.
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

| Endpoint              | Objects                    |
| --------------------- | -------------------------- |
| `roles/`              | roles                      |
| `objects/`            | address, service, target and interface objects |
| `groups/`             | groups                     |
| `group-members/`      | members of groups          |
| `policies/`           | policies                   |
| `rules/`              | rules with their values    |
| `rule-values/`        | values of rules, one by one |
| `policy-assignments/` | assignments of policies    |
| `nat-policies/`       | NAT policies               |
| `nat-rules/`          | NAT rules with their values |
| `nat-rule-values/`    | values of NAT rules, one by one |
| `nat-policy-assignments/` | assignments of NAT policies |

Port lists are written as lists of inclusive ranges, like VLAN ID ranges in
NetBox: `"ports": [[80, 80], [8000, 8100]]`. The calculated fields of
groups (`compliant_ufw`, `compliant_nftables`, `has_duplicates`,
`content_hash`) and of policies and rules (`compliant_ufw`,
`compliant_nftables`, `flags`, `content_hash`, `revision_hash`,
`recalculated`, `pending`) are read-only, and so are those of NAT policies
and NAT rules (`compliant_nftables`, `flags`, the hashes, `translation`).

The firewalls of a policy are a list: `"technologies": ["ufw", "nftables"]`.
The values of a rule are lists of IDs per field and kind, named as the CSV
columns, for example:

```json
{
  "policy": 1,
  "direction": "in",
  "action": "allow",
  "source_any": true,
  "destination_groups": [4],
  "service_objects": [7, 8],
  "in_interface_interfaces": [12]
}
```

A list that is given replaces the values of its kind; lists that are not
given are kept. They are read as nested objects.

NAT rules take the same value lists; the type selects the interface field
(`in_interface_*` for DNAT and redirect, `out_interface_*` for masquerade
and SNAT):

```json
{
  "policy": 2,
  "type": "dnat",
  "translated_address": 15,
  "translated_port": 8080,
  "source_any": true,
  "destination_objects": [16],
  "service_objects": [7],
  "in_interface_objects": [3]
}
```

What the type does not use is cleared, and for SNAT and DNAT `ipv4` and
`ipv6` follow the translated address. `translation` shows the translation
as nftables writes it, for example `10.0.0.10:8080`.

GraphQL query fields: `firewall_role`, `firewall_object`, `firewall_group`,
`firewall_group_member`, `firewall_policy`, `firewall_rule`,
`firewall_rule_value`, `firewall_policy_assignment`, `nat_policy`,
`nat_rule`, `nat_rule_value`, `nat_policy_assignment` and their `_list`
variants.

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

1. **Rendering**: variables for the UFW and nftables roles from the policies
   and NAT policies of each target, the revision of each target (installed
   and current), recalculation after changes and on a schedule.
2. **Deployment** with Ansible from the NetBox server, in queues and workers
   of its own, each run isolated (own ssh-agent, own connection and data
   directories), with the access method of the user who deploys; the
   passphrase of the SSH key is asked for at deployment and never stored.
3. Best practices document.
4. Import of group members; detection of overlapping networks; NetBox IP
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
