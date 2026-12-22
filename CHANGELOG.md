# Changelog

All notable changes to netbox-firewall-manager. The versions follow
[semantic versioning](https://semver.org/). Until version 1.0 the database
schema can change without a migration path (see the README, *Upgrading*).

## 0.3.0 (2026-12-22)

No database migration is needed: upgrade from 0.2.0 without
`migrate netbox_firewall_manager zero`, the data of the plugin is kept. The
plugin has static files now: run `manage.py collectstatic` after the
upgrade.

### Added

- The member table of the group page can be sorted by any column (click
  the header, again for the reverse order; addresses by value, names in
  natural order) and has a quick search by name, value and description.

### Changed

- NetBox IP addresses, prefixes, devices and virtual machines that are
  members of a group cannot be deleted, as interfaces since 0.2.0: NetBox
  lists the group memberships instead (REST API: 409 Conflict). A device or
  virtual machine whose IP address is a member is protected too. Before,
  they left their groups silently, and a deny rule with the group would
  have let the deleted addresses through.
- Group pages always have the row *Duplicates*: *None*, or the orange row
  with the duplicated values as before.
- The column *Duplicates* of the group list marks groups with duplicates in
  orange and shows a dash for the others, instead of a red cross.
- Interface objects take any name of 1 to 64 characters, as NetBox
  interfaces, for example `GigabitEthernet0/1`: the Linux rules (15
  characters, no spaces, `/` or `:`) are no longer checked.
- *Bulk Create* takes one pattern, as NetBox: `Gi0/[1-3]` creates three
  interfaces, `6[1-3]00` three services. Lists separated by commas or spaces
  (`80, 443`, `tun0 wg0`) are no longer accepted; lists go inside square
  brackets. The port list of a service (`80, 443`) is unchanged.
- The menu item *Objects* has the buttons *Add* and *Import*, as NetBox
  menus. *Bulk Create* is the tab of the add form.
- The README lists all settings with their default values.

### Removed

- The row *Total* of the group summary.
- The *Bulk Create* buttons in the menu and on the object list.

## 0.2.0 (2026-12-14)

The database schema changed: remove the tables of 0.1.0 with
`manage.py migrate netbox_firewall_manager zero` before upgrading (see the
README, *Upgrading*). The data of the plugin is lost.

### Added

- Access methods: personal SSH keys and API tokens, encrypted at rest with
  the key from the new setting `encryption_key`. Only the owner sees their
  details, changes and deletes them; superusers see only that they exist.
  SSH keys must have a passphrase (setting `require_ssh_key_passphrase`).
  The key field lists the accepted and the rejected keys (DSA, FIDO, RSA
  shorter than 2048 bits, PuTTY) in a tooltip. Each SSH key tells how the
  deployment becomes root: sudo without password (default), sudo with
  password (asked for at deployment) or none (the SSH user is root).
- Choice of the SSH key per target: a default key, keys selected for
  targets in the key form, and the panel *My access method* on target pages.
- Command `manage.py firewall_manager_reencrypt` to change the encryption
  key.
- Default address group *Internet* (any IPv4 and IPv6 address except
  private, special-purpose and reserved networks) with its address objects,
  created with the plugin tables (setting `create_default_objects`).
- *Bulk Create* buttons in the menu and on the object list.
- Interface objects: names of network interfaces that are not in NetBox,
  for the interface of rules.
- Interface groups, compatible with UFW and nftables, with interface
  objects and NetBox interfaces and VM interfaces (the interfaces
  themselves; a policy will apply each only on the target of its device or
  virtual machine).
- Bulk create of interface objects with the patterns of NetBox
  (`wg[0-3]`).
- Group pages count the excluded members of nested groups: the summary row
  *Excluded in nested groups* and *N values, M excluded* for nested groups
  in the member table.
- Description column in the member table of groups.

### Changed

- Service types TCP, UDP and TCP/UDP, each with one list of ports (field
  `ports`), instead of a TCP/UDP service with separate TCP and UDP port
  lists (`tcp_ports`, `udp_ports`).
- Bulk create of services: the service type (TCP, UDP or TCP/UDP) replaces
  the protocol.
- Menu: *Firewall Manager (beta)*; the section *Organization* is now
  *Settings*; new section *Access*.
- Object names are optional and need not be unique. An object without a
  name is shown by its value (`TCP 80,...`). Bulk create no longer requires
  `{value}` in the name.
- CSV import: the host object of a target (`address_object`) is given by
  its ID instead of its name.
- NetBox interfaces and VM interfaces that are members of groups can no
  longer be deleted (nor their devices and virtual machines); before, they
  left their groups.

### Removed

- The platform of targets.

## 0.1.0 (2026-12-11)

### Added

- Menu *Firewall Manager* with the sections *Objects & Groups* and
  *Organization*.
- Roles with colors for objects and groups.
- Address objects (host, network, range, IPv4 wildcard), service objects
  (TCP/UDP ports, ICMP, ICMPv6, IP protocol) and targets (UFW or nftables on
  Ubuntu 24.04 / 26.04, device or virtual machine, management address and
  port).
- Bulk create of addresses and services from patterns.
- Address, service and target groups, nested, with NetBox IP addresses,
  prefixes, interfaces, VM interfaces, devices and virtual machines as
  members of address groups, excluded members and IPv4 / IPv6 switches.
- Compliance with UFW and nftables, duplicate detection and a content hash,
  recalculated when members or the NetBox objects they use change.
- Group pages with compliance, summary and member panels.
- Filters, bulk import, export, edit and delete, global search, REST API and
  GraphQL.
