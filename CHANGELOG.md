# Changelog

All notable changes to netbox-firewall-manager. The versions follow
[semantic versioning](https://semver.org/). Until version 1.0 the database
schema can change without a migration path (see the README, *Upgrading*).

## 0.1.0 (Unreleased)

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
