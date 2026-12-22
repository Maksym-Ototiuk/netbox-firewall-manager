from typing import Annotated

import strawberry
import strawberry_django
from strawberry import ID
from strawberry_django import FilterLookup, StrFilterLookup

from netbox.graphql.filters import (
    ChangeLoggedModelFilter,
    NetBoxModelFilter,
    OrganizationalModelFilter,
    PrimaryModelFilter,
)

from .. import models

__all__ = (
    'FirewallGroupFilter',
    'FirewallGroupMemberFilter',
    'FirewallObjectFilter',
    'FirewallPolicyAssignmentFilter',
    'FirewallPolicyFilter',
    'FirewallRoleFilter',
    'FirewallRuleFilter',
    'FirewallRuleValueFilter',
    'NatPolicyAssignmentFilter',
    'NatPolicyFilter',
    'NatRuleFilter',
    'NatRuleValueFilter',
)

IntegerLookup = Annotated['IntegerLookup', strawberry.lazy('netbox.graphql.filter_lookups')]


@strawberry_django.filter_type(models.FirewallRole, lookups=True)
class FirewallRoleFilter(OrganizationalModelFilter):
    color: StrFilterLookup | None = strawberry_django.filter_field()


@strawberry_django.filter_type(models.FirewallObject, lookups=True)
class FirewallObjectFilter(PrimaryModelFilter):
    name: StrFilterLookup | None = strawberry_django.filter_field()
    type: StrFilterLookup | None = strawberry_django.filter_field()
    role: (
        Annotated['FirewallRoleFilter', strawberry.lazy('netbox_firewall_manager.graphql.filters')] | None
    ) = strawberry_django.filter_field()
    role_id: ID | None = strawberry_django.filter_field()
    address_type: StrFilterLookup | None = strawberry_django.filter_field()
    address: StrFilterLookup | None = strawberry_django.filter_field()
    end_address: StrFilterLookup | None = strawberry_django.filter_field()
    wildcard_mask: StrFilterLookup | None = strawberry_django.filter_field()
    service_type: StrFilterLookup | None = strawberry_django.filter_field()
    icmp_type: IntegerLookup | None = strawberry_django.filter_field()
    icmp_code: IntegerLookup | None = strawberry_django.filter_field()
    ip_protocol: IntegerLookup | None = strawberry_django.filter_field()
    technology: StrFilterLookup | None = strawberry_django.filter_field()
    device_id: ID | None = strawberry_django.filter_field()
    virtual_machine_id: ID | None = strawberry_django.filter_field()
    ip_address_id: ID | None = strawberry_django.filter_field()
    interface_name: StrFilterLookup | None = strawberry_django.filter_field()
    address_object_id: ID | None = strawberry_django.filter_field()
    management_port: IntegerLookup | None = strawberry_django.filter_field()


@strawberry_django.filter_type(models.FirewallGroup, lookups=True)
class FirewallGroupFilter(PrimaryModelFilter):
    name: StrFilterLookup | None = strawberry_django.filter_field()
    type: StrFilterLookup | None = strawberry_django.filter_field()
    role: (
        Annotated['FirewallRoleFilter', strawberry.lazy('netbox_firewall_manager.graphql.filters')] | None
    ) = strawberry_django.filter_field()
    role_id: ID | None = strawberry_django.filter_field()
    ipv4: FilterLookup[bool] | None = strawberry_django.filter_field()
    ipv6: FilterLookup[bool] | None = strawberry_django.filter_field()
    compliant_ufw: FilterLookup[bool] | None = strawberry_django.filter_field()
    compliant_nftables: FilterLookup[bool] | None = strawberry_django.filter_field()
    has_duplicates: FilterLookup[bool] | None = strawberry_django.filter_field()
    content_hash: StrFilterLookup | None = strawberry_django.filter_field()


@strawberry_django.filter_type(models.FirewallGroupMember, lookups=True)
class FirewallGroupMemberFilter(ChangeLoggedModelFilter):
    group: (
        Annotated['FirewallGroupFilter', strawberry.lazy('netbox_firewall_manager.graphql.filters')] | None
    ) = strawberry_django.filter_field()
    group_id: ID | None = strawberry_django.filter_field()
    excluded: FilterLookup[bool] | None = strawberry_django.filter_field()
    member_object_id: ID | None = strawberry_django.filter_field()
    member_group_id: ID | None = strawberry_django.filter_field()
    ip_address_id: ID | None = strawberry_django.filter_field()
    prefix_id: ID | None = strawberry_django.filter_field()
    interface_id: ID | None = strawberry_django.filter_field()
    device_id: ID | None = strawberry_django.filter_field()
    virtual_machine_id: ID | None = strawberry_django.filter_field()
    vm_interface_id: ID | None = strawberry_django.filter_field()


@strawberry_django.filter_type(models.FirewallPolicy, lookups=True)
class FirewallPolicyFilter(PrimaryModelFilter):
    name: StrFilterLookup | None = strawberry_django.filter_field()
    role: (
        Annotated['FirewallRoleFilter', strawberry.lazy('netbox_firewall_manager.graphql.filters')] | None
    ) = strawberry_django.filter_field()
    role_id: ID | None = strawberry_django.filter_field()
    compliant_ufw: FilterLookup[bool] | None = strawberry_django.filter_field()
    compliant_nftables: FilterLookup[bool] | None = strawberry_django.filter_field()
    content_hash: StrFilterLookup | None = strawberry_django.filter_field()
    revision_hash: StrFilterLookup | None = strawberry_django.filter_field()


@strawberry_django.filter_type(models.FirewallRule, lookups=True)
class FirewallRuleFilter(PrimaryModelFilter):
    policy: (
        Annotated['FirewallPolicyFilter', strawberry.lazy('netbox_firewall_manager.graphql.filters')] | None
    ) = strawberry_django.filter_field()
    policy_id: ID | None = strawberry_django.filter_field()
    position: IntegerLookup | None = strawberry_django.filter_field()
    name: StrFilterLookup | None = strawberry_django.filter_field()
    enabled: FilterLookup[bool] | None = strawberry_django.filter_field()
    direction: StrFilterLookup | None = strawberry_django.filter_field()
    action: StrFilterLookup | None = strawberry_django.filter_field()
    log: FilterLookup[bool] | None = strawberry_django.filter_field()
    ipv4: FilterLookup[bool] | None = strawberry_django.filter_field()
    ipv6: FilterLookup[bool] | None = strawberry_django.filter_field()
    source_any: FilterLookup[bool] | None = strawberry_django.filter_field()
    destination_any: FilterLookup[bool] | None = strawberry_django.filter_field()
    service_any: FilterLookup[bool] | None = strawberry_django.filter_field()
    compliant_ufw: FilterLookup[bool] | None = strawberry_django.filter_field()
    compliant_nftables: FilterLookup[bool] | None = strawberry_django.filter_field()


@strawberry_django.filter_type(models.FirewallRuleValue, lookups=True)
class FirewallRuleValueFilter(ChangeLoggedModelFilter):
    rule: (
        Annotated['FirewallRuleFilter', strawberry.lazy('netbox_firewall_manager.graphql.filters')] | None
    ) = strawberry_django.filter_field()
    rule_id: ID | None = strawberry_django.filter_field()
    field: StrFilterLookup | None = strawberry_django.filter_field()
    member_object_id: ID | None = strawberry_django.filter_field()
    member_group_id: ID | None = strawberry_django.filter_field()
    interface_id: ID | None = strawberry_django.filter_field()
    vm_interface_id: ID | None = strawberry_django.filter_field()


@strawberry_django.filter_type(models.FirewallPolicyAssignment, lookups=True)
class FirewallPolicyAssignmentFilter(NetBoxModelFilter):
    policy: (
        Annotated['FirewallPolicyFilter', strawberry.lazy('netbox_firewall_manager.graphql.filters')] | None
    ) = strawberry_django.filter_field()
    policy_id: ID | None = strawberry_django.filter_field()
    target_id: ID | None = strawberry_django.filter_field()
    target_group_id: ID | None = strawberry_django.filter_field()
    weight: IntegerLookup | None = strawberry_django.filter_field()


@strawberry_django.filter_type(models.NatPolicy, lookups=True)
class NatPolicyFilter(PrimaryModelFilter):
    name: StrFilterLookup | None = strawberry_django.filter_field()
    role: (
        Annotated['FirewallRoleFilter', strawberry.lazy('netbox_firewall_manager.graphql.filters')] | None
    ) = strawberry_django.filter_field()
    role_id: ID | None = strawberry_django.filter_field()
    compliant_nftables: FilterLookup[bool] | None = strawberry_django.filter_field()
    content_hash: StrFilterLookup | None = strawberry_django.filter_field()
    revision_hash: StrFilterLookup | None = strawberry_django.filter_field()


@strawberry_django.filter_type(models.NatRule, lookups=True)
class NatRuleFilter(PrimaryModelFilter):
    policy: (
        Annotated['NatPolicyFilter', strawberry.lazy('netbox_firewall_manager.graphql.filters')] | None
    ) = strawberry_django.filter_field()
    policy_id: ID | None = strawberry_django.filter_field()
    position: IntegerLookup | None = strawberry_django.filter_field()
    name: StrFilterLookup | None = strawberry_django.filter_field()
    enabled: FilterLookup[bool] | None = strawberry_django.filter_field()
    type: StrFilterLookup | None = strawberry_django.filter_field()
    translated_address_id: ID | None = strawberry_django.filter_field()
    translated_ip_address_id: ID | None = strawberry_django.filter_field()
    translated_port: IntegerLookup | None = strawberry_django.filter_field()
    allow_forward: FilterLookup[bool] | None = strawberry_django.filter_field()
    log: FilterLookup[bool] | None = strawberry_django.filter_field()
    ipv4: FilterLookup[bool] | None = strawberry_django.filter_field()
    ipv6: FilterLookup[bool] | None = strawberry_django.filter_field()
    source_any: FilterLookup[bool] | None = strawberry_django.filter_field()
    destination_any: FilterLookup[bool] | None = strawberry_django.filter_field()
    service_any: FilterLookup[bool] | None = strawberry_django.filter_field()
    compliant_nftables: FilterLookup[bool] | None = strawberry_django.filter_field()


@strawberry_django.filter_type(models.NatRuleValue, lookups=True)
class NatRuleValueFilter(ChangeLoggedModelFilter):
    rule: (
        Annotated['NatRuleFilter', strawberry.lazy('netbox_firewall_manager.graphql.filters')] | None
    ) = strawberry_django.filter_field()
    rule_id: ID | None = strawberry_django.filter_field()
    field: StrFilterLookup | None = strawberry_django.filter_field()
    member_object_id: ID | None = strawberry_django.filter_field()
    member_group_id: ID | None = strawberry_django.filter_field()
    interface_id: ID | None = strawberry_django.filter_field()
    vm_interface_id: ID | None = strawberry_django.filter_field()


@strawberry_django.filter_type(models.NatPolicyAssignment, lookups=True)
class NatPolicyAssignmentFilter(NetBoxModelFilter):
    policy: (
        Annotated['NatPolicyFilter', strawberry.lazy('netbox_firewall_manager.graphql.filters')] | None
    ) = strawberry_django.filter_field()
    policy_id: ID | None = strawberry_django.filter_field()
    target_id: ID | None = strawberry_django.filter_field()
    target_group_id: ID | None = strawberry_django.filter_field()
    weight: IntegerLookup | None = strawberry_django.filter_field()
