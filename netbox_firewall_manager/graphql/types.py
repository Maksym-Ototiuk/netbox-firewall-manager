from typing import TYPE_CHECKING, Annotated

import strawberry

from netbox.graphql.types import (
    NetBoxObjectType,
    ObjectType,
    OrganizationalObjectType,
    PrimaryObjectType,
    register_type,
)

from .. import models
from .filters import (
    FirewallGroupFilter,
    FirewallGroupMemberFilter,
    FirewallObjectFilter,
    FirewallPolicyAssignmentFilter,
    FirewallPolicyFilter,
    FirewallRoleFilter,
    FirewallRuleFilter,
    FirewallRuleValueFilter,
)

if TYPE_CHECKING:
    # Only for type checkers and linters; at runtime the core types are resolved lazily
    from dcim.graphql.types import DeviceType, InterfaceType
    from ipam.graphql.types import IPAddressType, PrefixType
    from virtualization.graphql.types import VirtualMachineType, VMInterfaceType

__all__ = (
    'FirewallGroupMemberType',
    'FirewallGroupType',
    'FirewallObjectType',
    'FirewallPolicyAssignmentType',
    'FirewallPolicyType',
    'FirewallRoleType',
    'FirewallRuleType',
    'FirewallRuleValueType',
)

LAZY = 'netbox_firewall_manager.graphql.types'


@register_type(models.FirewallRole, fields='__all__', filters=FirewallRoleFilter, pagination=True)
class FirewallRoleType(OrganizationalObjectType):
    color: str
    firewall_objects: list[Annotated['FirewallObjectType', strawberry.lazy(LAZY)]]
    firewall_groups: list[Annotated['FirewallGroupType', strawberry.lazy(LAZY)]]
    firewall_policies: list[Annotated['FirewallPolicyType', strawberry.lazy(LAZY)]]


@register_type(models.FirewallObject, fields='__all__', filters=FirewallObjectFilter, pagination=True)
class FirewallObjectType(PrimaryObjectType):
    role: Annotated['FirewallRoleType', strawberry.lazy(LAZY)] | None

    # Address
    address: str | None
    end_address: str | None
    wildcard_mask: str | None

    # Service (port ranges are half-open, as stored in the database)
    ports: list[str] | None

    # Target
    device: Annotated['DeviceType', strawberry.lazy('dcim.graphql.types')] | None
    virtual_machine: Annotated['VirtualMachineType', strawberry.lazy('virtualization.graphql.types')] | None
    ip_address: Annotated['IPAddressType', strawberry.lazy('ipam.graphql.types')] | None
    address_object: Annotated['FirewallObjectType', strawberry.lazy(LAZY)] | None
    targets: list[Annotated['FirewallObjectType', strawberry.lazy(LAZY)]]

    memberships: list[Annotated['FirewallGroupMemberType', strawberry.lazy(LAZY)]]
    rule_values: list[Annotated['FirewallRuleValueType', strawberry.lazy(LAZY)]]
    policy_assignments: list[Annotated['FirewallPolicyAssignmentType', strawberry.lazy(LAZY)]]


@register_type(models.FirewallGroup, fields='__all__', filters=FirewallGroupFilter, pagination=True)
class FirewallGroupType(PrimaryObjectType):
    role: Annotated['FirewallRoleType', strawberry.lazy(LAZY)] | None
    members: list[Annotated['FirewallGroupMemberType', strawberry.lazy(LAZY)]]
    memberships: list[Annotated['FirewallGroupMemberType', strawberry.lazy(LAZY)]]
    rule_values: list[Annotated['FirewallRuleValueType', strawberry.lazy(LAZY)]]
    policy_assignments: list[Annotated['FirewallPolicyAssignmentType', strawberry.lazy(LAZY)]]


@register_type(models.FirewallGroupMember, fields='__all__', filters=FirewallGroupMemberFilter, pagination=True)
class FirewallGroupMemberType(ObjectType):
    group: Annotated['FirewallGroupType', strawberry.lazy(LAZY)]
    member_object: Annotated['FirewallObjectType', strawberry.lazy(LAZY)] | None
    member_group: Annotated['FirewallGroupType', strawberry.lazy(LAZY)] | None
    ip_address: Annotated['IPAddressType', strawberry.lazy('ipam.graphql.types')] | None
    prefix: Annotated['PrefixType', strawberry.lazy('ipam.graphql.types')] | None
    interface: Annotated['InterfaceType', strawberry.lazy('dcim.graphql.types')] | None
    device: Annotated['DeviceType', strawberry.lazy('dcim.graphql.types')] | None
    virtual_machine: Annotated['VirtualMachineType', strawberry.lazy('virtualization.graphql.types')] | None
    vm_interface: Annotated['VMInterfaceType', strawberry.lazy('virtualization.graphql.types')] | None


@register_type(
    models.FirewallPolicy,
    fields='__all__',
    filters=FirewallPolicyFilter,
    pagination=True,
)
class FirewallPolicyType(PrimaryObjectType):
    role: Annotated['FirewallRoleType', strawberry.lazy(LAZY)] | None
    technologies: list[str]
    flags: list[str]
    rules: list[Annotated['FirewallRuleType', strawberry.lazy(LAZY)]]
    assignments: list[Annotated['FirewallPolicyAssignmentType', strawberry.lazy(LAZY)]]


@register_type(models.FirewallRule, fields='__all__', filters=FirewallRuleFilter, pagination=True)
class FirewallRuleType(PrimaryObjectType):
    policy: Annotated['FirewallPolicyType', strawberry.lazy(LAZY)]
    flags: list[str]
    values: list[Annotated['FirewallRuleValueType', strawberry.lazy(LAZY)]]


@register_type(models.FirewallRuleValue, fields='__all__', filters=FirewallRuleValueFilter, pagination=True)
class FirewallRuleValueType(ObjectType):
    rule: Annotated['FirewallRuleType', strawberry.lazy(LAZY)]
    member_object: Annotated['FirewallObjectType', strawberry.lazy(LAZY)] | None
    member_group: Annotated['FirewallGroupType', strawberry.lazy(LAZY)] | None
    interface: Annotated['InterfaceType', strawberry.lazy('dcim.graphql.types')] | None
    vm_interface: Annotated['VMInterfaceType', strawberry.lazy('virtualization.graphql.types')] | None


@register_type(
    models.FirewallPolicyAssignment,
    fields='__all__',
    filters=FirewallPolicyAssignmentFilter,
    pagination=True,
)
class FirewallPolicyAssignmentType(NetBoxObjectType):
    policy: Annotated['FirewallPolicyType', strawberry.lazy(LAZY)]
    target: Annotated['FirewallObjectType', strawberry.lazy(LAZY)] | None
    target_group: Annotated['FirewallGroupType', strawberry.lazy(LAZY)] | None
