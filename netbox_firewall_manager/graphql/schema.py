import strawberry
import strawberry_django

from .types import (
    FirewallGroupMemberType,
    FirewallGroupType,
    FirewallObjectType,
    FirewallPolicyAssignmentType,
    FirewallPolicyType,
    FirewallRoleType,
    FirewallRuleType,
    FirewallRuleValueType,
)

__all__ = ('FirewallManagerQuery',)


# The name "Query" is required (as in NetBox core): strawberry-django adds the `id` argument to single-object
# fields only on a type named "Query". NetBox merges this class into its root Query type. Results are restricted
# to objects the user is permitted to view.
@strawberry.type(name='Query')
class FirewallManagerQuery:
    firewall_role: FirewallRoleType = strawberry_django.field()
    firewall_role_list: list[FirewallRoleType] = strawberry_django.field()

    firewall_object: FirewallObjectType = strawberry_django.field()
    firewall_object_list: list[FirewallObjectType] = strawberry_django.field()

    firewall_group: FirewallGroupType = strawberry_django.field()
    firewall_group_list: list[FirewallGroupType] = strawberry_django.field()

    firewall_group_member: FirewallGroupMemberType = strawberry_django.field()
    firewall_group_member_list: list[FirewallGroupMemberType] = strawberry_django.field()

    firewall_policy: FirewallPolicyType = strawberry_django.field()
    firewall_policy_list: list[FirewallPolicyType] = strawberry_django.field()

    firewall_rule: FirewallRuleType = strawberry_django.field()
    firewall_rule_list: list[FirewallRuleType] = strawberry_django.field()

    firewall_rule_value: FirewallRuleValueType = strawberry_django.field()
    firewall_rule_value_list: list[FirewallRuleValueType] = strawberry_django.field()

    firewall_policy_assignment: FirewallPolicyAssignmentType = strawberry_django.field()
    firewall_policy_assignment_list: list[FirewallPolicyAssignmentType] = strawberry_django.field()
