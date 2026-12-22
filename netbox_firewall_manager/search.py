from netbox.search import SearchIndex

from .models import (
    FirewallGroup,
    FirewallObject,
    FirewallPolicy,
    FirewallRole,
    FirewallRule,
    NatPolicy,
    NatRule,
)


class FirewallRoleIndex(SearchIndex):
    model = FirewallRole
    fields = (
        ('name', 100),
        ('slug', 110),
        ('description', 500),
        ('comments', 5000),
    )
    display_attrs = ('description',)


class FirewallObjectIndex(SearchIndex):
    model = FirewallObject
    fields = (
        ('name', 100),
        ('address', 200),
        ('interface_name', 200),
        ('description', 500),
        ('comments', 5000),
    )
    display_attrs = ('type', 'role', 'description')


class FirewallGroupIndex(SearchIndex):
    model = FirewallGroup
    fields = (
        ('name', 100),
        ('description', 500),
        ('comments', 5000),
    )
    display_attrs = ('type', 'role', 'description')


class FirewallPolicyIndex(SearchIndex):
    model = FirewallPolicy
    fields = (
        ('name', 100),
        ('description', 500),
        ('comments', 5000),
    )
    display_attrs = ('role', 'technologies', 'description')


class FirewallRuleIndex(SearchIndex):
    model = FirewallRule
    fields = (
        ('name', 100),
        ('description', 500),
        ('comments', 5000),
    )
    display_attrs = ('policy', 'direction', 'action', 'description')


class NatPolicyIndex(SearchIndex):
    model = NatPolicy
    fields = (
        ('name', 100),
        ('description', 500),
        ('comments', 5000),
    )
    display_attrs = ('role', 'description')


class NatRuleIndex(SearchIndex):
    model = NatRule
    fields = (
        ('name', 100),
        ('description', 500),
        ('comments', 5000),
    )
    display_attrs = ('policy', 'type', 'description')


indexes = [
    FirewallRoleIndex,
    FirewallObjectIndex,
    FirewallGroupIndex,
    FirewallPolicyIndex,
    FirewallRuleIndex,
    NatPolicyIndex,
    NatRuleIndex,
]
