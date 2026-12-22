import netaddr

from netbox_firewall_manager.models import (
    FirewallGroup,
    FirewallGroupMember,
    FirewallObject,
    FirewallPolicy,
    FirewallPolicyAssignment,
    FirewallRule,
    NatPolicy,
    NatPolicyAssignment,
    NatRule,
)


def make_object(**kwargs):
    """
    Create a FirewallObject through full_clean(), as the forms and the API do.
    """
    obj = FirewallObject(**kwargs)
    obj.full_clean()
    obj.save()
    return obj


def make_address(name, value, address_type='host', **kwargs):
    return make_object(name=name, type='address', address_type=address_type, address=value, **kwargs)


def make_service(name, **kwargs):
    kwargs.setdefault('service_type', 'tcp')
    return make_object(name=name, type='service', **kwargs)


def make_interface(name, interface_name, **kwargs):
    return make_object(name=name, type='interface', interface_name=interface_name, **kwargs)


def make_group(name, type='address', **kwargs):
    group = FirewallGroup(name=name, type=type, **kwargs)
    group.full_clean()
    group.save()
    return group


def add_member(group, excluded=False, **member):
    """
    Add a member to a group, e.g. add_member(group, member_object=obj).
    """
    instance = FirewallGroupMember(group=group, excluded=excluded, **member)
    instance.full_clean()
    instance.save()
    return instance


def make_target(name, technology='nftables', address='192.0.2.1/32', **kwargs):
    """
    Create a target with a new host object as its address.
    """
    host = make_address(f'{name} address', netaddr.IPNetwork(address))
    return make_object(name=name, type='target', technology=technology, address_object=host, **kwargs)


def make_policy(name, technologies=('nftables',), **kwargs):
    policy = FirewallPolicy(name=name, technologies=list(technologies), **kwargs)
    policy.full_clean()
    policy.save()
    return policy


def make_rule(policy, values=(), model=FirewallRule, **kwargs):
    """
    Create a rule with values: (field, member field, member), e.g.
    ('source', 'member_object', host). Fields without values are "any"
    unless given otherwise.
    """
    with_values = {field for field, _member_field, _member in values}
    for field in ('source', 'destination', 'service'):
        kwargs.setdefault(f'{field}_any', field not in with_values)
    rule = model(policy=policy, **kwargs)
    rule.full_clean()
    rule.save()
    for field, member_field, member in values:
        add_value(rule, field, **{member_field: member})
    return rule


def add_value(rule, field, **member):
    """
    Add a value to a rule or NAT rule.
    """
    value = rule.values.model(rule=rule, field=field, **member)
    value.full_clean()
    value.save()
    return value


def make_nat_policy(name, **kwargs):
    policy = NatPolicy(name=name, **kwargs)
    policy.full_clean()
    policy.save()
    return policy


def make_nat_rule(policy, values=(), **kwargs):
    """
    Create a NAT rule with values, as make_rule() (masquerade by default).
    """
    return make_rule(policy, values, model=NatRule, **kwargs)


def assign_nat(policy, weight=1000, **assigned):
    assignment = NatPolicyAssignment(policy=policy, weight=weight, **assigned)
    assignment.full_clean()
    assignment.save()
    return assignment


def assign(policy, weight=1000, **assigned):
    """
    Assign a policy, e.g. assign(policy, target=target).
    """
    assignment = FirewallPolicyAssignment(policy=policy, weight=weight, **assigned)
    assignment.full_clean()
    assignment.save()
    return assignment
