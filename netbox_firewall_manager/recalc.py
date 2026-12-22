"""
Recalculation of the calculated fields of groups (compliance, duplicates,
content hash) and of policies, NAT policies and their rules (compliance,
flags, content hash).

Changes schedule the affected groups and policies. After the database
transaction is committed, the groups and all groups that contain them
(directly or through nested groups) are recalculated once, then the policies
whose rules use a group whose content changed, and the scheduled policies. A
bulk change of many objects therefore recalculates every group and policy
only once.

A policy whose content hash differs from its revision hash (the hash at its
last recalculation, see recalculate_policy_revision()) waits for
recalculation.
"""

import logging
import threading

from django.db import transaction
from django.utils import timezone

__all__ = (
    'groups_with_member',
    'nat_policies_translating',
    'nat_policies_with_value',
    'policies_with_value',
    'recalculate_groups',
    'recalculate_nat_policies',
    'recalculate_policies',
    'recalculate_policy_revision',
    'schedule_groups',
    'schedule_nat_policies',
    'schedule_objects',
    'schedule_policies',
    'with_parent_groups',
)

logger = logging.getLogger('netbox_firewall_manager.recalc')

_pending = threading.local()


def _pending_ids(kind):
    if not hasattr(_pending, kind):
        setattr(_pending, kind, set())
    return getattr(_pending, kind)


def groups_with_member(**filters):
    """
    IDs of the groups that have a member matching `filters`, for example
    groups_with_member(ip_address_id=5).
    """
    from .models import FirewallGroupMember

    return set(
        FirewallGroupMember.objects.filter(**filters).values_list('group_id', flat=True)
    )


def policies_with_value(**filters):
    """
    IDs of the policies that have a rule with a value matching `filters`,
    for example policies_with_value(interface_id=5).
    """
    from .models import FirewallRuleValue

    return set(
        FirewallRuleValue.objects.filter(**filters).values_list('rule__policy_id', flat=True)
    )


def nat_policies_with_value(**filters):
    """
    IDs of the NAT policies that have a rule with a value matching
    `filters`.
    """
    from .models import NatRuleValue

    return set(NatRuleValue.objects.filter(**filters).values_list('rule__policy_id', flat=True))


def nat_policies_translating(**filters):
    """
    IDs of the NAT policies with a rule whose translation matches `filters`,
    for example nat_policies_translating(translated_ip_address_id=5).
    """
    from .models import NatRule

    return set(NatRule.objects.filter(**filters).values_list('policy_id', flat=True))


def _register():
    # Every call registers a callback; the first one that runs processes
    # everything pending and the others find nothing left to do. (A callback
    # of a rolled back transaction is discarded, so registering only once
    # could leave groups pending.)
    transaction.on_commit(_flush, robust=True)


def schedule_groups(group_ids):
    """
    Recalculate the given groups (and the groups that contain them, and the
    policies that use them) after the current transaction is committed.
    """
    group_ids = {pk for pk in group_ids if pk is not None}
    if not group_ids:
        return
    _pending_ids('groups').update(group_ids)
    _register()


def schedule_policies(policy_ids):
    """
    Recalculate the given policies after the current transaction is
    committed.
    """
    policy_ids = {pk for pk in policy_ids if pk is not None}
    if not policy_ids:
        return
    _pending_ids('policies').update(policy_ids)
    _register()


def schedule_nat_policies(policy_ids):
    """
    Recalculate the given NAT policies after the current transaction is
    committed.
    """
    policy_ids = {pk for pk in policy_ids if pk is not None}
    if not policy_ids:
        return
    _pending_ids('nat_policies').update(policy_ids)
    _register()


def schedule_objects(object_ids):
    """
    The values of the given objects changed: recalculate the groups that
    contain them and the policies and NAT policies whose rules use them
    after the current transaction is committed.
    """
    object_ids = {pk for pk in object_ids if pk is not None}
    if not object_ids:
        return
    schedule_groups(groups_with_member(member_object_id__in=object_ids))
    schedule_policies(policies_with_value(member_object_id__in=object_ids))
    schedule_nat_policies(
        nat_policies_with_value(member_object_id__in=object_ids)
        | nat_policies_translating(translated_address_id__in=object_ids)
    )


def _flush():
    group_ids = _pending_ids('groups')
    policy_ids = _pending_ids('policies')
    nat_policy_ids = _pending_ids('nat_policies')
    if not group_ids and not policy_ids and not nat_policy_ids:
        return
    groups = set(group_ids)
    group_ids.clear()
    changed = recalculate_groups(groups) if groups else set()
    policies = set(policy_ids)
    nat_policies = set(nat_policy_ids)
    if changed:
        policies |= policies_with_value(member_group_id__in=changed)
        nat_policies |= nat_policies_with_value(member_group_id__in=changed)
    policy_ids.clear()
    nat_policy_ids.clear()
    if policies:
        recalculate_policies(policies)
    if nat_policies:
        recalculate_nat_policies(nat_policies)


def with_parent_groups(group_ids):
    """
    The given groups and all groups that contain them, directly or through
    nested groups.
    """
    from .models import FirewallGroupMember

    found = set(group_ids)
    frontier = set(group_ids)
    while frontier:
        parents = set(
            FirewallGroupMember.objects.filter(member_group_id__in=frontier).values_list(
                'group_id', flat=True
            )
        )
        frontier = parents - found
        found |= parents
    return found


def recalculate_groups(group_ids, include_parents=True):
    """
    Recalculate the calculated fields of the given groups, and of the groups
    that contain them if include_parents is True. Return the IDs of the
    groups whose content hash changed.
    """
    from .models import FirewallGroup
    from .resolve import compute_compliance, resolve_group

    if include_parents:
        group_ids = with_parent_groups(group_ids)
    memo = {}
    changed_content = set()
    for group in FirewallGroup.objects.filter(pk__in=group_ids):
        result = resolve_group(group, memo=memo)
        values = {
            **compute_compliance(result),
            'has_duplicates': bool(result.duplicates),
            'content_hash': result.hash,
        }
        changed = {k: v for k, v in values.items() if getattr(group, k) != v}
        if changed:
            # update() does not create change log entries: these fields are
            # calculated, not edited
            FirewallGroup.objects.filter(pk=group.pk).update(**changed)
        if 'content_hash' in changed:
            changed_content.add(group.pk)
    logger.debug('Recalculated %d groups', len(group_ids))
    return changed_content


def _recalculate(policy_model, rule_model, policy_ids):
    from .rules import calculate_policy, rule_queryset, rule_values

    memo = {}
    count = 0
    for policy in policy_model.objects.filter(pk__in=policy_ids):
        rules = list(rule_queryset(policy.rules.all()))
        results, values = calculate_policy(policy, rules, memo)
        for result in results:
            rule = result.rule
            changed = {k: v for k, v in rule_values(result).items() if getattr(rule, k) != v}
            if changed:
                rule_model.objects.filter(pk=rule.pk).update(**changed)
        changed = {k: v for k, v in values.items() if getattr(policy, k) != v}
        if changed:
            policy_model.objects.filter(pk=policy.pk).update(**changed)
        count += 1
    logger.debug('Recalculated %d %s', count, policy_model._meta.verbose_name_plural)
    return count


def recalculate_policies(policy_ids):
    """
    Recalculate the calculated fields of the given policies and of their
    rules. Return the number of policies recalculated.
    """
    from .models import FirewallPolicy, FirewallRule

    return _recalculate(FirewallPolicy, FirewallRule, policy_ids)


def recalculate_nat_policies(policy_ids):
    """
    Recalculate the calculated fields of the given NAT policies and of their
    rules. Return the number of NAT policies recalculated.
    """
    from .models import NatPolicy, NatRule

    return _recalculate(NatPolicy, NatRule, policy_ids)


def recalculate_policy_revision(policy):
    """
    "Recalculate now" for a policy or a NAT policy: recalculate it and take
    its content hash as its revision. (Rendering the variables of the
    firewall roles is planned.) Returns the policy, reloaded.
    """
    from .models import NatPolicy

    if isinstance(policy, NatPolicy):
        recalculate_nat_policies([policy.pk])
    else:
        recalculate_policies([policy.pk])
    policy.refresh_from_db()
    now = timezone.now()
    type(policy).objects.filter(pk=policy.pk).update(revision_hash=policy.content_hash, recalculated=now)
    policy.revision_hash = policy.content_hash
    policy.recalculated = now
    return policy
