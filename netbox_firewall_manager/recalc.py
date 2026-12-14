"""
Recalculation of the calculated fields of groups (compliance, duplicates,
content hash).

Changes schedule the affected groups; the groups and all groups that contain
them (directly or through nested groups) are recalculated once, after the
database transaction is committed. A bulk change of many objects therefore
recalculates every group only once.
"""

import logging
import threading

from django.db import transaction

__all__ = (
    'groups_with_member',
    'recalculate_groups',
    'schedule_groups',
    'schedule_objects',
)

logger = logging.getLogger('netbox_firewall_manager.recalc')

_pending = threading.local()


def _pending_ids():
    if not hasattr(_pending, 'ids'):
        _pending.ids = set()
    return _pending.ids


def groups_with_member(**filters):
    """
    IDs of the groups that have a member matching `filters`, for example
    groups_with_member(ip_address_id=5).
    """
    from .models import FirewallGroupMember

    return set(
        FirewallGroupMember.objects.filter(**filters).values_list('group_id', flat=True)
    )


def schedule_groups(group_ids):
    """
    Recalculate the given groups (and the groups that contain them) after
    the current transaction is committed.
    """
    group_ids = {pk for pk in group_ids if pk is not None}
    if not group_ids:
        return
    _pending_ids().update(group_ids)
    # Every call registers a callback; the first one that runs processes all
    # pending groups and the others find nothing left to do. (A callback of
    # a rolled back transaction is discarded, so registering only once could
    # leave groups pending.)
    transaction.on_commit(_flush, robust=True)


def schedule_objects(object_ids):
    """
    The values of the given objects changed (an object was edited, or a
    NetBox interface that an interface object uses was renamed or moved):
    recalculate the groups that contain them after the current transaction
    is committed.

    Policies (planned) will be marked for recalculation here as well.
    """
    object_ids = {pk for pk in object_ids if pk is not None}
    if not object_ids:
        return
    schedule_groups(groups_with_member(member_object_id__in=object_ids))


def _flush():
    ids = _pending_ids()
    if not ids:
        return
    group_ids = set(ids)
    ids.clear()
    recalculate_groups(group_ids)


def _with_parents(group_ids):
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
    that contain them if include_parents is True. Return the number of
    groups recalculated.
    """
    from .models import FirewallGroup
    from .resolve import compute_compliance, resolve_group

    if include_parents:
        group_ids = _with_parents(group_ids)
    memo = {}
    count = 0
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
        count += 1
    logger.debug('Recalculated %d groups', count)
    return count
