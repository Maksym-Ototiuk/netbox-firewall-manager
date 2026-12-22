"""
Keep the calculated fields of groups, policies and NAT policies up to date
when their content changes: members of groups or rules are added or removed,
objects of the plugin are edited, or NetBox objects that groups and rules
use change (IP addresses of interfaces, primary IPs of devices and virtual
machines, prefixes, interfaces in interface groups and rules, translated IP
addresses of NAT rules).
"""

from django.contrib.contenttypes.models import ContentType
from django.db.models import Q
from django.db.models.signals import post_delete, post_save, pre_delete, pre_save
from django.dispatch import receiver

from dcim.models import Device, Interface
from ipam.models import IPAddress, Prefix
from virtualization.models import VirtualMachine, VMInterface

from .choices import GroupTypeChoices
from .models import (
    FirewallGroup,
    FirewallGroupMember,
    FirewallObject,
    FirewallPolicy,
    FirewallRule,
    FirewallRuleValue,
    NatPolicy,
    NatRule,
    NatRuleValue,
)
from .recalc import (
    groups_with_member,
    nat_policies_translating,
    nat_policies_with_value,
    policies_with_value,
    schedule_groups,
    schedule_nat_policies,
    schedule_objects,
    schedule_policies,
)


def _is_raw(kwargs):
    # Fixtures and data loading save objects with raw=True
    return kwargs.get('raw', False)


#
# Objects of the plugin
#


@receiver(post_save, sender=FirewallGroupMember)
@receiver(post_delete, sender=FirewallGroupMember)
def member_changed(sender, instance, **kwargs):
    if _is_raw(kwargs):
        return
    schedule_groups([instance.group_id])


@receiver(post_save, sender=FirewallGroup)
def group_saved(sender, instance, **kwargs):
    if _is_raw(kwargs):
        return
    schedule_groups([instance.pk])


@receiver(post_save, sender=FirewallObject)
def object_saved(sender, instance, **kwargs):
    if _is_raw(kwargs):
        return
    schedule_objects([instance.pk])


@receiver(post_save, sender=FirewallPolicy)
def policy_saved(sender, instance, **kwargs):
    if _is_raw(kwargs):
        return
    schedule_policies([instance.pk])


@receiver(post_save, sender=FirewallRule)
@receiver(post_delete, sender=FirewallRule)
def rule_changed(sender, instance, **kwargs):
    if _is_raw(kwargs):
        return
    schedule_policies([instance.policy_id])


@receiver(post_save, sender=FirewallRuleValue)
@receiver(post_delete, sender=FirewallRuleValue)
def rule_value_changed(sender, instance, **kwargs):
    if _is_raw(kwargs):
        return
    schedule_policies(FirewallRule.objects.filter(pk=instance.rule_id).values_list('policy_id', flat=True))


@receiver(post_save, sender=NatPolicy)
def nat_policy_saved(sender, instance, **kwargs):
    if _is_raw(kwargs):
        return
    schedule_nat_policies([instance.pk])


@receiver(post_save, sender=NatRule)
@receiver(post_delete, sender=NatRule)
def nat_rule_changed(sender, instance, **kwargs):
    if _is_raw(kwargs):
        return
    schedule_nat_policies([instance.policy_id])


@receiver(post_save, sender=NatRuleValue)
@receiver(post_delete, sender=NatRuleValue)
def nat_rule_value_changed(sender, instance, **kwargs):
    if _is_raw(kwargs):
        return
    schedule_nat_policies(NatRule.objects.filter(pk=instance.rule_id).values_list('policy_id', flat=True))


#
# NetBox objects
#


def _assigned_interface_filter(content_type_id, object_id):
    """
    Member filter for the interface or VM interface an IP address is
    assigned to, or None.
    """
    if not content_type_id or not object_id:
        return None
    if content_type_id == ContentType.objects.get_for_model(Interface).pk:
        return Q(interface_id=object_id)
    if content_type_id == ContentType.objects.get_for_model(VMInterface).pk:
        return Q(vm_interface_id=object_id)
    return None


def _groups_for_ip(ip, previous=None):
    """
    Groups whose content depends on an IP address: groups with the IP
    address itself, with the interface it is (or was) assigned to, or with
    a device or virtual machine that uses it as a primary IP.
    """
    query = Q(ip_address_id=ip.pk)
    for content_type_id, object_id in (
        (ip.assigned_object_type_id, ip.assigned_object_id),
        previous or (None, None),
    ):
        interface_filter = _assigned_interface_filter(content_type_id, object_id)
        if interface_filter is not None:
            query |= interface_filter
    devices = Device.objects.filter(Q(primary_ip4_id=ip.pk) | Q(primary_ip6_id=ip.pk))
    machines = VirtualMachine.objects.filter(Q(primary_ip4_id=ip.pk) | Q(primary_ip6_id=ip.pk))
    query |= Q(device__in=devices) | Q(virtual_machine__in=machines)
    return set(FirewallGroupMember.objects.filter(query).values_list('group_id', flat=True))


@receiver(pre_save, sender=IPAddress)
def ip_address_pre_save(sender, instance, **kwargs):
    if _is_raw(kwargs) or not instance.pk:
        return
    instance._fwm_previous_assignment = (
        IPAddress.objects.filter(pk=instance.pk)
        .values_list('assigned_object_type_id', 'assigned_object_id')
        .first()
    )


@receiver(post_save, sender=IPAddress)
def ip_address_saved(sender, instance, **kwargs):
    if _is_raw(kwargs):
        return
    previous = getattr(instance, '_fwm_previous_assignment', None)
    schedule_groups(_groups_for_ip(instance, previous))
    # The translated address of NAT rules
    schedule_nat_policies(nat_policies_translating(translated_ip_address_id=instance.pk))


@receiver(pre_delete, sender=IPAddress)
def ip_address_pre_delete(sender, instance, **kwargs):
    # Collect the groups before the primary IPs of devices and virtual
    # machines are cleared (NetBox sets them to NULL without signals)
    instance._fwm_groups = _groups_for_ip(instance)


@receiver(post_delete, sender=IPAddress)
def ip_address_deleted(sender, instance, **kwargs):
    schedule_groups(getattr(instance, '_fwm_groups', set()))


@receiver(post_save, sender=Prefix)
def prefix_saved(sender, instance, **kwargs):
    if _is_raw(kwargs):
        return
    schedule_groups(groups_with_member(prefix_id=instance.pk))


@receiver(post_save, sender=Device)
def device_saved(sender, instance, **kwargs):
    if _is_raw(kwargs):
        return
    schedule_groups(groups_with_member(device_id=instance.pk))


@receiver(post_save, sender=VirtualMachine)
def virtual_machine_saved(sender, instance, **kwargs):
    if _is_raw(kwargs):
        return
    schedule_groups(groups_with_member(virtual_machine_id=instance.pk))


@receiver(post_save, sender=Interface)
@receiver(post_save, sender=VMInterface)
def interface_saved(sender, instance, created=False, **kwargs):
    """
    An interface that is a member of interface groups or a value of rules
    was saved, maybe renamed or moved to another device or virtual machine:
    recalculate those groups and policies. (In address groups an interface
    stands for its IP addresses, which the IP address signals follow.) A new
    interface is in no group and no rule.
    """
    if _is_raw(kwargs) or created:
        return
    field = 'interface_id' if sender is Interface else 'vm_interface_id'
    schedule_groups(groups_with_member(**{field: instance.pk, 'group__type': GroupTypeChoices.TYPE_INTERFACE}))
    schedule_policies(policies_with_value(**{field: instance.pk}))
    schedule_nat_policies(nat_policies_with_value(**{field: instance.pk}))
