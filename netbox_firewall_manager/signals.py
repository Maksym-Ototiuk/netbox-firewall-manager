"""
Keep the calculated fields of groups up to date when their content changes:
members are added or removed, objects of the plugin are edited, or NetBox
objects that groups use change (IP addresses of interfaces, primary IPs of
devices and virtual machines, prefixes, interfaces that interface objects
use).
"""

from django.contrib.contenttypes.models import ContentType
from django.db.models import Q
from django.db.models.signals import post_delete, post_save, pre_delete, pre_save
from django.dispatch import receiver

from dcim.models import Device, Interface
from ipam.models import IPAddress, Prefix
from virtualization.models import VirtualMachine, VMInterface

from .models import FirewallGroup, FirewallGroupMember, FirewallObject
from .recalc import groups_with_member, schedule_groups, schedule_objects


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


#
# Interfaces used by interface objects
#

# Field of FirewallObject that refers to each kind of interface, and the field of the interface that refers to its
# device or virtual machine
INTERFACE_LINKS = {
    Interface: ('interface', 'device_id'),
    VMInterface: ('vm_interface', 'virtual_machine_id'),
}


@receiver(pre_save, sender=Interface)
@receiver(pre_save, sender=VMInterface)
def interface_pre_save(sender, instance, **kwargs):
    """
    Remember the name and the device or virtual machine of an interface that
    interface objects use, as they are in the database. One query, and only
    for interfaces that are used.
    """
    if _is_raw(kwargs) or not instance.pk:
        return
    link, parent = INTERFACE_LINKS[sender]
    instance._fwm_previous = (
        FirewallObject.objects.filter(**{f'{link}_id': instance.pk})
        .values_list(f'{link}__name', f'{link}__{parent}')
        .first()
    )


@receiver(post_save, sender=Interface)
@receiver(post_save, sender=VMInterface)
def interface_saved(sender, instance, **kwargs):
    """
    A renamed interface renames the interface objects that use it: they are
    saved with the new name, which records the change in their change log
    and recalculates their groups. An interface moved to another device or
    virtual machine recalculates the groups only.
    """
    previous = getattr(instance, '_fwm_previous', None)
    if _is_raw(kwargs) or previous is None:
        return
    link, parent = INTERFACE_LINKS[sender]
    previous_name, previous_parent = previous
    objects = FirewallObject.objects.filter(**{link: instance})
    if previous_name != instance.name:
        for obj in objects:
            obj.snapshot()
            obj.interface_name = instance.name
            obj._changelog_message = 'Interface renamed in NetBox: {old} → {new}'.format(
                old=previous_name, new=instance.name
            )
            obj.save()
    elif previous_parent != getattr(instance, parent):
        schedule_objects(objects.values_list('pk', flat=True))
