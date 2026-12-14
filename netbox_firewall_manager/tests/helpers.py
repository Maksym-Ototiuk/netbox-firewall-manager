from netbox_firewall_manager.models import (
    FirewallGroup,
    FirewallGroupMember,
    FirewallObject,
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


def make_interface(name, interface_name=None, interface=None, vm_interface=None, **kwargs):
    """
    An interface object: of a NetBox interface or VM interface if one is given, otherwise with a name.
    """
    if interface is not None:
        kwargs.update(interface_type='device', interface=interface)
    elif vm_interface is not None:
        kwargs.update(interface_type='virtual-machine', vm_interface=vm_interface)
    else:
        kwargs.update(interface_type='name', interface_name=interface_name)
    return make_object(name=name, type='interface', **kwargs)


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
