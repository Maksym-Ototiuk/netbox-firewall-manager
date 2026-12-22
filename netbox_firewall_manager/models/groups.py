from django.core.exceptions import ValidationError
from django.db import models
from django.db.models import Q
from django.db.models.functions import Lower
from django.utils.translation import gettext_lazy as _

from netbox.models import ChangeLoggedModel, PrimaryModel

from ..choices import GroupTypeChoices

__all__ = (
    'FirewallGroup',
    'FirewallGroupMember',
    'MEMBER_FIELDS',
    'NETBOX_MEMBER_FIELDS',
    'find_group_path',
    'validate_group_member',
    'validate_object_member',
)

# Member fields of FirewallGroupMember. Exactly one of them is set.
NETBOX_MEMBER_FIELDS = (
    'ip_address',
    'prefix',
    'interface',
    'device',
    'virtual_machine',
    'vm_interface',
)
MEMBER_FIELDS = ('member_object', 'member_group', *NETBOX_MEMBER_FIELDS)
# NetBox objects each group type accepts. In an address group an interface
# stands for its IP addresses, in an interface group for the interface itself.
NETBOX_MEMBERS_BY_GROUP_TYPE = {
    GroupTypeChoices.TYPE_ADDRESS: NETBOX_MEMBER_FIELDS,
    GroupTypeChoices.TYPE_INTERFACE: ('interface', 'vm_interface'),
}


def _exactly_one_member():
    condition = Q()
    for field in MEMBER_FIELDS:
        single = Q(**{f'{field}__isnull': False})
        for other in MEMBER_FIELDS:
            if other != field:
                single &= Q(**{f'{other}__isnull': True})
        condition |= single
    return condition


class FirewallGroup(PrimaryModel):
    """
    A group of addresses, services, targets or interfaces. Groups can be
    nested (a group is a member of another group of the same type). An
    address group can also hold NetBox IP addresses, prefixes, interfaces,
    devices, virtual machines and VM interfaces, and members that are
    excluded ("all addresses except ..."). An interface group can also hold
    NetBox interfaces and VM interfaces.

    The fields compliant_*, has_duplicates and content_hash are calculated
    by the plugin (netbox_firewall_manager.resolve) whenever the content of
    the group changes.
    """

    name = models.CharField(
        verbose_name=_('name'),
        max_length=100,
    )
    type = models.CharField(
        verbose_name=_('type'),
        max_length=30,
        choices=GroupTypeChoices,
    )
    role = models.ForeignKey(
        to='netbox_firewall_manager.FirewallRole',
        on_delete=models.SET_NULL,
        related_name='firewall_groups',
        blank=True,
        null=True,
        verbose_name=_('role'),
    )
    ipv4 = models.BooleanField(
        verbose_name=_('IPv4'),
        default=True,
        help_text=_('Use the IPv4 addresses of the members'),
    )
    ipv6 = models.BooleanField(
        verbose_name=_('IPv6'),
        default=True,
        help_text=_('Use the IPv6 addresses of the members'),
    )

    #
    # Calculated fields
    #
    compliant_ufw = models.BooleanField(
        verbose_name=_('UFW compliant'),
        default=True,
        editable=False,
    )
    compliant_nftables = models.BooleanField(
        verbose_name=_('nftables compliant'),
        default=True,
        editable=False,
    )
    has_duplicates = models.BooleanField(
        verbose_name=_('has duplicates'),
        default=False,
        editable=False,
        help_text=_('The same address or service is included more than once'),
    )
    content_hash = models.CharField(
        verbose_name=_('content hash'),
        max_length=64,
        blank=True,
        editable=False,
        help_text=_('SHA-256 of the resolved content of the group'),
    )

    clone_fields = ('type', 'role', 'ipv4', 'ipv6', 'description')

    class Meta:
        ordering = ('name',)
        constraints = (
            models.UniqueConstraint(
                Lower('name'),
                name='%(app_label)s_%(class)s_unique_name',
                violation_error_message=_('A group with this name already exists.'),
            ),
            models.CheckConstraint(
                condition=Q(ipv4=True) | Q(ipv6=True),
                name='%(app_label)s_%(class)s_ip_family',
                violation_error_message=_('Enable IPv4, IPv6 or both.'),
            ),
        )
        verbose_name = _('group')
        verbose_name_plural = _('groups')

    def __str__(self):
        return self.name

    def get_type_color(self):
        return GroupTypeChoices.colors.get(self.type)

    @property
    def is_address_group(self):
        return self.type == GroupTypeChoices.TYPE_ADDRESS

    @property
    def families(self):
        """
        The IP versions this group passes on, as a frozenset of 4 and 6.
        """
        families = set()
        if self.ipv4:
            families.add(4)
        if self.ipv6:
            families.add(6)
        return frozenset(families)

    def clean(self):
        super().clean()

        if not self.ipv4 and not self.ipv6:
            raise ValidationError(_('Enable IPv4, IPv6 or both.'))
        if self.type != GroupTypeChoices.TYPE_ADDRESS:
            # The IP version filter applies to address groups only
            self.ipv4 = self.ipv6 = True

        if self.pk:
            previous = (
                FirewallGroup.objects.filter(pk=self.pk).values_list('type', flat=True).first()
            )
            if previous and previous != self.type:
                if self.members.exists():
                    raise ValidationError({
                        'type': _('The type cannot be changed while the group has members.'),
                    })
                if self.memberships.exists():
                    raise ValidationError({
                        'type': _('The type cannot be changed while the group is a member of other groups.'),
                    })

    def get_parent_groups(self):
        """
        Groups that hold this group as a member (directly).
        """
        return FirewallGroup.objects.filter(members__member_group=self).distinct()

    def contains_group(self, group):
        """
        Return the chain of groups from this group to `group` if `group` is a
        member of this group, directly or through nested groups, otherwise
        None.
        """
        return find_group_path(self.pk, group.pk)


def find_group_path(from_id, to_id):
    """
    Breadth-first search through nested groups. Return the list of group IDs
    from `from_id` to `to_id` (both included), or None if `to_id` cannot be
    reached.
    """
    if from_id is None or to_id is None:
        return None
    if from_id == to_id:
        return [from_id]
    parents = {from_id: None}
    frontier = [from_id]
    while frontier:
        children = FirewallGroupMember.objects.filter(
            group_id__in=frontier, member_group__isnull=False
        ).values_list('group_id', 'member_group_id')
        frontier = []
        for parent_id, child_id in children:
            if child_id in parents:
                continue
            parents[child_id] = parent_id
            if child_id == to_id:
                path = [child_id]
                while parents[path[-1]] is not None:
                    path.append(parents[path[-1]])
                return list(reversed(path))
            frontier.append(child_id)
    return None


class FirewallGroupMember(ChangeLoggedModel):
    """
    A member of a group: an object or a group of the plugin, or a NetBox
    object (address and interface groups, see NETBOX_MEMBERS_BY_GROUP_TYPE).
    Exactly one of the member fields is set.

    Members of address groups can be excluded: the group then stands for all
    addresses of the included members except those of the excluded ones.

    NetBox members are protected, as the objects and groups of the plugin:
    NetBox does not delete an IP address, prefix, interface, device or
    virtual machine while it is a member of a group (it lists the
    memberships instead; the REST API answers 409). A group never shrinks
    silently, which would widen what a deny rule lets through.
    """

    group = models.ForeignKey(
        to='netbox_firewall_manager.FirewallGroup',
        on_delete=models.CASCADE,
        related_name='members',
        verbose_name=_('group'),
    )
    excluded = models.BooleanField(
        verbose_name=_('excluded'),
        default=False,
        help_text=_('Exclude the addresses of this member from the group (address groups only)'),
    )
    member_object = models.ForeignKey(
        to='netbox_firewall_manager.FirewallObject',
        on_delete=models.PROTECT,
        related_name='memberships',
        blank=True,
        null=True,
        verbose_name=_('object'),
    )
    member_group = models.ForeignKey(
        to='netbox_firewall_manager.FirewallGroup',
        on_delete=models.PROTECT,
        related_name='memberships',
        blank=True,
        null=True,
        verbose_name=_('group'),
    )
    ip_address = models.ForeignKey(
        to='ipam.IPAddress',
        on_delete=models.PROTECT,
        related_name='+',
        blank=True,
        null=True,
        verbose_name=_('IP address'),
    )
    prefix = models.ForeignKey(
        to='ipam.Prefix',
        on_delete=models.PROTECT,
        related_name='+',
        blank=True,
        null=True,
        verbose_name=_('prefix'),
    )
    # Deleting a device or virtual machine deletes its interfaces and their IP
    # addresses: it is refused too while any of them is a member of a group
    interface = models.ForeignKey(
        to='dcim.Interface',
        on_delete=models.PROTECT,
        related_name='+',
        blank=True,
        null=True,
        verbose_name=_('interface'),
    )
    device = models.ForeignKey(
        to='dcim.Device',
        on_delete=models.PROTECT,
        related_name='+',
        blank=True,
        null=True,
        verbose_name=_('device'),
    )
    virtual_machine = models.ForeignKey(
        to='virtualization.VirtualMachine',
        on_delete=models.PROTECT,
        related_name='+',
        blank=True,
        null=True,
        verbose_name=_('virtual machine'),
    )
    vm_interface = models.ForeignKey(
        to='virtualization.VMInterface',
        on_delete=models.PROTECT,
        related_name='+',
        blank=True,
        null=True,
        verbose_name=_('VM interface'),
    )

    class Meta:
        ordering = ('group', 'excluded', 'pk')
        constraints = (
            models.CheckConstraint(
                condition=_exactly_one_member(),
                name='%(app_label)s_%(class)s_one_member',
                violation_error_message=_('Select exactly one member.'),
            ),
            models.CheckConstraint(
                condition=~Q(member_group=models.F('group')),
                name='%(app_label)s_%(class)s_not_self',
                violation_error_message=_('A group cannot be a member of itself.'),
            ),
            *(
                models.UniqueConstraint(
                    fields=('group', field),
                    name=f'%(app_label)s_%(class)s_unique_{field}',
                    violation_error_message=_('This member is already in the group.'),
                )
                for field in MEMBER_FIELDS
            ),
        )
        verbose_name = _('group member')
        verbose_name_plural = _('group members')

    def __str__(self):
        # The related objects can be missing from a queryset restricted by permissions (e.g. in GraphQL, when
        # the user may view the member but not its group): fall back to their IDs
        try:
            group = self.group
        except FirewallGroup.DoesNotExist:
            group = f'#{self.group_id}'
        member = self.member
        if member is None and self.member_field:
            member = f'#{getattr(self, f"{self.member_field}_id")}'
        prefix = _('except') + ' ' if self.excluded else ''
        return f'{group}: {prefix}{member}'

    def get_absolute_url(self):
        return self.group.get_absolute_url()

    @property
    def member_field(self):
        for field in MEMBER_FIELDS:
            if getattr(self, f'{field}_id') is not None:
                return field
        return None

    @property
    def member(self):
        field = self.member_field
        return getattr(self, field) if field else None

    @property
    def member_type(self):
        """
        Short name of the kind of member, e.g. "object" or "ip_address".
        """
        return self.member_field

    def clean(self):
        super().clean()

        set_fields = [f for f in MEMBER_FIELDS if getattr(self, f'{f}_id') is not None]
        if len(set_fields) != 1:
            raise ValidationError(_('Select exactly one member.'))
        field = set_fields[0]

        if self.group_id is None:
            return
        group = self.group

        if self.excluded and group.type != GroupTypeChoices.TYPE_ADDRESS:
            raise ValidationError({'excluded': _('Only members of address groups can be excluded.')})

        if field in NETBOX_MEMBER_FIELDS and field not in NETBOX_MEMBERS_BY_GROUP_TYPE.get(group.type, ()):
            if group.type == GroupTypeChoices.TYPE_INTERFACE:
                message = _('Interface groups accept NetBox interfaces and VM interfaces only.')
            else:
                message = _('NetBox objects can be members of address and interface groups only.')
            raise ValidationError(message)

        if field == 'member_object':
            validate_object_member(group, self.member_object)
        elif field == 'member_group':
            validate_group_member(group, self.member_group)


def validate_object_member(group, obj):
    """
    Raise a ValidationError if `obj` (a FirewallObject) cannot be a member of
    `group`.
    """
    if obj.type != group.type:
        raise ValidationError(
            _('{object} is of type {object_type} and cannot be a member of the {group_type} "{group}".').format(
                object=obj,
                object_type=obj.get_type_display(),
                group_type=group.get_type_display().lower(),
                group=group,
            )
        )


def validate_group_member(group, member_group):
    """
    Raise a ValidationError if `member_group` cannot be a member of `group`:
    different type, the group itself, or a group that already contains
    `group` (which would create a cycle).
    """
    if member_group.type != group.type:
        raise ValidationError(
            _('{member} is a {member_type} and cannot be a member of the {group_type} "{group}".').format(
                member=member_group,
                member_type=member_group.get_type_display().lower(),
                group_type=group.get_type_display().lower(),
                group=group,
            )
        )
    if group.pk is not None and member_group.pk == group.pk:
        raise ValidationError(_('A group cannot be a member of itself.'))
    path = find_group_path(member_group.pk, group.pk)
    if path:
        names = dict(FirewallGroup.objects.filter(pk__in=path).values_list('pk', 'name'))
        chain = ' → '.join(names.get(pk, str(pk)) for pk in path)
        raise ValidationError(
            _(
                'The group "{member}" cannot be added to "{group}": "{group}" is already a member '
                'of "{member}" ({chain}). Groups cannot contain each other.'
            ).format(member=member_group, group=group, chain=chain)
        )

