import django_tables2 as tables
from django.utils.html import format_html
from django.utils.safestring import mark_safe
from django.utils.translation import gettext_lazy as _

from netbox.tables import (
    BaseTable,
    OrganizationalModelTable,
    PrimaryModelTable,
    columns,
)

from .models import AccessMethod, FirewallGroup, FirewallObject, FirewallRole

__all__ = (
    'AccessMethodTable',
    'FirewallGroupTable',
    'FirewallObjectTable',
    'FirewallRoleTable',
)


class ObjectNameColumn(tables.Column):
    """
    The name of an object, or its value when it has no name (see
    FirewallObject.__str__()).
    """

    def __init__(self, *args, **kwargs):
        # Render objects without a name too
        kwargs.setdefault('empty_values', ())
        super().__init__(*args, **kwargs)

    def render(self, record):
        return str(record)


class FirewallRoleTable(OrganizationalModelTable):
    name = tables.Column(
        verbose_name=_('Name'),
        linkify=True,
    )
    color = columns.ColorColumn(
        verbose_name=_('Color'),
    )
    object_count = columns.LinkedCountColumn(
        viewname='plugins:netbox_firewall_manager:firewallobject_list',
        url_params={'role_id': 'pk'},
        verbose_name=_('Objects'),
    )
    group_count = columns.LinkedCountColumn(
        viewname='plugins:netbox_firewall_manager:firewallgroup_list',
        url_params={'role_id': 'pk'},
        verbose_name=_('Groups'),
    )
    tags = columns.TagColumn(
        url_name='plugins:netbox_firewall_manager:firewallrole_list',
    )

    class Meta(OrganizationalModelTable.Meta):
        model = FirewallRole
        fields = (
            'pk',
            'id',
            'name',
            'slug',
            'color',
            'object_count',
            'group_count',
            'description',
            'owner',
            'comments',
            'tags',
            'created',
            'last_updated',
            'actions',
        )
        default_columns = ('pk', 'name', 'color', 'object_count', 'group_count', 'description')


class FirewallObjectTable(PrimaryModelTable):
    name = ObjectNameColumn(
        verbose_name=_('Name'),
        linkify=True,
    )
    type = columns.ChoiceFieldColumn(
        verbose_name=_('Type'),
    )
    value = tables.Column(
        accessor='value_display',
        verbose_name=_('Value'),
        orderable=False,
    )
    role = columns.ColoredLabelColumn(
        verbose_name=_('Role'),
    )
    address_type = columns.ChoiceFieldColumn(
        verbose_name=_('Address type'),
    )
    service_type = columns.ChoiceFieldColumn(
        verbose_name=_('Service type'),
    )
    technology = columns.ChoiceFieldColumn(
        verbose_name=_('Firewall'),
    )
    device = tables.Column(
        verbose_name=_('Device'),
        linkify=True,
    )
    virtual_machine = tables.Column(
        verbose_name=_('Virtual machine'),
        linkify=True,
    )
    interface_name = tables.Column(
        verbose_name=_('Interface name'),
        attrs={'td': {'class': 'font-monospace'}},
    )
    tags = columns.TagColumn(
        url_name='plugins:netbox_firewall_manager:firewallobject_list',
    )

    class Meta(PrimaryModelTable.Meta):
        model = FirewallObject
        fields = (
            'pk',
            'id',
            'name',
            'type',
            'value',
            'role',
            'address_type',
            'service_type',
            'technology',
            'device',
            'virtual_machine',
            'interface_name',
            'description',
            'owner',
            'comments',
            'tags',
            'created',
            'last_updated',
            'actions',
        )
        default_columns = ('pk', 'name', 'type', 'value', 'role', 'description')


class FirewallGroupTable(PrimaryModelTable):
    name = tables.Column(
        verbose_name=_('Name'),
        linkify=True,
    )
    type = columns.ChoiceFieldColumn(
        verbose_name=_('Type'),
    )
    role = columns.ColoredLabelColumn(
        verbose_name=_('Role'),
    )
    member_count = tables.Column(
        verbose_name=_('Members'),
    )
    ipv4 = columns.BooleanColumn(
        verbose_name=_('IPv4'),
    )
    ipv6 = columns.BooleanColumn(
        verbose_name=_('IPv6'),
    )
    compliant_ufw = columns.BooleanColumn(
        verbose_name=_('UFW'),
    )
    compliant_nftables = columns.BooleanColumn(
        verbose_name=_('nftables'),
    )
    # Duplicates are a warning: orange mark when there are some, a dash when
    # there are none (not the red cross of a failed check)
    has_duplicates = columns.BooleanColumn(
        verbose_name=_('Duplicates'),
        true_mark=mark_safe('<span class="text-orange"><i class="mdi mdi-content-duplicate"></i></span>'),
        false_mark=None,
    )
    content_hash = tables.Column(
        verbose_name=_('Content hash'),
    )
    tags = columns.TagColumn(
        url_name='plugins:netbox_firewall_manager:firewallgroup_list',
    )

    class Meta(PrimaryModelTable.Meta):
        model = FirewallGroup
        fields = (
            'pk',
            'id',
            'name',
            'type',
            'role',
            'member_count',
            'ipv4',
            'ipv6',
            'compliant_ufw',
            'compliant_nftables',
            'has_duplicates',
            'content_hash',
            'description',
            'owner',
            'comments',
            'tags',
            'created',
            'last_updated',
            'actions',
        )
        default_columns = (
            'pk',
            'name',
            'type',
            'role',
            'member_count',
            'compliant_ufw',
            'compliant_nftables',
            'has_duplicates',
            'description',
        )


class OwnerOnlyColumn(tables.Column):
    """
    A column whose value is shown only in the rows of the current user's own
    access methods (the view sets table.user).
    """

    def render(self, value, record, table):
        user = getattr(table, 'user', None)
        if user is None or record.user_id != user.pk:
            return format_html('<span class="text-muted" title="{}">&bull;&bull;&bull;</span>', _('Hidden'))
        return value


class AccessMethodTable(BaseTable):
    """
    Access methods. Superusers see the access methods of all users, but only
    the name, type and dates of those of others.
    """

    name = tables.Column(
        verbose_name=_('Name'),
        linkify=True,
    )
    user = tables.Column(
        verbose_name=_('User'),
    )
    type = columns.ChoiceFieldColumn(
        verbose_name=_('Type'),
    )
    username = OwnerOnlyColumn(
        verbose_name=_('Username'),
    )
    key = OwnerOnlyColumn(
        accessor='key_display',
        verbose_name=_('Key'),
        orderable=False,
    )
    fingerprint = OwnerOnlyColumn(
        verbose_name=_('Fingerprint'),
        attrs={'td': {'class': 'font-monospace'}},
    )
    is_default = columns.BooleanColumn(
        verbose_name=_('Default'),
    )
    target_count = OwnerOnlyColumn(
        verbose_name=_('Targets'),
    )
    created = columns.DateTimeColumn(
        verbose_name=_('Created'),
        timespec='minutes',
    )
    last_updated = columns.DateTimeColumn(
        verbose_name=_('Last updated'),
        timespec='minutes',
    )

    class Meta(BaseTable.Meta):
        model = AccessMethod
        fields = (
            'name',
            'user',
            'type',
            'username',
            'key',
            'fingerprint',
            'is_default',
            'target_count',
            'description',
            'created',
            'last_updated',
        )
        default_columns = ('name', 'user', 'type', 'username', 'key', 'is_default', 'target_count', 'description')
