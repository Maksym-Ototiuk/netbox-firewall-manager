import django_tables2 as tables
from django.utils.translation import gettext_lazy as _

from netbox.tables import OrganizationalModelTable, PrimaryModelTable, columns

from .models import FirewallGroup, FirewallObject, FirewallRole

__all__ = (
    'FirewallGroupTable',
    'FirewallObjectTable',
    'FirewallRoleTable',
)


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
    name = tables.Column(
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
    platform = columns.ChoiceFieldColumn(
        verbose_name=_('Platform'),
    )
    device = tables.Column(
        verbose_name=_('Device'),
        linkify=True,
    )
    virtual_machine = tables.Column(
        verbose_name=_('Virtual machine'),
        linkify=True,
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
            'platform',
            'device',
            'virtual_machine',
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
    has_duplicates = columns.BooleanColumn(
        verbose_name=_('Duplicates'),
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
