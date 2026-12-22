import django_tables2 as tables
from django.utils.html import format_html, format_html_join
from django.utils.safestring import mark_safe
from django.utils.translation import gettext_lazy as _

from netbox.tables import (
    BaseTable,
    NetBoxTable,
    OrganizationalModelTable,
    PrimaryModelTable,
    columns,
)

from .choices import RuleFieldChoices, RuleFlagChoices, TechnologyChoices
from .models import (
    AccessMethod,
    FirewallGroup,
    FirewallObject,
    FirewallPolicy,
    FirewallPolicyAssignment,
    FirewallRole,
    FirewallRule,
    NatPolicy,
    NatPolicyAssignment,
    NatRule,
)

__all__ = (
    'AccessMethodTable',
    'FirewallGroupTable',
    'FirewallObjectTable',
    'FirewallPolicyAssignmentTable',
    'FirewallPolicyTable',
    'FirewallRoleTable',
    'FirewallRuleTable',
    'NatPolicyAssignmentTable',
    'NatPolicyTable',
    'NatRuleTable',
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
    policy_count = columns.LinkedCountColumn(
        viewname='plugins:netbox_firewall_manager:firewallpolicy_list',
        url_params={'role_id': 'pk'},
        verbose_name=_('Policies'),
    )
    nat_policy_count = columns.LinkedCountColumn(
        viewname='plugins:netbox_firewall_manager:natpolicy_list',
        url_params={'role_id': 'pk'},
        verbose_name=_('NAT policies'),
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
            'policy_count',
            'nat_policy_count',
            'description',
            'owner',
            'comments',
            'tags',
            'created',
            'last_updated',
            'actions',
        )
        default_columns = ('pk', 'name', 'color', 'object_count', 'group_count', 'policy_count', 'description')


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


#
# Policies
#


class TechnologiesColumn(tables.Column):
    """
    The firewalls of a policy.
    """

    def render(self, value):
        labels = dict(TechnologyChoices)
        return ', '.join(str(labels.get(item, item)) for item in value or ())


class FlagsColumn(tables.Column):
    """
    Flags of a rule or policy as colored badges.
    """

    def __init__(self, *args, **kwargs):
        kwargs.setdefault('orderable', False)
        super().__init__(*args, **kwargs)

    def render(self, value):
        labels = dict(RuleFlagChoices)
        return format_html_join(
            ' ',
            '<span class="badge text-bg-{}">{}</span>',
            ((RuleFlagChoices.colors.get(flag, 'gray'), labels.get(flag, flag)) for flag in value or ()),
        )


class PendingColumn(columns.BooleanColumn):
    """
    An orange mark on policies that wait for recalculation, a dash on the
    others.
    """

    def __init__(self, *args, **kwargs):
        kwargs.setdefault('orderable', False)
        super().__init__(
            *args,
            true_mark=mark_safe('<span class="text-orange"><i class="mdi mdi-timer-sand"></i></span>'),
            false_mark=None,
            **kwargs,
        )


class FirewallPolicyTable(PrimaryModelTable):
    name = tables.Column(
        verbose_name=_('Name'),
        linkify=True,
    )
    role = columns.ColoredLabelColumn(
        verbose_name=_('Role'),
    )
    technologies = TechnologiesColumn(
        verbose_name=_('Firewalls'),
        orderable=False,
    )
    rule_count = columns.LinkedCountColumn(
        viewname='plugins:netbox_firewall_manager:firewallrule_list',
        url_params={'policy_id': 'pk'},
        verbose_name=_('Rules'),
    )
    assignment_count = columns.LinkedCountColumn(
        viewname='plugins:netbox_firewall_manager:firewallpolicyassignment_list',
        url_params={'policy_id': 'pk'},
        verbose_name=_('Assignments'),
    )
    compliant = columns.BooleanColumn(
        verbose_name=_('Compliant'),
        orderable=False,
    )
    compliant_ufw = columns.BooleanColumn(
        verbose_name=_('UFW'),
    )
    compliant_nftables = columns.BooleanColumn(
        verbose_name=_('nftables'),
    )
    pending = PendingColumn(
        verbose_name=_('Waits'),
    )
    flags = FlagsColumn(
        verbose_name=_('Flags'),
    )
    content_hash = tables.Column(
        verbose_name=_('Content hash'),
    )
    revision_hash = tables.Column(
        verbose_name=_('Revision hash'),
    )
    recalculated = columns.DateTimeColumn(
        verbose_name=_('Recalculated'),
        timespec='minutes',
    )
    tags = columns.TagColumn(
        url_name='plugins:netbox_firewall_manager:firewallpolicy_list',
    )

    class Meta(PrimaryModelTable.Meta):
        model = FirewallPolicy
        fields = (
            'pk',
            'id',
            'name',
            'role',
            'technologies',
            'rule_count',
            'assignment_count',
            'compliant',
            'compliant_ufw',
            'compliant_nftables',
            'pending',
            'flags',
            'content_hash',
            'revision_hash',
            'recalculated',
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
            'role',
            'technologies',
            'rule_count',
            'assignment_count',
            'compliant',
            'pending',
            'description',
        )


class RuleValuesColumn(tables.Column):
    """
    The values of a field of a rule: "any" or the names of its objects,
    groups and interfaces, linked.
    """

    def __init__(self, field, *args, **kwargs):
        self.field = field
        kwargs.setdefault('orderable', False)
        kwargs.setdefault('empty_values', ())
        kwargs.setdefault('accessor', 'pk')
        super().__init__(*args, **kwargs)

    def render(self, record):
        if record.is_any(self.field):
            return format_html('<span class="badge text-bg-yellow">{}</span>', _('any'))
        values = [value for value in record.values.all() if value.field == self.field]
        if not values:
            return '—'
        return format_html_join(
            ', ',
            '<a href="{}">{}</a>',
            ((value.member.get_absolute_url(), value_label(value)) for value in values),
        )


def value_label(value):
    """
    The name of a value of a rule: a NetBox interface with its device or
    virtual machine.
    """
    member = value.member
    if value.member_field == 'interface':
        return f'{member.name} ({member.device})'
    if value.member_field == 'vm_interface':
        return f'{member.name} ({member.virtual_machine})'
    return str(member)


class FirewallRuleTable(PrimaryModelTable):
    policy = tables.Column(
        verbose_name=_('Policy'),
        linkify=True,
    )
    position = tables.Column(
        verbose_name=_('Position'),
    )
    name = tables.Column(
        verbose_name=_('Name'),
        linkify=True,
        empty_values=(),
    )
    enabled = columns.BooleanColumn(
        verbose_name=_('Enabled'),
    )
    direction = columns.ChoiceFieldColumn(
        verbose_name=_('Direction'),
    )
    action = columns.ChoiceFieldColumn(
        verbose_name=_('Action'),
    )
    source = RuleValuesColumn(
        RuleFieldChoices.FIELD_SOURCE,
        verbose_name=_('Source'),
    )
    destination = RuleValuesColumn(
        RuleFieldChoices.FIELD_DESTINATION,
        verbose_name=_('Destination'),
    )
    service = RuleValuesColumn(
        RuleFieldChoices.FIELD_SERVICE,
        verbose_name=_('Service'),
    )
    in_interface = RuleValuesColumn(
        RuleFieldChoices.FIELD_IN_INTERFACE,
        verbose_name=_('Incoming interface'),
    )
    out_interface = RuleValuesColumn(
        RuleFieldChoices.FIELD_OUT_INTERFACE,
        verbose_name=_('Outgoing interface'),
    )
    log = columns.BooleanColumn(
        verbose_name=_('Log'),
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
    flags = FlagsColumn(
        verbose_name=_('Flags'),
    )
    tags = columns.TagColumn(
        url_name='plugins:netbox_firewall_manager:firewallrule_list',
    )

    class Meta(PrimaryModelTable.Meta):
        model = FirewallRule
        fields = (
            'pk',
            'id',
            'policy',
            'position',
            'name',
            'enabled',
            'direction',
            'action',
            'source',
            'destination',
            'service',
            'in_interface',
            'out_interface',
            'log',
            'ipv4',
            'ipv6',
            'compliant_ufw',
            'compliant_nftables',
            'flags',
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
            'policy',
            'position',
            'name',
            'enabled',
            'direction',
            'action',
            'source',
            'destination',
            'service',
            'flags',
        )

    def render_name(self, record):
        return record.name or f'#{record.position}'


class FirewallPolicyAssignmentTable(NetBoxTable):
    policy = tables.Column(
        verbose_name=_('Policy'),
        linkify=True,
    )
    target = tables.Column(
        verbose_name=_('Target'),
        linkify=True,
    )
    target_group = tables.Column(
        verbose_name=_('Target group'),
        linkify=True,
    )
    weight = tables.Column(
        verbose_name=_('Weight'),
    )
    tags = columns.TagColumn(
        url_name='plugins:netbox_firewall_manager:firewallpolicyassignment_list',
    )
    actions = columns.ActionsColumn(
        actions=('edit', 'delete'),
    )

    class Meta(NetBoxTable.Meta):
        model = FirewallPolicyAssignment
        fields = ('pk', 'id', 'policy', 'target', 'target_group', 'weight', 'tags', 'created', 'last_updated', 'actions')
        default_columns = ('pk', 'policy', 'target', 'target_group', 'weight', 'actions')


#
# NAT
#


class NatPolicyTable(PrimaryModelTable):
    name = tables.Column(
        verbose_name=_('Name'),
        linkify=True,
    )
    role = columns.ColoredLabelColumn(
        verbose_name=_('Role'),
    )
    rule_count = columns.LinkedCountColumn(
        viewname='plugins:netbox_firewall_manager:natrule_list',
        url_params={'policy_id': 'pk'},
        verbose_name=_('Rules'),
    )
    assignment_count = columns.LinkedCountColumn(
        viewname='plugins:netbox_firewall_manager:natpolicyassignment_list',
        url_params={'policy_id': 'pk'},
        verbose_name=_('Assignments'),
    )
    compliant_nftables = columns.BooleanColumn(
        verbose_name=_('nftables'),
    )
    pending = PendingColumn(
        verbose_name=_('Waits'),
    )
    flags = FlagsColumn(
        verbose_name=_('Flags'),
    )
    content_hash = tables.Column(
        verbose_name=_('Content hash'),
    )
    revision_hash = tables.Column(
        verbose_name=_('Revision hash'),
    )
    recalculated = columns.DateTimeColumn(
        verbose_name=_('Recalculated'),
        timespec='minutes',
    )
    tags = columns.TagColumn(
        url_name='plugins:netbox_firewall_manager:natpolicy_list',
    )

    class Meta(PrimaryModelTable.Meta):
        model = NatPolicy
        fields = (
            'pk',
            'id',
            'name',
            'role',
            'rule_count',
            'assignment_count',
            'compliant_nftables',
            'pending',
            'flags',
            'content_hash',
            'revision_hash',
            'recalculated',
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
            'role',
            'rule_count',
            'assignment_count',
            'compliant_nftables',
            'pending',
            'description',
        )


class TranslationColumn(tables.Column):
    """
    The translation of a NAT rule, as nftables writes it.
    """

    def __init__(self, *args, **kwargs):
        kwargs.setdefault('orderable', False)
        kwargs.setdefault('empty_values', ())
        kwargs.setdefault('accessor', 'pk')
        super().__init__(*args, **kwargs)

    def render(self, record):
        translated = record.translated
        if translated is None:
            return record.get_translation_display()
        return format_html(
            '<a href="{}">{}</a>', translated.get_absolute_url(), record.get_translation_display()
        )


class NatRuleTable(PrimaryModelTable):
    policy = tables.Column(
        verbose_name=_('NAT policy'),
        linkify=True,
    )
    position = tables.Column(
        verbose_name=_('Position'),
    )
    name = tables.Column(
        verbose_name=_('Name'),
        linkify=True,
        empty_values=(),
    )
    enabled = columns.BooleanColumn(
        verbose_name=_('Enabled'),
    )
    type = columns.ChoiceFieldColumn(
        verbose_name=_('Type'),
    )
    source = RuleValuesColumn(
        RuleFieldChoices.FIELD_SOURCE,
        verbose_name=_('Source'),
    )
    destination = RuleValuesColumn(
        RuleFieldChoices.FIELD_DESTINATION,
        verbose_name=_('Destination'),
    )
    service = RuleValuesColumn(
        RuleFieldChoices.FIELD_SERVICE,
        verbose_name=_('Service'),
    )
    in_interface = RuleValuesColumn(
        RuleFieldChoices.FIELD_IN_INTERFACE,
        verbose_name=_('Incoming interface'),
    )
    out_interface = RuleValuesColumn(
        RuleFieldChoices.FIELD_OUT_INTERFACE,
        verbose_name=_('Outgoing interface'),
    )
    translation = TranslationColumn(
        verbose_name=_('Translation'),
    )
    allow_forward = columns.BooleanColumn(
        verbose_name=_('Allow forwarding'),
    )
    log = columns.BooleanColumn(
        verbose_name=_('Log'),
    )
    ipv4 = columns.BooleanColumn(
        verbose_name=_('IPv4'),
    )
    ipv6 = columns.BooleanColumn(
        verbose_name=_('IPv6'),
    )
    compliant_nftables = columns.BooleanColumn(
        verbose_name=_('nftables'),
    )
    flags = FlagsColumn(
        verbose_name=_('Flags'),
    )
    tags = columns.TagColumn(
        url_name='plugins:netbox_firewall_manager:natrule_list',
    )

    class Meta(PrimaryModelTable.Meta):
        model = NatRule
        fields = (
            'pk',
            'id',
            'policy',
            'position',
            'name',
            'enabled',
            'type',
            'source',
            'destination',
            'service',
            'in_interface',
            'out_interface',
            'translation',
            'allow_forward',
            'log',
            'ipv4',
            'ipv6',
            'compliant_nftables',
            'flags',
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
            'policy',
            'position',
            'name',
            'enabled',
            'type',
            'source',
            'destination',
            'service',
            'translation',
            'flags',
        )

    def render_name(self, record):
        return record.name or f'#{record.position}'


class NatPolicyAssignmentTable(FirewallPolicyAssignmentTable):
    policy = tables.Column(
        verbose_name=_('NAT policy'),
        linkify=True,
    )
    tags = columns.TagColumn(
        url_name='plugins:netbox_firewall_manager:natpolicyassignment_list',
    )

    class Meta(FirewallPolicyAssignmentTable.Meta):
        model = NatPolicyAssignment
