from django.urls import reverse
from django.utils.translation import gettext_lazy as _
from django.utils.translation import ngettext

from netbox.ui import attrs, panels
from netbox.ui.actions import AddObject, LinkAction

from ..choices import (
    GroupTypeChoices,
    NatTypeChoices,
    ObjectTypeChoices,
    RuleFlagChoices,
    TechnologyChoices,
)
from ..compliance import compliance_rows, policy_compliance_rows
from ..models import (
    FirewallGroup,
    FirewallObject,
    FirewallPolicyAssignment,
    FirewallRule,
    NatPolicyAssignment,
    NatRule,
    get_access_method,
)

__all__ = (
    'AccessMethodPanel',
    'AccessMethodTargetsPanel',
    'CompliancePanel',
    'FirewallGroupPanel',
    'FirewallObjectPanel',
    'FirewallPolicyPanel',
    'FirewallRolePanel',
    'FirewallRulePanel',
    'GroupMembersPanel',
    'GroupSummaryPanel',
    'NatPolicyAssignmentsPanel',
    'NatPolicyRulesPanel',
    'NatRulePanel',
    'PolicyAssignmentsPanel',
    'PolicyCompliancePanel',
    'PolicyRulesPanel',
    'PolicyWarningsPanel',
    'RuleValuesPanel',
    'TargetAccessPanel',
    'TargetNatPoliciesPanel',
    'TargetPoliciesPanel',
    'UsagePanel',
    'object_usage',
)


# Background of notice rows by level
NOTICE_CSS = {
    'info': 'bg-azure-lt',
    'warning': 'bg-orange-lt',
    'danger': 'bg-red-lt',
}


class FirewallRolePanel(panels.OrganizationalObjectPanel):
    color = attrs.ColorAttr('color')


class TypedAttributesPanel(panels.ObjectAttributesPanel):
    """
    An attributes panel that shows the common attributes and those of the
    type of the object, followed by notices: rows that appear only when a
    condition is met (highlighted, with a tooltip).
    """

    template_name = 'netbox_firewall_manager/panels/attributes.html'
    common_attrs = ()
    attrs_by_type = {}

    def get_attr_names(self, obj, context):
        return (*self.common_attrs, *self.attrs_by_type.get(obj.type, ()))

    def get_notices(self, obj, context):
        return []

    def get_context(self, context):
        # ObjectAttributesPanel.get_context() selects the attributes once for
        # all objects; select them per object type here instead
        ctx = panels.ObjectPanel.get_context(self, context)
        obj = ctx['object']
        names = self.get_attr_names(obj, context)
        render_context = {
            'perms': ctx['perms'],
            'preferences': context.get('preferences', {}),
        }
        ctx['attrs'] = [
            {
                'label': self._attrs[name].label or self._name_to_label(name),
                'value': self._attrs[name].render(obj, {**render_context, 'name': name}),
            }
            for name in names
            if name in self._attrs
        ]
        ctx['notices'] = [
            {**notice, 'css': NOTICE_CSS.get(notice['level'], NOTICE_CSS['info'])}
            for notice in self.get_notices(obj, context)
        ]
        return ctx


def _not_used_notice(text):
    return {
        'level': 'info',
        'icon': 'mdi-information-outline',
        'label': _('Not used'),
        'text': _('Not used anywhere'),
        'tooltip': text,
    }


class FirewallObjectPanel(TypedAttributesPanel):
    name = attrs.TextAttr('name', label=_('Name'))
    description = attrs.TextAttr('description', label=_('Description'))
    role = attrs.RelatedObjectAttr('role', linkify=True, colored=True, label=_('Role'))
    type = attrs.ChoiceAttr('type', label=_('Type'))
    # Address
    address_type = attrs.ChoiceAttr('address_type', label=_('Address type'))
    address = attrs.TextAttr('address_display', label=_('Address'), style='font-monospace', copy_button=True)
    # Service
    service_type = attrs.ChoiceAttr('service_type', label=_('Service type'))
    service = attrs.TextAttr('service_display', label=_('Service'), style='font-monospace')
    # Target
    technology = attrs.ChoiceAttr('technology', label=_('Firewall'))
    management_address = attrs.TextAttr(
        'management_address', label=_('Management address'), style='font-monospace', copy_button=True
    )
    management_port = attrs.NumericAttr('management_port', label=_('Management port'))
    device = attrs.RelatedObjectAttr('device', linkify=True, label=_('Device'))
    virtual_machine = attrs.RelatedObjectAttr('virtual_machine', linkify=True, label=_('Virtual machine'))
    ip_address = attrs.RelatedObjectAttr('ip_address', linkify=True, label=_('IP address'))
    address_object = attrs.RelatedObjectAttr('address_object', linkify=True, label=_('Address object'))
    # Interface
    interface_name = attrs.TextAttr(
        'interface_name', label=_('Interface name'), style='font-monospace', copy_button=True
    )

    common_attrs = ('name', 'description', 'role', 'type')
    attrs_by_type = {
        ObjectTypeChoices.TYPE_ADDRESS: ('address_type', 'address'),
        ObjectTypeChoices.TYPE_SERVICE: ('service_type', 'service'),
        ObjectTypeChoices.TYPE_TARGET: (
            'technology',
            'management_address',
            'management_port',
            'device',
            'virtual_machine',
            'ip_address',
            'address_object',
        ),
        ObjectTypeChoices.TYPE_INTERFACE: ('interface_name',),
    }

    def get_notices(self, obj, context):
        notices = []
        if obj.type == ObjectTypeChoices.TYPE_SERVICE and obj.is_multi_entry_service:
            count = len(obj.service_entries)
            notices.append({
                'level': 'info',
                'icon': 'mdi-call-split',
                'label': _('Expanded'),
                'text': _('{count} entries').format(count=count),
                'tooltip': _(
                    'This service holds {count} protocol/port entries. On firewalls that accept one '
                    'protocol and one port or port range per rule (UFW), it is installed as {count} rules.'
                ).format(count=count),
            })
        if not context.get('is_used', True):
            notices.append(_not_used_notice(_(
                'This object is not a member of any group, no target uses it as its address, no rule or NAT '
                'rule uses it and no policy or NAT policy is assigned to it.'
            )))
        return notices


class NoDuplicatesAttr(attrs.TextAttr):
    """
    The Duplicates row of a group without duplicates. A group with duplicates
    shows them in a highlighted notice row instead.
    """

    def get_value(self, obj):
        return _('None')


class FirewallGroupPanel(TypedAttributesPanel):
    name = attrs.TextAttr('name', label=_('Name'))
    description = attrs.TextAttr('description', label=_('Description'))
    role = attrs.RelatedObjectAttr('role', linkify=True, colored=True, label=_('Role'))
    type = attrs.ChoiceAttr('type', label=_('Type'))
    ipv4 = attrs.BooleanAttr('ipv4', label=_('IPv4'))
    ipv6 = attrs.BooleanAttr('ipv6', label=_('IPv6'))
    content_hash = attrs.TextAttr('content_hash', label=_('Content hash'), style='font-monospace text-break')
    no_duplicates = NoDuplicatesAttr('has_duplicates', label=_('Duplicates'))

    common_attrs = ('name', 'description', 'role', 'type')
    attrs_by_type = {
        GroupTypeChoices.TYPE_ADDRESS: ('ipv4', 'ipv6', 'content_hash'),
        GroupTypeChoices.TYPE_SERVICE: ('content_hash',),
        GroupTypeChoices.TYPE_TARGET: ('content_hash',),
        GroupTypeChoices.TYPE_INTERFACE: ('content_hash',),
    }

    def get_attr_names(self, obj, context):
        # The Duplicates row is always there: "None" here, or the notice row
        names = super().get_attr_names(obj, context)
        return names if obj.has_duplicates else (*names, 'no_duplicates')

    def get_notices(self, obj, context):
        notices = []
        if obj.has_duplicates:
            resolution = context.get('resolution')
            duplicates = resolution.duplicates if resolution else {}
            listed = ', '.join(
                f'{value} (×{count})' for value, count in list(duplicates.items())[:20]
            )
            if len(duplicates) > 20:
                listed += ', …'
            notices.append({
                'level': 'warning',
                'icon': 'mdi-content-duplicate',
                'label': _('Duplicates'),
                'text': ngettext(
                    '{count} value included more than once',
                    '{count} values included more than once',
                    len(duplicates),
                ).format(count=len(duplicates)),
                'tooltip': _(
                    'Members of this group (including nested groups) resolve to the same value more '
                    'than once: {values}'
                ).format(values=listed),
            })
        pending = context.get('pending_policies', 0)
        if pending:
            notices.append({
                'level': 'warning',
                'icon': 'mdi-timer-sand',
                'label': _('Policies'),
                'text': ngettext(
                    '{count} policy waits for recalculation',
                    '{count} policies wait for recalculation',
                    pending,
                ).format(count=pending),
                'tooltip': _(
                    'Policies that use this group (in their rules or assignments, also through other groups) and '
                    'changed since their last recalculation. Click to list them.'
                ),
                'url': context.get('pending_policies_url'),
            })
        pending_nat = context.get('pending_nat_policies', 0)
        if pending_nat:
            notices.append({
                'level': 'warning',
                'icon': 'mdi-timer-sand',
                'label': _('NAT policies'),
                'text': ngettext(
                    '{count} NAT policy waits for recalculation',
                    '{count} NAT policies wait for recalculation',
                    pending_nat,
                ).format(count=pending_nat),
                'tooltip': _(
                    'NAT policies that use this group (in their rules or assignments, also through other groups) '
                    'and changed since their last recalculation. Click to list them.'
                ),
                'url': context.get('pending_nat_policies_url'),
            })
        if not context.get('is_used', True):
            notices.append(_not_used_notice(_(
                'This group is not a member of any other group, no rule or NAT rule uses it and no policy or NAT '
                'policy is assigned to it.'
            )))
        return notices


class CompliancePanel(panels.ObjectPanel):
    """
    Compliance of a group with each firewall technology, with the criteria
    as tooltips.
    """

    template_name = 'netbox_firewall_manager/panels/compliance.html'
    title = _('Compliance')

    def get_context(self, context):
        ctx = super().get_context(context)
        ctx['title'] = self.title
        ctx['rows'] = compliance_rows(ctx['object'])
        return ctx


class GroupSummaryPanel(panels.ObjectPanel):
    """
    Number of direct members of each kind and the number of values they
    resolve to.
    """

    template_name = 'netbox_firewall_manager/panels/summary.html'
    title = _('Summary')

    def get_context(self, context):
        ctx = super().get_context(context)
        ctx['title'] = self.title
        resolution = context.get('resolution')
        ctx['rows'] = resolution.summary if resolution else []
        ctx['value_label'] = {
            GroupTypeChoices.TYPE_ADDRESS: _('addresses'),
            GroupTypeChoices.TYPE_SERVICE: _('services'),
            GroupTypeChoices.TYPE_TARGET: _('targets'),
            GroupTypeChoices.TYPE_INTERFACE: _('interfaces'),
        }.get(ctx['object'].type, _('values'))
        return ctx


class GroupMembersPanel(panels.ObjectPanel):
    """
    The direct members of a group with the values they pass on.
    """

    template_name = 'netbox_firewall_manager/panels/members.html'
    title = _('Members')

    def get_context(self, context):
        ctx = super().get_context(context)
        ctx['title'] = self.title
        resolution = context.get('resolution')
        ctx['members'] = resolution.members if resolution else []
        # All columns can be sorted; the quick search looks in name, value and description
        ctx['member_headers'] = (
            _('Type'),
            _('Name'),
            _('IP / subnet / value'),
            _('Description'),
            _('Excluded'),
        )
        return ctx


class UsagePanel(panels.ObjectPanel):
    """
    Where an object or group is used: groups that hold it as a member, and
    (for address objects) targets that use it as their address.
    """

    template_name = 'netbox_firewall_manager/panels/usage.html'
    title = _('Used in')

    def get_context(self, context):
        ctx = super().get_context(context)
        ctx['title'] = self.title
        ctx['usage_groups'] = context.get('usage_groups') or []
        ctx['usage_targets'] = context.get('usage_targets') or []
        ctx['usage_rules'] = context.get('usage_rules') or []
        ctx['usage_assignments'] = context.get('usage_assignments') or []
        ctx['usage_nat_rules'] = context.get('usage_nat_rules') or []
        ctx['usage_nat_translations'] = context.get('usage_nat_translations') or []
        ctx['usage_nat_assignments'] = context.get('usage_nat_assignments') or []
        ctx['is_listed'] = any(ctx[name] for name in USAGE_LISTS)
        return ctx


# The lists of UsagePanel
USAGE_LISTS = (
    'usage_groups',
    'usage_targets',
    'usage_rules',
    'usage_assignments',
    'usage_nat_rules',
    'usage_nat_translations',
    'usage_nat_assignments',
)


def _usage_querysets(obj):
    """
    {usage list: queryset} of what uses an object or group.
    """
    if isinstance(obj, FirewallObject):
        return {
            'usage_groups': FirewallGroup.objects.filter(members__member_object=obj),
            'usage_targets': FirewallObject.objects.filter(address_object=obj),
            'usage_rules': FirewallRule.objects.filter(values__member_object=obj),
            'usage_assignments': FirewallPolicyAssignment.objects.filter(target=obj),
            'usage_nat_rules': NatRule.objects.filter(values__member_object=obj),
            'usage_nat_translations': NatRule.objects.filter(translated_address=obj),
            'usage_nat_assignments': NatPolicyAssignment.objects.filter(target=obj),
        }
    return {
        'usage_groups': FirewallGroup.objects.filter(members__member_group=obj),
        'usage_targets': FirewallObject.objects.none(),
        'usage_rules': FirewallRule.objects.filter(values__member_group=obj),
        'usage_assignments': FirewallPolicyAssignment.objects.filter(target_group=obj),
        'usage_nat_rules': NatRule.objects.filter(values__member_group=obj),
        'usage_nat_translations': NatRule.objects.none(),
        'usage_nat_assignments': NatPolicyAssignment.objects.filter(target_group=obj),
    }


def object_usage(request, obj):
    """
    Context for UsagePanel and the "not used" notices: the groups that hold
    the object or group, the targets that use it as their address, the rules
    and NAT rules that use it (as a value, or as the translated address) and
    the assignments of policies and NAT policies to it. The lists contain
    only what the user may view; is_used considers all of them.
    """
    querysets = _usage_querysets(obj)
    context = {'is_used': any(queryset.exists() for queryset in querysets.values())}
    for name, queryset in querysets.items():
        queryset = queryset.restrict(request.user, 'view')
        if name in ('usage_rules', 'usage_nat_rules', 'usage_nat_translations'):
            queryset = queryset.select_related('policy').distinct()
        elif name in ('usage_assignments', 'usage_nat_assignments'):
            queryset = queryset.select_related('policy').order_by('policy__name')
        elif name == 'usage_groups':
            queryset = queryset.distinct()
        context[name] = list(queryset)
    return context


#
# Access methods
#


class AccessMethodPanel(TypedAttributesPanel):
    """
    The attributes of an access method. Users other than the owner (only
    superusers can open the page) see that the access method exists, not
    its details.
    """

    name = attrs.TextAttr('name', label=_('Name'))
    type = attrs.ChoiceAttr('type', label=_('Type'))
    user = attrs.TextAttr('user', label=_('User'))
    description = attrs.TextAttr('description', label=_('Description'))
    secret = attrs.TextAttr('secret_status', label=_('Secret'))
    created = attrs.DateTimeAttr('created', label=_('Created'), spec='minutes')
    last_updated = attrs.DateTimeAttr('last_updated', label=_('Last updated'), spec='minutes')
    # Owner only
    username = attrs.TextAttr('username', label=_('Username'), style='font-monospace', copy_button=True)
    privilege_escalation = attrs.ChoiceAttr('privilege_escalation', label=_('Privilege escalation'))
    key = attrs.TextAttr('key_display', label=_('Key'))
    fingerprint = attrs.TextAttr('fingerprint', label=_('Fingerprint'), style='font-monospace', copy_button=True)
    public_key = attrs.TextAttr(
        'public_key', label=_('Public key'), style='font-monospace text-break', copy_button=True
    )
    has_passphrase = attrs.BooleanAttr('has_passphrase', label=_('Passphrase'))
    is_default = attrs.BooleanAttr('is_default', label=_('Default'))

    def get_attr_names(self, obj, context):
        if not obj.is_owned_by(context['request'].user):
            return ('name', 'type', 'user', 'secret', 'created', 'last_updated')
        if obj.is_ssh_key:
            return (
                'name', 'type', 'description', 'username', 'privilege_escalation', 'key', 'fingerprint',
                'public_key', 'has_passphrase', 'is_default', 'secret', 'created', 'last_updated',
            )
        return ('name', 'type', 'description', 'username', 'secret', 'created', 'last_updated')

    def get_notices(self, obj, context):
        if not obj.is_owned_by(context['request'].user):
            return [{
                'level': 'info',
                'icon': 'mdi-lock',
                'label': _('Private'),
                'text': _('Details are visible to the owner only'),
                'tooltip': _(
                    'Access methods are personal. Administrators see that an access method exists, but cannot '
                    'see, change or delete it.'
                ),
            }]
        notices = []
        if obj.is_ssh_key and not obj.has_passphrase:
            notices.append({
                'level': 'warning',
                'icon': 'mdi-lock-open-alert',
                'label': _('No passphrase'),
                'text': _('The key is not protected by a passphrase'),
                'tooltip': _('Add a passphrase with ssh-keygen -p -f <key file> and upload the key again.'),
            })
        if obj.is_ssh_key and not obj.public_key:
            notices.append({
                'level': 'info',
                'icon': 'mdi-key-alert',
                'label': _('Public key'),
                'text': _('Unknown for this key format'),
                'tooltip': _(
                    'The key is in an encrypted PEM format, which does not show the public key without the '
                    'passphrase. Convert it to the OpenSSH format with ssh-keygen -p -f <key file> and upload '
                    'it again to see its public key and fingerprint.'
                ),
            })
        return notices


class AccessMethodTargetsPanel(panels.ObjectPanel):
    """
    The targets for which the owner selected this access method.
    """

    template_name = 'netbox_firewall_manager/panels/access_targets.html'
    title = _('Targets')

    def get_context(self, context):
        ctx = super().get_context(context)
        ctx['title'] = self.title
        ctx['access_targets'] = context.get('access_targets') or []
        return ctx

    def should_render(self, context):
        obj = context['object']
        return obj.is_ssh_key and obj.is_owned_by(context['request'].user)


class ObjectLinkAction(LinkAction):
    """
    A panel button that links to a view of the object of the page.
    """

    def get_url(self, context):
        return reverse(self.view_name, kwargs={'pk': context['object'].pk})


class TargetAccessPanel(panels.ObjectPanel):
    """
    On the page of a target: the access method the current user uses for
    it, with a button to change it.
    """

    template_name = 'netbox_firewall_manager/panels/target_access.html'
    title = _('My access method')
    actions = (
        ObjectLinkAction(
            'plugins:netbox_firewall_manager:firewallobject_access',
            label=_('Change'),
            button_icon='pencil',
        ),
    )

    def get_context(self, context):
        ctx = super().get_context(context)
        ctx['title'] = self.title
        obj = ctx['object']
        user = getattr(ctx.get('request'), 'user', None)
        if obj is not None and obj.type == ObjectTypeChoices.TYPE_TARGET:
            ctx['access_method'], ctx['access_selected'] = get_access_method(user, obj)
        return ctx

    def should_render(self, context):
        request = context.get('request')
        obj = context.get('object')
        return (
            obj is not None
            and obj.type == ObjectTypeChoices.TYPE_TARGET
            and request is not None
            and request.user.is_authenticated
        )


#
# Policies and rules
#


class FirewallPolicyPanel(TypedAttributesPanel):
    name = attrs.TextAttr('name', label=_('Name'))
    description = attrs.TextAttr('description', label=_('Description'))
    role = attrs.RelatedObjectAttr('role', linkify=True, colored=True, label=_('Role'))
    technologies = attrs.TextAttr('get_technologies_display', label=_('Firewalls'))
    content_hash = attrs.TextAttr('content_hash', label=_('Content hash'), style='font-monospace text-break')
    revision_hash = attrs.TextAttr('revision_hash', label=_('Revision hash'), style='font-monospace text-break')
    recalculated = attrs.DateTimeAttr('recalculated', label=_('Recalculated'), spec='minutes')

    def get_attr_names(self, obj, context):
        return ('name', 'description', 'role', 'technologies', 'content_hash', 'revision_hash', 'recalculated')

    def get_notices(self, obj, context):
        notices = []
        if obj.pending:
            notices.append({
                'level': 'warning',
                'icon': 'mdi-timer-sand',
                'label': _('Recalculation'),
                'text': _('Waits for recalculation'),
                'tooltip': _(
                    'The rules, or the groups, objects or interfaces they use, changed since the last '
                    'recalculation: the content hash differs from the revision hash. Click "Recalculate now".'
                ),
            })
        if not obj.compliant:
            notices.append({
                'level': 'danger',
                'icon': 'mdi-close-octagon',
                'label': _('Compliance'),
                'text': _('Not compliant with all its firewalls'),
                'tooltip': _(
                    'Enabled rules use what a firewall of the policy cannot express (see Compliance). The rules '
                    'are marked red; they are not installed.'
                ),
            })
        if not context.get('is_assigned', True):
            notices.append({
                'level': 'info',
                'icon': 'mdi-information-outline',
                'label': _('Not assigned'),
                'text': _('Not installed anywhere'),
                'tooltip': _('The policy is not assigned to any target or target group.'),
            })
        return notices


class PolicyCompliancePanel(panels.ObjectPanel):
    """
    Compliance of a policy or rule with each firewall technology, with the
    criteria as tooltips. The firewalls of the policy are marked.
    """

    template_name = 'netbox_firewall_manager/panels/policy_compliance.html'
    title = _('Compliance')

    def get_context(self, context):
        ctx = super().get_context(context)
        ctx['title'] = self.title
        ctx['rows'] = policy_compliance_rows(ctx['object'])
        return ctx


class PolicyAssignmentsPanel(panels.ObjectPanel):
    """
    The targets and target groups a policy is assigned to, and the targets
    it is installed on.
    """

    template_name = 'netbox_firewall_manager/panels/policy_assignments.html'
    title = _('Assignments')
    actions = (
        AddObject(
            'netbox_firewall_manager.firewallpolicyassignment',
            url_params={'policy': lambda context: context['object'].pk},
            label=_('Assign'),
        ),
    )

    def get_context(self, context):
        ctx = super().get_context(context)
        ctx['title'] = self.title
        ctx['assignments'] = context.get('assignments') or []
        ctx['policy_targets'] = context.get('policy_targets') or []
        policy = ctx['object']
        meta = policy.assignments.model._meta
        user = getattr(ctx['request'], 'user', None)
        ctx['assignment_view'] = f'plugins:{meta.app_label}:{meta.model_name}'
        ctx['can_change_assignment'] = bool(user and user.has_perm(f'{meta.app_label}.change_{meta.model_name}'))
        ctx['can_delete_assignment'] = bool(user and user.has_perm(f'{meta.app_label}.delete_{meta.model_name}'))
        ctx['is_nat'] = getattr(policy, 'is_nat', False)
        return ctx


class NatPolicyAssignmentsPanel(PolicyAssignmentsPanel):
    actions = (
        AddObject(
            'netbox_firewall_manager.natpolicyassignment',
            url_params={'policy': lambda context: context['object'].pk},
            label=_('Assign'),
        ),
    )


class PolicyRulesPanel(panels.ObjectPanel):
    """
    The rules of a policy in order. Rules that are not installed (anywhere
    or on some targets) are highlighted, with the reasons as tooltips.
    """

    template_name = 'netbox_firewall_manager/panels/policy_rules.html'
    title = _('Rules')
    actions = (
        AddObject(
            'netbox_firewall_manager.firewallrule',
            url_params={'policy': lambda context: context['object'].pk},
            label=_('Add rule'),
        ),
    )

    def get_context(self, context):
        ctx = super().get_context(context)
        ctx['title'] = self.title
        ctx['rule_rows'] = context.get('rule_rows') or []
        return ctx


class NatPolicyRulesPanel(PolicyRulesPanel):
    """
    The NAT rules of a NAT policy in order, highlighted as the rules of a
    filter policy.
    """

    template_name = 'netbox_firewall_manager/panels/nat_policy_rules.html'
    actions = (
        AddObject(
            'netbox_firewall_manager.natrule',
            url_params={'policy': lambda context: context['object'].pk},
            label=_('Add rule'),
        ),
    )


class PolicyWarningsPanel(panels.ObjectPanel):
    """
    Warnings about rules on targets: NetBox interfaces of other devices,
    which are skipped. Each user can hide a warning for themselves.
    """

    template_name = 'netbox_firewall_manager/panels/policy_warnings.html'
    title = _('Warnings')

    def get_context(self, context):
        ctx = super().get_context(context)
        ctx['title'] = self.title
        ctx['warnings'] = context.get('warnings') or []
        ctx['hidden_warnings'] = context.get('hidden_warnings') or []
        ctx['skipped_targets'] = context.get('skipped_targets') or []
        policy = ctx['object']
        meta = policy.rules.model._meta
        ctx['rule_view'] = f'plugins:{meta.app_label}:{meta.model_name}'
        ctx['is_nat'] = getattr(policy, 'is_nat', False)
        return ctx

    def should_render(self, context):
        return bool(context.get('warnings') or context.get('hidden_warnings') or context.get('skipped_targets'))


class FlagsAttr(attrs.ObjectAttribute):
    """
    The flags of a rule as colored badges.
    """

    template_name = 'netbox_firewall_manager/attrs/flags.html'

    def get_value(self, obj):
        labels = dict(RuleFlagChoices)
        flags = [
            {'label': labels.get(flag, flag), 'color': RuleFlagChoices.colors.get(flag, 'gray')}
            for flag in obj.flags or ()
        ]
        return flags or None


class FirewallRulePanel(TypedAttributesPanel):
    policy = attrs.RelatedObjectAttr('policy', linkify=True, label=_('Policy'))
    position = attrs.NumericAttr('position', label=_('Position'))
    name = attrs.TextAttr('name', label=_('Name'))
    description = attrs.TextAttr('description', label=_('Description'))
    enabled = attrs.BooleanAttr('enabled', label=_('Enabled'))
    direction = attrs.ChoiceAttr('direction', label=_('Direction'))
    action = attrs.ChoiceAttr('action', label=_('Action'))
    log = attrs.BooleanAttr('log', label=_('Log'))
    ipv4 = attrs.BooleanAttr('ipv4', label=_('IPv4'))
    ipv6 = attrs.BooleanAttr('ipv6', label=_('IPv6'))
    flags = FlagsAttr('flags', label=_('Flags'))

    def get_attr_names(self, obj, context):
        return (
            'policy', 'position', 'name', 'description', 'enabled', 'direction', 'action', 'log', 'ipv4', 'ipv6',
            'flags',
        )

    def get_notices(self, obj, context):
        notices = []
        row = context.get('rule_row')
        if row is None:
            return notices
        for problem in row.problems:
            notices.append({
                'level': 'danger',
                'icon': 'mdi-close-octagon',
                'label': _('Not installed'),
                'text': problem,
                'tooltip': problem,
            })
        for warning in row.visible_warnings:
            notices.append({
                'level': 'danger' if warning.ignored else 'warning',
                'icon': 'mdi-alert',
                'label': _('Target'),
                'text': warning.text,
                'tooltip': _(
                    'A NetBox interface applies only on the target of its device or virtual machine. The policy '
                    'page can hide this warning for you.'
                ),
            })
        return notices


class TranslationAttr(attrs.ObjectAttribute):
    """
    The translation of a NAT rule, linked to the translated address.
    """

    template_name = 'netbox_firewall_manager/attrs/translation.html'

    def get_value(self, obj):
        return {'text': obj.get_translation_display(), 'object': obj.translated}


class IPVersionAttr(attrs.TextAttr):
    """
    The IP versions of a rule: IPv4, IPv6 or both.
    """

    def get_value(self, obj):
        return ', '.join(label for label, enabled in (('IPv4', obj.ipv4), ('IPv6', obj.ipv6)) if enabled)


class NatRulePanel(FirewallRulePanel):
    policy = attrs.RelatedObjectAttr('policy', linkify=True, label=_('NAT policy'))
    type = attrs.ChoiceAttr('type', label=_('Type'))
    translation = TranslationAttr('translated_address', label=_('Translation'))
    translated_port = attrs.NumericAttr('translated_port', label=_('Translated port'))
    allow_forward = attrs.BooleanAttr('allow_forward', label=_('Allow forwarding'))
    ip_version = IPVersionAttr('ipv4', label=_('IP version'))

    def get_attr_names(self, obj, context):
        names = ['policy', 'position', 'name', 'description', 'enabled', 'type', 'translation']
        if obj.type == NatTypeChoices.TYPE_DNAT:
            names.append('allow_forward')
        return (*names, 'log', 'ip_version', 'flags')


class RuleValuesPanel(panels.ObjectPanel):
    """
    The fields of a rule with their values and what they resolve to.
    """

    template_name = 'netbox_firewall_manager/panels/rule_values.html'
    title = _('Values')

    def get_context(self, context):
        ctx = super().get_context(context)
        ctx['title'] = self.title
        row = context.get('rule_row')
        ctx['fields'] = row.result.fields.values() if row else []
        return ctx


class TargetPoliciesPanel(panels.ObjectPanel):
    """
    On the page of a target: the policies installed on it, in order.
    """

    template_name = 'netbox_firewall_manager/panels/target_policies.html'
    title = _('Policies')
    actions = (
        AddObject(
            'netbox_firewall_manager.firewallpolicyassignment',
            url_params={'target': lambda context: context['object'].pk},
            label=_('Assign'),
        ),
    )

    def get_context(self, context):
        ctx = super().get_context(context)
        ctx['title'] = self.title
        ctx['policy_stack'] = context.get('policy_stack') or []
        return ctx

    def should_render(self, context):
        obj = context.get('object')
        return obj is not None and obj.type == ObjectTypeChoices.TYPE_TARGET


class TargetNatPoliciesPanel(TargetPoliciesPanel):
    """
    On the page of a target: the NAT policies installed on it, in order.
    Shown for nftables targets, and for others that get NAT policies (which
    are skipped).
    """

    title = _('NAT policies')
    actions = (
        AddObject(
            'netbox_firewall_manager.natpolicyassignment',
            url_params={'target': lambda context: context['object'].pk},
            label=_('Assign'),
        ),
    )

    def get_context(self, context):
        ctx = super().get_context(context)
        ctx['policy_stack'] = context.get('nat_policy_stack') or []
        ctx['is_nat'] = True
        return ctx

    def should_render(self, context):
        obj = context.get('object')
        return super().should_render(context) and (
            obj.technology == TechnologyChoices.TECHNOLOGY_NFTABLES or bool(context['policy_stack'])
        )
