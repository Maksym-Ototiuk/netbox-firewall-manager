from django.urls import reverse
from django.utils.translation import gettext_lazy as _

from netbox.ui import attrs, panels
from netbox.ui.actions import LinkAction

from ..choices import GroupTypeChoices, InterfaceTypeChoices, ObjectTypeChoices
from ..compliance import compliance_rows
from ..models import FirewallGroup, FirewallObject, get_access_method

__all__ = (
    'AccessMethodPanel',
    'AccessMethodTargetsPanel',
    'CompliancePanel',
    'FirewallGroupPanel',
    'FirewallObjectPanel',
    'FirewallRolePanel',
    'GroupMembersPanel',
    'GroupSummaryPanel',
    'TargetAccessPanel',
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
    interface_type = attrs.ChoiceAttr('interface_type', label=_('Interface type'))
    interface_name = attrs.TextAttr(
        'interface_name', label=_('Interface name'), style='font-monospace', copy_button=True
    )
    interface_device = attrs.RelatedObjectAttr('interface.device', linkify=True, label=_('Device'))
    interface = attrs.RelatedObjectAttr('interface', linkify=True, label=_('Interface'))
    vm_interface_machine = attrs.RelatedObjectAttr(
        'vm_interface.virtual_machine', linkify=True, label=_('Virtual machine')
    )
    vm_interface = attrs.RelatedObjectAttr('vm_interface', linkify=True, label=_('VM interface'))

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
        ObjectTypeChoices.TYPE_INTERFACE: ('interface_type', 'interface_name'),
    }
    # The NetBox interface of an interface object, by interface type
    interface_attrs = {
        InterfaceTypeChoices.TYPE_DEVICE: ('interface_device', 'interface'),
        InterfaceTypeChoices.TYPE_VIRTUAL_MACHINE: ('vm_interface_machine', 'vm_interface'),
    }

    def get_attr_names(self, obj, context):
        names = super().get_attr_names(obj, context)
        if obj.type == ObjectTypeChoices.TYPE_INTERFACE:
            names = (*names, *self.interface_attrs.get(obj.interface_type, ()))
        return names

    def get_notices(self, obj, context):
        notices = []
        if not obj.has_valid_interface_name:
            notices.append({
                'level': 'warning',
                'icon': 'mdi-alert',
                'label': _('Invalid name'),
                'text': _('Not a valid Linux interface name'),
                'tooltip': _(
                    'The interface was renamed in NetBox to a name that Linux does not accept (up to 15 characters, '
                    'without spaces, "/", ":" or quotes). Rules with this object cannot be installed until the '
                    'interface is renamed.'
                ),
            })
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
                'This object is not a member of any group, and no target uses it as its address.'
            )))
        return notices


class FirewallGroupPanel(TypedAttributesPanel):
    name = attrs.TextAttr('name', label=_('Name'))
    description = attrs.TextAttr('description', label=_('Description'))
    role = attrs.RelatedObjectAttr('role', linkify=True, colored=True, label=_('Role'))
    type = attrs.ChoiceAttr('type', label=_('Type'))
    ipv4 = attrs.BooleanAttr('ipv4', label=_('IPv4'))
    ipv6 = attrs.BooleanAttr('ipv6', label=_('IPv6'))
    content_hash = attrs.TextAttr('content_hash', label=_('Content hash'), style='font-monospace text-break')

    common_attrs = ('name', 'description', 'role', 'type')
    attrs_by_type = {
        GroupTypeChoices.TYPE_ADDRESS: ('ipv4', 'ipv6', 'content_hash'),
        GroupTypeChoices.TYPE_SERVICE: ('content_hash',),
        GroupTypeChoices.TYPE_TARGET: ('content_hash',),
        GroupTypeChoices.TYPE_INTERFACE: ('content_hash',),
    }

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
                'text': _('{count} values included more than once').format(count=len(duplicates)),
                'tooltip': _(
                    'Members of this group (including nested groups) resolve to the same value more '
                    'than once: {values}'
                ).format(values=listed),
            })
        if not context.get('is_used', True):
            notices.append(_not_used_notice(_('This group is not a member of any other group.')))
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
        ctx['total_direct'] = sum(r['direct'] for r in ctx['rows'] if not r.get('excluded'))
        ctx['total_resolved'] = len(resolution.include_entries) if resolution else 0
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
        return ctx


def object_usage(request, obj):
    """
    Context for UsagePanel and the "not used" notices. The lists contain
    only what the user may view; is_used considers all groups and targets.
    """
    if isinstance(obj, FirewallObject):
        groups = FirewallGroup.objects.filter(members__member_object=obj)
        targets = FirewallObject.objects.filter(address_object=obj)
    else:
        groups = FirewallGroup.objects.filter(members__member_group=obj)
        targets = FirewallObject.objects.none()
    return {
        'is_used': groups.exists() or targets.exists(),
        'usage_groups': list(groups.restrict(request.user, 'view').distinct()),
        'usage_targets': list(targets.restrict(request.user, 'view')),
    }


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
                'name', 'type', 'description', 'username', 'key', 'fingerprint', 'public_key', 'has_passphrase',
                'is_default', 'secret', 'created', 'last_updated',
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
