from django.core.exceptions import ValidationError
from django.db.models import Count
from django.utils.translation import gettext_lazy as _

from extras.ui.panels import CustomFieldsPanel, TagsPanel
from netbox.ui import layout
from netbox.ui.panels import CommentsPanel, RelatedObjectsPanel
from netbox.views import generic
from utilities.exceptions import AbortTransaction
from utilities.forms import restrict_form_fields
from utilities.views import GetRelatedModelsMixin, register_model_view

from . import filtersets, forms, models, tables
from .choices import AddressTypeChoices, ObjectTypeChoices, ServiceTypeChoices
from .resolve import resolve_group
from .ui.panels import (
    CompliancePanel,
    FirewallGroupPanel,
    FirewallObjectPanel,
    FirewallRolePanel,
    GroupMembersPanel,
    GroupSummaryPanel,
    UsagePanel,
    object_usage,
)
from .utils import expand_address_patterns, expand_port_patterns

#
# Roles
#


def _role_queryset():
    return models.FirewallRole.objects.annotate(
        object_count=Count('firewall_objects', distinct=True),
        group_count=Count('firewall_groups', distinct=True),
    )


@register_model_view(models.FirewallRole, 'list', path='', detail=False)
class FirewallRoleListView(generic.ObjectListView):
    queryset = _role_queryset()
    table = tables.FirewallRoleTable
    filterset = filtersets.FirewallRoleFilterSet
    filterset_form = forms.FirewallRoleFilterForm


@register_model_view(models.FirewallRole)
class FirewallRoleView(GetRelatedModelsMixin, generic.ObjectView):
    queryset = models.FirewallRole.objects.all()
    # The page is rendered from the layout below
    template_name = 'generic/object.html'
    layout = layout.SimpleLayout(
        left_panels=[
            FirewallRolePanel(),
            TagsPanel(),
        ],
        right_panels=[
            RelatedObjectsPanel(),
            CustomFieldsPanel(),
            CommentsPanel(),
        ],
    )

    def get_extra_context(self, request, instance):
        return {
            'related_models': self.get_related_models(request, instance),
        }


@register_model_view(models.FirewallRole, 'add', detail=False)
@register_model_view(models.FirewallRole, 'edit')
class FirewallRoleEditView(generic.ObjectEditView):
    queryset = models.FirewallRole.objects.all()
    form = forms.FirewallRoleForm


@register_model_view(models.FirewallRole, 'delete')
class FirewallRoleDeleteView(generic.ObjectDeleteView):
    queryset = models.FirewallRole.objects.all()


@register_model_view(models.FirewallRole, 'bulk_import', path='import', detail=False)
class FirewallRoleBulkImportView(generic.BulkImportView):
    queryset = models.FirewallRole.objects.all()
    model_form = forms.FirewallRoleImportForm


@register_model_view(models.FirewallRole, 'bulk_edit', path='edit', detail=False)
class FirewallRoleBulkEditView(generic.BulkEditView):
    queryset = _role_queryset()
    filterset = filtersets.FirewallRoleFilterSet
    table = tables.FirewallRoleTable
    form = forms.FirewallRoleBulkEditForm


@register_model_view(models.FirewallRole, 'bulk_delete', path='delete', detail=False)
class FirewallRoleBulkDeleteView(generic.BulkDeleteView):
    queryset = _role_queryset()
    filterset = filtersets.FirewallRoleFilterSet
    table = tables.FirewallRoleTable


#
# Objects
#


def _object_queryset():
    return models.FirewallObject.objects.select_related(
        'role',
        'device__primary_ip4',
        'device__primary_ip6',
        'virtual_machine__primary_ip4',
        'virtual_machine__primary_ip6',
        'ip_address',
        'address_object',
    )


@register_model_view(models.FirewallObject, 'list', path='', detail=False)
class FirewallObjectListView(generic.ObjectListView):
    queryset = _object_queryset()
    table = tables.FirewallObjectTable
    filterset = filtersets.FirewallObjectFilterSet
    filterset_form = forms.FirewallObjectFilterForm


@register_model_view(models.FirewallObject)
class FirewallObjectView(generic.ObjectView):
    queryset = _object_queryset()
    # The page is rendered from the layout below
    template_name = 'generic/object.html'
    layout = layout.SimpleLayout(
        left_panels=[
            FirewallObjectPanel(),
        ],
        right_panels=[
            TagsPanel(),
            CommentsPanel(),
            UsagePanel(),
            CustomFieldsPanel(),
        ],
    )

    def get_extra_context(self, request, instance):
        return object_usage(request, instance)


@register_model_view(models.FirewallObject, 'add', detail=False)
@register_model_view(models.FirewallObject, 'edit')
class FirewallObjectEditView(generic.ObjectEditView):
    queryset = models.FirewallObject.objects.all()
    form = forms.FirewallObjectForm
    template_name = 'netbox_firewall_manager/firewallobject_edit.html'


@register_model_view(models.FirewallObject, 'bulk_add', path='bulk-add', detail=False)
class FirewallObjectBulkCreateView(generic.BulkCreateView):
    """
    Create many addresses or services from a pattern: one object per value.
    The name of each object is rendered from the name field, where {value}
    (and {protocol} for services) are replaced.
    """

    queryset = models.FirewallObject.objects.all()
    form = forms.FirewallObjectBulkAddPatternForm
    model_form = forms.FirewallObjectBulkAddForm
    template_name = 'netbox_firewall_manager/firewallobject_bulk_add.html'

    def _expand(self, request):
        object_type = request.POST.get('type')
        pattern = request.POST.get('pattern', '')
        if object_type == ObjectTypeChoices.TYPE_SERVICE:
            return expand_port_patterns(pattern)
        return expand_address_patterns(pattern)

    def _create_objects(self, form, request):
        try:
            values = self._expand(request)
        except ValidationError as e:
            form.add_error('pattern', e)
            raise AbortTransaction()
        if not values:
            form.add_error('pattern', _('The pattern gives no values.'))
            raise AbortTransaction()

        name_template = request.POST.get('name', '')
        if len(values) > 1 and '{value}' not in name_template:
            form.add_error(
                None,
                _('The pattern gives {count} values: use {{value}} in the name to give each object its own name.').format(
                    count=len(values)
                ),
            )
            raise AbortTransaction()

        object_type = request.POST.get('type')
        protocol = request.POST.get('protocol') or 'tcp'
        new_objects = []
        for value in values:
            data = request.POST.copy()
            data['name'] = name_template.replace('{value}', value).replace('{protocol}', protocol)
            if object_type == ObjectTypeChoices.TYPE_SERVICE:
                data['service_type'] = ServiceTypeChoices.TYPE_TCP_UDP
                data['tcp_ports'] = value if protocol == 'tcp' else ''
                data['udp_ports'] = value if protocol == 'udp' else ''
            else:
                data['address'] = value
                data.setdefault('address_type', AddressTypeChoices.TYPE_HOST)

            model_form = forms.FirewallObjectForm(data)
            restrict_form_fields(model_form, request.user)
            if model_form.is_valid():
                model_form.instance._changelog_message = model_form.cleaned_data.get('changelog_message', '')
                new_objects.append(model_form.save())
            else:
                self.add_model_form_errors(form, model_form, value)
                raise AbortTransaction()
        return new_objects


@register_model_view(models.FirewallObject, 'delete')
class FirewallObjectDeleteView(generic.ObjectDeleteView):
    queryset = models.FirewallObject.objects.all()


@register_model_view(models.FirewallObject, 'bulk_import', path='import', detail=False)
class FirewallObjectBulkImportView(generic.BulkImportView):
    queryset = models.FirewallObject.objects.all()
    model_form = forms.FirewallObjectImportForm


@register_model_view(models.FirewallObject, 'bulk_edit', path='edit', detail=False)
class FirewallObjectBulkEditView(generic.BulkEditView):
    queryset = _object_queryset()
    filterset = filtersets.FirewallObjectFilterSet
    table = tables.FirewallObjectTable
    form = forms.FirewallObjectBulkEditForm


@register_model_view(models.FirewallObject, 'bulk_delete', path='delete', detail=False)
class FirewallObjectBulkDeleteView(generic.BulkDeleteView):
    queryset = _object_queryset()
    filterset = filtersets.FirewallObjectFilterSet
    table = tables.FirewallObjectTable


#
# Groups
#


def _group_queryset():
    return models.FirewallGroup.objects.select_related('role').annotate(
        member_count=Count('members', distinct=True),
    )


@register_model_view(models.FirewallGroup, 'list', path='', detail=False)
class FirewallGroupListView(generic.ObjectListView):
    queryset = _group_queryset()
    table = tables.FirewallGroupTable
    filterset = filtersets.FirewallGroupFilterSet
    filterset_form = forms.FirewallGroupFilterForm


@register_model_view(models.FirewallGroup)
class FirewallGroupView(generic.ObjectView):
    queryset = models.FirewallGroup.objects.select_related('role')
    # The page is rendered from the layout below
    template_name = 'generic/object.html'
    layout = layout.SimpleLayout(
        left_panels=[
            FirewallGroupPanel(),
            CompliancePanel(),
        ],
        right_panels=[
            TagsPanel(),
            CommentsPanel(),
            GroupSummaryPanel(),
            UsagePanel(),
            CustomFieldsPanel(),
        ],
        bottom_panels=[
            GroupMembersPanel(),
        ],
    )

    def get_extra_context(self, request, instance):
        return {
            'resolution': resolve_group(instance),
            **object_usage(request, instance),
        }


@register_model_view(models.FirewallGroup, 'add', detail=False)
@register_model_view(models.FirewallGroup, 'edit')
class FirewallGroupEditView(generic.ObjectEditView):
    queryset = models.FirewallGroup.objects.all()
    form = forms.FirewallGroupForm


@register_model_view(models.FirewallGroup, 'delete')
class FirewallGroupDeleteView(generic.ObjectDeleteView):
    queryset = models.FirewallGroup.objects.all()


@register_model_view(models.FirewallGroup, 'bulk_import', path='import', detail=False)
class FirewallGroupBulkImportView(generic.BulkImportView):
    queryset = models.FirewallGroup.objects.all()
    model_form = forms.FirewallGroupImportForm


@register_model_view(models.FirewallGroup, 'bulk_edit', path='edit', detail=False)
class FirewallGroupBulkEditView(generic.BulkEditView):
    queryset = _group_queryset()
    filterset = filtersets.FirewallGroupFilterSet
    table = tables.FirewallGroupTable
    form = forms.FirewallGroupBulkEditForm


@register_model_view(models.FirewallGroup, 'bulk_delete', path='delete', detail=False)
class FirewallGroupBulkDeleteView(generic.BulkDeleteView):
    queryset = _group_queryset()
    filterset = filtersets.FirewallGroupFilterSet
    table = tables.FirewallGroupTable
