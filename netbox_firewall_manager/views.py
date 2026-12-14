from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import ValidationError
from django.db.models import Count
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.translation import gettext_lazy as _
from django.views.generic import View

from dcim.models import Interface
from extras.ui.panels import CustomFieldsPanel, TagsPanel
from netbox.object_actions import (
    AddObject,
    BulkDelete,
    BulkEdit,
    BulkExport,
    BulkImport,
    BulkRename,
    DeleteObject,
    EditObject,
    ObjectAction,
)
from netbox.ui import layout
from netbox.ui.panels import CommentsPanel, RelatedObjectsPanel
from netbox.views import generic
from utilities.exceptions import AbortTransaction
from utilities.forms import restrict_form_fields
from utilities.views import GetRelatedModelsMixin, register_model_view
from virtualization.models import VMInterface

from . import crypto, filtersets, forms, models, tables
from .choices import (
    AddressTypeChoices,
    InterfaceTypeChoices,
    ObjectTypeChoices,
    ServiceTypeChoices,
)
from .resolve import resolve_group
from .ui.panels import (
    AccessMethodPanel,
    AccessMethodTargetsPanel,
    CompliancePanel,
    FirewallGroupPanel,
    FirewallObjectPanel,
    FirewallRolePanel,
    GroupMembersPanel,
    GroupSummaryPanel,
    TargetAccessPanel,
    UsagePanel,
    object_usage,
)
from .utils import (
    expand_address_patterns,
    expand_interface_patterns,
    expand_port_patterns,
)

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
        'interface__device',
        'vm_interface__virtual_machine',
    )


class BulkAddObject(ObjectAction):
    """
    Create many objects from a pattern.
    """

    name = 'bulk_add'
    label = _('Bulk Create')
    permissions_required = {'add'}
    template_name = 'netbox_firewall_manager/buttons/bulk_add.html'


@register_model_view(models.FirewallObject, 'list', path='', detail=False)
class FirewallObjectListView(generic.ObjectListView):
    queryset = _object_queryset()
    table = tables.FirewallObjectTable
    filterset = filtersets.FirewallObjectFilterSet
    filterset_form = forms.FirewallObjectFilterForm
    actions = (AddObject, BulkAddObject, BulkImport, BulkExport, BulkEdit, BulkRename, BulkDelete)


@register_model_view(models.FirewallObject)
class FirewallObjectView(generic.ObjectView):
    queryset = _object_queryset()
    # The page is rendered from the layout below
    template_name = 'generic/object.html'
    layout = layout.SimpleLayout(
        left_panels=[
            FirewallObjectPanel(),
            TargetAccessPanel(),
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
    Create many addresses, services or interfaces from a pattern: one object
    per value. The name of each object is rendered from the name field, where
    {value} (and {protocol}, the service type, for services) are replaced.
    Interfaces of a device or virtual machine are looked up by name on it.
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
        if object_type == ObjectTypeChoices.TYPE_INTERFACE:
            return expand_interface_patterns(pattern)
        return expand_address_patterns(pattern)

    def _netbox_interfaces(self, form, request, interface_type, names):
        """
        {name: pk} of the interfaces of the device or virtual machine selected in the form, for the interface
        names of the pattern. Every name must exist.
        """
        if interface_type == InterfaceTypeChoices.TYPE_DEVICE:
            parent_field, model, message = 'device', Interface, _('Select the device of the interfaces.')
        else:
            parent_field, model, message = (
                'virtual_machine', VMInterface, _('Select the virtual machine of the interfaces.')
            )
        parent_id = request.POST.get(parent_field, '')
        if not parent_id.isdigit():
            form.add_error(None, message)
            raise AbortTransaction()
        interfaces = dict(
            model.objects.restrict(request.user, 'view')
            .filter(**{f'{parent_field}_id': parent_id}, name__in=names)
            .values_list('name', 'pk')
        )
        missing = [name for name in names if name not in interfaces]
        if missing:
            form.add_error(
                'pattern',
                _('Not found on the selected {parent} in NetBox: {names}').format(
                    parent=model._meta.get_field(parent_field).verbose_name,
                    names=', '.join(missing[:20]) + (', …' if len(missing) > 20 else ''),
                ),
            )
            raise AbortTransaction()
        return interfaces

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

        service_type = request.POST.get('service_type') or ServiceTypeChoices.TYPE_TCP
        interfaces = {}
        if request.POST.get('type') == ObjectTypeChoices.TYPE_INTERFACE:
            interface_type = request.POST.get('interface_type') or InterfaceTypeChoices.TYPE_NAME
            if interface_type != InterfaceTypeChoices.TYPE_NAME:
                interfaces = self._netbox_interfaces(form, request, interface_type, values)
        new_objects = []
        for value in values:
            data = request.POST.copy()
            data['name'] = name_template.replace('{value}', value).replace('{protocol}', service_type)
            self._set_value(data, value, service_type, interfaces)

            model_form = forms.FirewallObjectForm(data)
            restrict_form_fields(model_form, request.user)
            if model_form.is_valid():
                model_form.instance._changelog_message = model_form.cleaned_data.get('changelog_message', '')
                new_objects.append(model_form.save())
            else:
                self.add_model_form_errors(form, model_form, value)
                raise AbortTransaction()
        return new_objects

    @staticmethod
    def _set_value(data, value, service_type, interfaces):
        """
        Set the value of one object in `data` (a copy of the submitted form): its port, interface or address.
        """
        object_type = data.get('type')
        if object_type == ObjectTypeChoices.TYPE_SERVICE:
            data['service_type'] = service_type
            data['ports'] = value
        elif object_type == ObjectTypeChoices.TYPE_INTERFACE:
            interface_type = data.get('interface_type') or InterfaceTypeChoices.TYPE_NAME
            data['interface_type'] = interface_type
            if interface_type == InterfaceTypeChoices.TYPE_DEVICE:
                data['interface'] = interfaces[value]
            elif interface_type == InterfaceTypeChoices.TYPE_VIRTUAL_MACHINE:
                data['vm_interface'] = interfaces[value]
            else:
                data['interface_name'] = value
        else:
            data['address'] = value
            data.setdefault('address_type', AddressTypeChoices.TYPE_HOST)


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


#
# Access methods
#


def access_method_queryset(queryset, user, action):
    """
    The access methods `user` may see ('view'), edit ('change') or delete
    ('delete'). Access methods belong to their owner: NetBox permissions do
    not apply. Superusers see that the access methods of other users exist
    (without their details); they never edit or delete them. Deleting a user
    deletes their access methods.
    """
    if not user.is_authenticated:
        return queryset.none()
    if action == 'view' and user.is_superuser:
        return queryset
    return queryset.filter(user=user)


class AccessMethodPermissionMixin:
    """
    Replaces the NetBox permission check of a generic view: any user who is
    logged in may manage their own access methods (see
    access_method_queryset()).
    """

    access_action = 'view'

    def has_permission(self):
        user = self.request.user
        if not user.is_authenticated:
            return False
        self.queryset = access_method_queryset(self.queryset, user, self.access_action)
        return True


class AddAccessMethod(AddObject):
    permissions_required = set()


class EditAccessMethod(EditObject):
    permissions_required = set()


class DeleteAccessMethod(DeleteObject):
    permissions_required = set()


def _access_method_queryset():
    return models.AccessMethod.objects.select_related('user').annotate(
        target_count=Count('target_access', distinct=True),
    )


@register_model_view(models.AccessMethod, 'list', path='', detail=False)
class AccessMethodListView(AccessMethodPermissionMixin, generic.ObjectListView):
    queryset = _access_method_queryset()
    table = tables.AccessMethodTable
    filterset = filtersets.AccessMethodFilterSet
    filterset_form = forms.AccessMethodFilterForm
    actions = (AddAccessMethod,)

    def get(self, request):
        if error := crypto.encryption_error():
            messages.warning(request, error)
        return super().get(request)

    def get_table(self, data, request, bulk_actions=True):
        table = super().get_table(data, request, bulk_actions=bulk_actions)
        # Columns that only the owner may see (tables.OwnerOnlyColumn)
        table.user = request.user
        if not request.user.is_superuser:
            table.columns.hide('user')
        return table


@register_model_view(models.AccessMethod)
class AccessMethodView(AccessMethodPermissionMixin, generic.ObjectView):
    queryset = _access_method_queryset()
    template_name = 'generic/object.html'
    layout = layout.SimpleLayout(
        left_panels=[
            AccessMethodPanel(),
        ],
        right_panels=[
            AccessMethodTargetsPanel(),
        ],
    )

    def get_permitted_actions(self, user, model=None):
        if model is not None and model.is_owned_by(user):
            return [EditAccessMethod, DeleteAccessMethod]
        return []

    def get_extra_context(self, request, instance):
        targets = []
        if instance.is_owned_by(request.user):
            targets = list(
                models.FirewallObject.objects.restrict(request.user, 'view').filter(
                    access__access_method=instance
                )
            )
        return {
            'is_owner': instance.is_owned_by(request.user),
            'access_targets': targets,
        }


@register_model_view(models.AccessMethod, 'add', detail=False)
@register_model_view(models.AccessMethod, 'edit')
class AccessMethodEditView(AccessMethodPermissionMixin, generic.ObjectEditView):
    queryset = models.AccessMethod.objects.all()
    form = forms.AccessMethodForm
    template_name = 'netbox_firewall_manager/accessmethod_edit.html'
    access_action = 'change'

    def alter_object(self, obj, request, url_args, url_kwargs):
        if not obj.pk:
            obj.user = request.user
        # The form limits the targets it changes to those the user may view
        obj._current_user = request.user
        return obj

    def get_extra_context(self, request, instance):
        return {
            'encryption_error': crypto.encryption_error(),
        }


@register_model_view(models.AccessMethod, 'delete')
class AccessMethodDeleteView(AccessMethodPermissionMixin, generic.ObjectDeleteView):
    queryset = models.AccessMethod.objects.all()
    access_action = 'delete'


@register_model_view(models.FirewallObject, 'access', path='access')
class TargetAccessEditView(LoginRequiredMixin, View):
    """
    Select the access method the current user uses for a target. Any user
    who may view the target selects their own access method.
    """

    template_name = 'netbox_firewall_manager/targetaccess_edit.html'

    def _get_target(self, request, pk):
        return get_object_or_404(
            models.FirewallObject.objects.restrict(request.user, 'view').filter(
                type=ObjectTypeChoices.TYPE_TARGET
            ),
            pk=pk,
        )

    def _render(self, request, target, form):
        return render(request, self.template_name, {
            'object': target,
            'form': form,
            'return_url': target.get_absolute_url(),
        })

    def get(self, request, pk):
        target = self._get_target(request, pk)
        access = models.TargetAccess.objects.filter(user=request.user, target=target).first()
        form = forms.TargetAccessForm(
            user=request.user,
            initial={'access_method': access.access_method_id if access else None},
        )
        return self._render(request, target, form)

    def post(self, request, pk):
        target = self._get_target(request, pk)
        form = forms.TargetAccessForm(request.POST, user=request.user)
        if not form.is_valid():
            return self._render(request, target, form)

        method = form.cleaned_data['access_method']
        access = models.TargetAccess.objects.filter(user=request.user, target=target).first()
        if method is None:
            if access is not None:
                access.delete()
        else:
            if access is None:
                access = models.TargetAccess(user=request.user, target=target)
            access.access_method = method
            try:
                access.full_clean()
            except ValidationError as e:
                form.add_error(None, e.messages)
                return self._render(request, target, form)
            access.save()
        messages.success(request, _('Your access method for {target} is saved.').format(target=target))
        return redirect(target.get_absolute_url())
