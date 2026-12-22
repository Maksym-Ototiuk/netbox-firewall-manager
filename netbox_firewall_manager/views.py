from urllib.parse import urlencode

from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import ValidationError
from django.db.models import Count, F, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext_lazy as _
from django.views.generic import View

from extras.ui.panels import CustomFieldsPanel, TagsPanel
from netbox.object_actions import (
    AddObject,
    BulkDelete,
    BulkEdit,
    BulkExport,
    BulkImport,
    BulkRename,
    CloneObject,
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

from . import crypto, filtersets, forms, models, tables
from .choices import AddressTypeChoices, ObjectTypeChoices, ServiceTypeChoices
from .recalc import recalculate_policy_revision, with_parent_groups
from .resolve import resolve_group
from .rules import (
    RuleRow,
    hidden_warning_keys,
    policy_rule_rows,
    policy_targets,
    resolve_rule,
    rule_queryset,
    target_policy_stack,
)
from .ui.panels import (
    AccessMethodPanel,
    AccessMethodTargetsPanel,
    CompliancePanel,
    FirewallGroupPanel,
    FirewallObjectPanel,
    FirewallPolicyPanel,
    FirewallRolePanel,
    FirewallRulePanel,
    GroupMembersPanel,
    GroupSummaryPanel,
    NatPolicyAssignmentsPanel,
    NatPolicyRulesPanel,
    NatRulePanel,
    PolicyAssignmentsPanel,
    PolicyCompliancePanel,
    PolicyRulesPanel,
    PolicyWarningsPanel,
    RuleValuesPanel,
    TargetAccessPanel,
    TargetNatPoliciesPanel,
    TargetPoliciesPanel,
    UsagePanel,
    object_usage,
)
from .utils import (
    expand_address_pattern,
    expand_interface_pattern,
    expand_port_pattern,
)

#
# Roles
#


def _role_queryset():
    return models.FirewallRole.objects.annotate(
        object_count=Count('firewall_objects', distinct=True),
        group_count=Count('firewall_groups', distinct=True),
        policy_count=Count('firewall_policies', distinct=True),
        nat_policy_count=Count('nat_policies', distinct=True),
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
    actions = (AddObject, BulkImport, BulkExport, BulkEdit, BulkRename, BulkDelete)


@register_model_view(models.FirewallObject)
class FirewallObjectView(generic.ObjectView):
    queryset = _object_queryset()
    # The page is rendered from the layout below
    template_name = 'generic/object.html'
    layout = layout.SimpleLayout(
        left_panels=[
            FirewallObjectPanel(),
            TargetAccessPanel(),
            TargetPoliciesPanel(),
            TargetNatPoliciesPanel(),
        ],
        right_panels=[
            TagsPanel(),
            CommentsPanel(),
            UsagePanel(),
            CustomFieldsPanel(),
        ],
    )

    def get_extra_context(self, request, instance):
        context = object_usage(request, instance)
        if instance.type == ObjectTypeChoices.TYPE_TARGET:
            context['policy_stack'] = [
                {
                    'weight': weight,
                    'policy': policy,
                    'via': via,
                    'supported': instance.technology in (policy.technologies or ()),
                }
                for weight, policy, via in target_policy_stack(instance)
            ]
            context['nat_policy_stack'] = [
                {
                    'weight': weight,
                    'policy': policy,
                    'via': via,
                    'supported': instance.technology in policy.technologies,
                }
                for weight, policy, via in target_policy_stack(instance, models.NatPolicyAssignment)
            ]
        return context


@register_model_view(models.FirewallObject, 'add', detail=False)
@register_model_view(models.FirewallObject, 'edit')
class FirewallObjectEditView(generic.ObjectEditView):
    queryset = models.FirewallObject.objects.all()
    form = forms.FirewallObjectForm
    template_name = 'netbox_firewall_manager/firewallobject_edit.html'


@register_model_view(models.FirewallObject, 'bulk_add', path='bulk-add', detail=False)
class FirewallObjectBulkCreateView(generic.BulkCreateView):
    """
    Create many addresses, services or interfaces from one pattern, as NetBox
    creates interfaces or IP addresses: one object per value. The name of each object is rendered from the name field, where
    {value} (and {protocol}, the service type, for services) are replaced;
    without a name, the objects have none.
    """

    queryset = models.FirewallObject.objects.all()
    form = forms.FirewallObjectBulkAddPatternForm
    model_form = forms.FirewallObjectBulkAddForm
    template_name = 'netbox_firewall_manager/firewallobject_bulk_add.html'

    def _expand(self, request):
        object_type = request.POST.get('type')
        pattern = request.POST.get('pattern', '')
        if object_type == ObjectTypeChoices.TYPE_SERVICE:
            return expand_port_pattern(pattern)
        if object_type == ObjectTypeChoices.TYPE_INTERFACE:
            return expand_interface_pattern(pattern)
        return expand_address_pattern(pattern)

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
        service_type = request.POST.get('service_type') or ServiceTypeChoices.TYPE_TCP
        new_objects = []
        for value in values:
            data = request.POST.copy()
            data['name'] = name_template.replace('{value}', value).replace('{protocol}', service_type)
            self._set_value(data, value, service_type)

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
    def _set_value(data, value, service_type):
        """
        Set the value of one object in `data` (a copy of the submitted form): its port, interface name or address.
        """
        object_type = data.get('type')
        if object_type == ObjectTypeChoices.TYPE_SERVICE:
            data['service_type'] = service_type
            data['ports'] = value
        elif object_type == ObjectTypeChoices.TYPE_INTERFACE:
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
            **pending_policies(instance),
            **pending_policies(instance, models.NatPolicy, prefix='pending_nat_policies'),
        }


def pending_policies(group, policy_model=models.FirewallPolicy, prefix='pending_policies'):
    """
    The number of policies (or NAT policies) that use a group (in rules or
    assignments, also through other groups) and wait for recalculation, and
    the link to them.
    """
    group_ids = with_parent_groups({group.pk})
    count = (
        policy_model.objects.filter(
            Q(rules__values__member_group_id__in=group_ids) | Q(assignments__target_group_id__in=group_ids)
        )
        .exclude(content_hash=F('revision_hash'))
        .distinct()
        .count()
    )
    url = reverse(f'plugins:netbox_firewall_manager:{policy_model._meta.model_name}_list')
    return {
        prefix: count,
        f'{prefix}_url': f'{url}?{urlencode({"group_id": group.pk, "pending": "true"})}',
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


#
# Policies
#


def _policy_queryset():
    return models.FirewallPolicy.objects.select_related('role').annotate(
        rule_count=Count('rules', distinct=True),
        assignment_count=Count('assignments', distinct=True),
    )


class RecalculatePolicy(ObjectAction):
    """
    "Recalculate now" on the page of a policy.
    """

    name = 'recalculate'
    label = _('Recalculate now')
    permissions_required = {'change'}
    url_kwargs = ['pk']
    template_name = 'netbox_firewall_manager/buttons/recalculate.html'


@register_model_view(models.FirewallPolicy, 'list', path='', detail=False)
class FirewallPolicyListView(generic.ObjectListView):
    queryset = _policy_queryset()
    table = tables.FirewallPolicyTable
    filterset = filtersets.FirewallPolicyFilterSet
    filterset_form = forms.FirewallPolicyFilterForm


@register_model_view(models.FirewallPolicy)
class FirewallPolicyView(generic.ObjectView):
    queryset = models.FirewallPolicy.objects.select_related('role')
    # The page is rendered from the layout below
    template_name = 'generic/object.html'
    actions = (RecalculatePolicy, CloneObject, EditObject, DeleteObject)
    layout = layout.SimpleLayout(
        left_panels=[
            FirewallPolicyPanel(),
            PolicyCompliancePanel(),
        ],
        right_panels=[
            PolicyAssignmentsPanel(),
            PolicyWarningsPanel(),
            TagsPanel(),
            CommentsPanel(),
            CustomFieldsPanel(),
        ],
        bottom_panels=[
            PolicyRulesPanel(),
        ],
    )

    def get_extra_context(self, request, instance):
        assignments = list(
            instance.assignments.select_related('target', 'target_group').order_by('weight', 'pk')
        )
        return {
            'assignments': assignments,
            'is_assigned': bool(assignments),
            **policy_rule_rows(instance, request.user),
        }


@register_model_view(models.FirewallPolicy, 'add', detail=False)
@register_model_view(models.FirewallPolicy, 'edit')
class FirewallPolicyEditView(generic.ObjectEditView):
    queryset = models.FirewallPolicy.objects.all()
    form = forms.FirewallPolicyForm

    def alter_object(self, obj, request, url_args, url_kwargs):
        # The form reports the rules it disables
        obj._request = request
        return obj


@register_model_view(models.FirewallPolicy, 'delete')
class FirewallPolicyDeleteView(generic.ObjectDeleteView):
    queryset = models.FirewallPolicy.objects.all()


@register_model_view(models.FirewallPolicy, 'bulk_import', path='import', detail=False)
class FirewallPolicyBulkImportView(generic.BulkImportView):
    queryset = models.FirewallPolicy.objects.all()
    model_form = forms.FirewallPolicyImportForm


@register_model_view(models.FirewallPolicy, 'bulk_edit', path='edit', detail=False)
class FirewallPolicyBulkEditView(generic.BulkEditView):
    queryset = _policy_queryset()
    filterset = filtersets.FirewallPolicyFilterSet
    table = tables.FirewallPolicyTable
    form = forms.FirewallPolicyBulkEditForm


@register_model_view(models.FirewallPolicy, 'bulk_delete', path='delete', detail=False)
class FirewallPolicyBulkDeleteView(generic.BulkDeleteView):
    queryset = _policy_queryset()
    filterset = filtersets.FirewallPolicyFilterSet
    table = tables.FirewallPolicyTable


def _return_url(request, default):
    url = request.POST.get('return_url') or request.GET.get('return_url')
    if url and url_has_allowed_host_and_scheme(url, allowed_hosts={request.get_host()}):
        return url
    return default


@register_model_view(models.FirewallPolicy, 'recalculate', path='recalculate')
class FirewallPolicyRecalculateView(generic.ObjectView):
    """
    Recalculate a policy now: its revision hash becomes its content hash.
    Needs the permission to change the policy.
    """

    queryset = models.FirewallPolicy.objects.all()

    def get_required_permission(self):
        return f'netbox_firewall_manager.change_{self.queryset.model._meta.model_name}'

    def get(self, request, pk):
        policy = get_object_or_404(self.queryset, pk=pk)
        return redirect(policy.get_absolute_url())

    def post(self, request, pk):
        policy = get_object_or_404(self.queryset, pk=pk)
        recalculate_policy_revision(policy)
        messages.success(request, _('Policy {policy} recalculated.').format(policy=policy))
        return redirect(_return_url(request, policy.get_absolute_url()))


#
# Rules
#


def _rule_queryset():
    return models.FirewallRule.objects.select_related('policy').prefetch_related(
        'values__member_object',
        'values__member_group',
        'values__interface__device',
        'values__vm_interface__virtual_machine',
    )


@register_model_view(models.FirewallRule, 'list', path='', detail=False)
class FirewallRuleListView(generic.ObjectListView):
    queryset = _rule_queryset()
    table = tables.FirewallRuleTable
    filterset = filtersets.FirewallRuleFilterSet
    filterset_form = forms.FirewallRuleFilterForm


@register_model_view(models.FirewallRule)
class FirewallRuleView(generic.ObjectView):
    queryset = models.FirewallRule.objects.select_related('policy')
    # The page is rendered from the layout below
    template_name = 'generic/object.html'
    layout = layout.SimpleLayout(
        left_panels=[
            FirewallRulePanel(),
            PolicyCompliancePanel(),
        ],
        right_panels=[
            RuleValuesPanel(),
            TagsPanel(),
            CommentsPanel(),
            CustomFieldsPanel(),
        ],
    )

    def get_extra_context(self, request, instance):
        return rule_context(request, instance)


def rule_context(request, instance):
    """
    Context of the page of a rule or NAT rule: its row, as in the rule table
    of its policy, for the current user.
    """
    memo = {}
    rule_model = type(instance)
    rule = rule_queryset(rule_model.objects.filter(pk=instance.pk)).get()
    result = resolve_rule(rule, memo)
    policy = rule.policy
    supported = set(policy.technologies or ())
    targets = [target for target, _weight, _via in policy_targets(policy, memo) if target.technology in supported]
    hidden = hidden_warning_keys(request.user, rule_model, rule=rule)
    return {
        'rule_row': RuleRow(result, policy.technologies, targets, hidden),
    }


@register_model_view(models.FirewallRule, 'add', detail=False)
@register_model_view(models.FirewallRule, 'edit')
class FirewallRuleEditView(generic.ObjectEditView):
    queryset = models.FirewallRule.objects.all()
    form = forms.FirewallRuleForm


@register_model_view(models.FirewallRule, 'delete')
class FirewallRuleDeleteView(generic.ObjectDeleteView):
    queryset = models.FirewallRule.objects.all()


@register_model_view(models.FirewallRule, 'bulk_import', path='import', detail=False)
class FirewallRuleBulkImportView(generic.BulkImportView):
    queryset = models.FirewallRule.objects.all()
    model_form = forms.FirewallRuleImportForm


@register_model_view(models.FirewallRule, 'bulk_edit', path='edit', detail=False)
class FirewallRuleBulkEditView(generic.BulkEditView):
    queryset = _rule_queryset()
    filterset = filtersets.FirewallRuleFilterSet
    table = tables.FirewallRuleTable
    form = forms.FirewallRuleBulkEditForm


@register_model_view(models.FirewallRule, 'bulk_delete', path='delete', detail=False)
class FirewallRuleBulkDeleteView(generic.BulkDeleteView):
    queryset = _rule_queryset()
    filterset = filtersets.FirewallRuleFilterSet
    table = tables.FirewallRuleTable


class RuleWarningView(LoginRequiredMixin, View):
    """
    Hide a warning about a rule (or NAT rule) on a target for the current
    user, or show it again. Any user who may view the rule decides for
    themselves.
    """

    rule_model = models.FirewallRule

    def _get(self, request, pk):
        rule = get_object_or_404(self.rule_model.objects.restrict(request.user, 'view'), pk=pk)
        target = get_object_or_404(
            models.FirewallObject.objects.filter(type=ObjectTypeChoices.TYPE_TARGET),
            pk=request.POST.get('target'),
        )
        return rule, target, {self.rule_model.HIDDEN_WARNING_FIELD: rule}


@register_model_view(models.FirewallRule, 'hide_warning', path='hide-warning')
class RuleHideWarningView(RuleWarningView):
    def post(self, request, pk):
        rule, target, filters = self._get(request, pk)
        key = (request.POST.get('key') or '')[:64]
        models.HiddenRuleWarning.objects.update_or_create(
            user=request.user, target=target, **filters, defaults={'key': key}
        )
        messages.success(request, _('The warning is hidden for you.'))
        return redirect(_return_url(request, rule.policy.get_absolute_url()))


@register_model_view(models.FirewallRule, 'show_warning', path='show-warning')
class RuleShowWarningView(RuleWarningView):
    def post(self, request, pk):
        rule, target, filters = self._get(request, pk)
        models.HiddenRuleWarning.objects.filter(user=request.user, target=target, **filters).delete()
        messages.success(request, _('The warning is shown again.'))
        return redirect(_return_url(request, rule.policy.get_absolute_url()))



#
# Policy assignments
#


def _assignment_queryset():
    return models.FirewallPolicyAssignment.objects.select_related('policy', 'target', 'target_group')


@register_model_view(models.FirewallPolicyAssignment, 'list', path='', detail=False)
class FirewallPolicyAssignmentListView(generic.ObjectListView):
    queryset = _assignment_queryset()
    table = tables.FirewallPolicyAssignmentTable
    filterset = filtersets.FirewallPolicyAssignmentFilterSet
    filterset_form = forms.FirewallPolicyAssignmentFilterForm
    actions = (AddObject, BulkImport, BulkExport, BulkEdit, BulkDelete)


@register_model_view(models.FirewallPolicyAssignment, 'add', detail=False)
@register_model_view(models.FirewallPolicyAssignment, 'edit')
class FirewallPolicyAssignmentEditView(generic.ObjectEditView):
    queryset = models.FirewallPolicyAssignment.objects.all()
    form = forms.FirewallPolicyAssignmentForm


@register_model_view(models.FirewallPolicyAssignment, 'delete')
class FirewallPolicyAssignmentDeleteView(generic.ObjectDeleteView):
    queryset = models.FirewallPolicyAssignment.objects.all()


@register_model_view(models.FirewallPolicyAssignment, 'bulk_import', path='import', detail=False)
class FirewallPolicyAssignmentBulkImportView(generic.BulkImportView):
    queryset = models.FirewallPolicyAssignment.objects.all()
    model_form = forms.FirewallPolicyAssignmentImportForm


@register_model_view(models.FirewallPolicyAssignment, 'bulk_edit', path='edit', detail=False)
class FirewallPolicyAssignmentBulkEditView(generic.BulkEditView):
    queryset = _assignment_queryset()
    filterset = filtersets.FirewallPolicyAssignmentFilterSet
    table = tables.FirewallPolicyAssignmentTable
    form = forms.FirewallPolicyAssignmentBulkEditForm


@register_model_view(models.FirewallPolicyAssignment, 'bulk_delete', path='delete', detail=False)
class FirewallPolicyAssignmentBulkDeleteView(generic.BulkDeleteView):
    queryset = _assignment_queryset()
    filterset = filtersets.FirewallPolicyAssignmentFilterSet
    table = tables.FirewallPolicyAssignmentTable


#
# NAT policies
#


def _nat_policy_queryset():
    return models.NatPolicy.objects.select_related('role').annotate(
        rule_count=Count('rules', distinct=True),
        assignment_count=Count('assignments', distinct=True),
    )


@register_model_view(models.NatPolicy, 'list', path='', detail=False)
class NatPolicyListView(generic.ObjectListView):
    queryset = _nat_policy_queryset()
    table = tables.NatPolicyTable
    filterset = filtersets.NatPolicyFilterSet
    filterset_form = forms.NatPolicyFilterForm


@register_model_view(models.NatPolicy)
class NatPolicyView(generic.ObjectView):
    queryset = models.NatPolicy.objects.select_related('role')
    # The page is rendered from the layout below
    template_name = 'generic/object.html'
    actions = (RecalculatePolicy, CloneObject, EditObject, DeleteObject)
    layout = layout.SimpleLayout(
        left_panels=[
            FirewallPolicyPanel(),
            PolicyCompliancePanel(),
        ],
        right_panels=[
            NatPolicyAssignmentsPanel(),
            PolicyWarningsPanel(),
            TagsPanel(),
            CommentsPanel(),
            CustomFieldsPanel(),
        ],
        bottom_panels=[
            NatPolicyRulesPanel(),
        ],
    )

    get_extra_context = FirewallPolicyView.get_extra_context


@register_model_view(models.NatPolicy, 'add', detail=False)
@register_model_view(models.NatPolicy, 'edit')
class NatPolicyEditView(generic.ObjectEditView):
    queryset = models.NatPolicy.objects.all()
    form = forms.NatPolicyForm


@register_model_view(models.NatPolicy, 'delete')
class NatPolicyDeleteView(generic.ObjectDeleteView):
    queryset = models.NatPolicy.objects.all()


@register_model_view(models.NatPolicy, 'bulk_import', path='import', detail=False)
class NatPolicyBulkImportView(generic.BulkImportView):
    queryset = models.NatPolicy.objects.all()
    model_form = forms.NatPolicyImportForm


@register_model_view(models.NatPolicy, 'bulk_edit', path='edit', detail=False)
class NatPolicyBulkEditView(generic.BulkEditView):
    queryset = _nat_policy_queryset()
    filterset = filtersets.NatPolicyFilterSet
    table = tables.NatPolicyTable
    form = forms.NatPolicyBulkEditForm


@register_model_view(models.NatPolicy, 'bulk_delete', path='delete', detail=False)
class NatPolicyBulkDeleteView(generic.BulkDeleteView):
    queryset = _nat_policy_queryset()
    filterset = filtersets.NatPolicyFilterSet
    table = tables.NatPolicyTable


@register_model_view(models.NatPolicy, 'recalculate', path='recalculate')
class NatPolicyRecalculateView(FirewallPolicyRecalculateView):
    """
    Recalculate a NAT policy now. Needs the permission to change it.
    """

    queryset = models.NatPolicy.objects.all()


#
# NAT rules
#


def _nat_rule_queryset():
    return models.NatRule.objects.select_related(
        'policy', 'translated_address', 'translated_ip_address'
    ).prefetch_related(
        'values__member_object',
        'values__member_group',
        'values__interface__device',
        'values__vm_interface__virtual_machine',
    )


@register_model_view(models.NatRule, 'list', path='', detail=False)
class NatRuleListView(generic.ObjectListView):
    queryset = _nat_rule_queryset()
    table = tables.NatRuleTable
    filterset = filtersets.NatRuleFilterSet
    filterset_form = forms.NatRuleFilterForm


@register_model_view(models.NatRule)
class NatRuleView(generic.ObjectView):
    queryset = models.NatRule.objects.select_related('policy', 'translated_address', 'translated_ip_address')
    # The page is rendered from the layout below
    template_name = 'generic/object.html'
    layout = layout.SimpleLayout(
        left_panels=[
            NatRulePanel(),
            PolicyCompliancePanel(),
        ],
        right_panels=[
            RuleValuesPanel(),
            TagsPanel(),
            CommentsPanel(),
            CustomFieldsPanel(),
        ],
    )

    def get_extra_context(self, request, instance):
        return rule_context(request, instance)


@register_model_view(models.NatRule, 'add', detail=False)
@register_model_view(models.NatRule, 'edit')
class NatRuleEditView(generic.ObjectEditView):
    queryset = models.NatRule.objects.all()
    form = forms.NatRuleForm


@register_model_view(models.NatRule, 'delete')
class NatRuleDeleteView(generic.ObjectDeleteView):
    queryset = models.NatRule.objects.all()


@register_model_view(models.NatRule, 'bulk_import', path='import', detail=False)
class NatRuleBulkImportView(generic.BulkImportView):
    queryset = models.NatRule.objects.all()
    model_form = forms.NatRuleImportForm


@register_model_view(models.NatRule, 'bulk_edit', path='edit', detail=False)
class NatRuleBulkEditView(generic.BulkEditView):
    queryset = _nat_rule_queryset()
    filterset = filtersets.NatRuleFilterSet
    table = tables.NatRuleTable
    form = forms.NatRuleBulkEditForm


@register_model_view(models.NatRule, 'bulk_delete', path='delete', detail=False)
class NatRuleBulkDeleteView(generic.BulkDeleteView):
    queryset = _nat_rule_queryset()
    filterset = filtersets.NatRuleFilterSet
    table = tables.NatRuleTable


@register_model_view(models.NatRule, 'hide_warning', path='hide-warning')
class NatRuleHideWarningView(RuleHideWarningView):
    rule_model = models.NatRule


@register_model_view(models.NatRule, 'show_warning', path='show-warning')
class NatRuleShowWarningView(RuleShowWarningView):
    rule_model = models.NatRule


#
# NAT policy assignments
#


def _nat_assignment_queryset():
    return models.NatPolicyAssignment.objects.select_related('policy', 'target', 'target_group')


@register_model_view(models.NatPolicyAssignment, 'list', path='', detail=False)
class NatPolicyAssignmentListView(generic.ObjectListView):
    queryset = _nat_assignment_queryset()
    table = tables.NatPolicyAssignmentTable
    filterset = filtersets.NatPolicyAssignmentFilterSet
    filterset_form = forms.NatPolicyAssignmentFilterForm
    actions = (AddObject, BulkImport, BulkExport, BulkEdit, BulkDelete)


@register_model_view(models.NatPolicyAssignment, 'add', detail=False)
@register_model_view(models.NatPolicyAssignment, 'edit')
class NatPolicyAssignmentEditView(generic.ObjectEditView):
    queryset = models.NatPolicyAssignment.objects.all()
    form = forms.NatPolicyAssignmentForm


@register_model_view(models.NatPolicyAssignment, 'delete')
class NatPolicyAssignmentDeleteView(generic.ObjectDeleteView):
    queryset = models.NatPolicyAssignment.objects.all()


@register_model_view(models.NatPolicyAssignment, 'bulk_import', path='import', detail=False)
class NatPolicyAssignmentBulkImportView(generic.BulkImportView):
    queryset = models.NatPolicyAssignment.objects.all()
    model_form = forms.NatPolicyAssignmentImportForm


@register_model_view(models.NatPolicyAssignment, 'bulk_edit', path='edit', detail=False)
class NatPolicyAssignmentBulkEditView(generic.BulkEditView):
    queryset = _nat_assignment_queryset()
    filterset = filtersets.NatPolicyAssignmentFilterSet
    table = tables.NatPolicyAssignmentTable
    form = forms.NatPolicyAssignmentBulkEditForm


@register_model_view(models.NatPolicyAssignment, 'bulk_delete', path='delete', detail=False)
class NatPolicyAssignmentBulkDeleteView(generic.BulkDeleteView):
    queryset = _nat_assignment_queryset()
    filterset = filtersets.NatPolicyAssignmentFilterSet
    table = tables.NatPolicyAssignmentTable
