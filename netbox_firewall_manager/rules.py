"""
Resolution of rules and policies: the values each field of a rule stands
for, which firewalls can express the rule (compliance), its flags, why it
would not be installed, and the content hash of a policy.

The fields of a rule resolve like groups: groups are expanded (see
resolve.py), and the IPv4/IPv6 switches of the rule filter the addresses of
the source and the destination (intersected with the switches of the
groups). "any" is explicit: a field without values, or whose values resolve
to nothing (an empty group), never stands for "any"; such a rule is not
installed.

Interfaces depend on the target: an interface object (a name) applies on
every target, a NetBox interface only on the target of its device or virtual
machine. Values that do not apply on a target are skipped there; a rule
whose interface field keeps no value on a target is not installed on it.
"""

import hashlib
import json
from dataclasses import dataclass, field

from django.utils.translation import gettext_lazy as _

from .choices import (
    ObjectTypeChoices,
    RuleFieldChoices,
    RuleFlagChoices,
    TechnologyChoices,
)
from .compliance import UFW_IP_PROTOCOLS
from .models import (
    ANY_FIELDS,
    FirewallGroupMember,
    FirewallObject,
    FirewallPolicyAssignment,
    NatRule,
)
from .models.nat import PORT_NAT_TYPES
from .resolve import (
    ALL_FAMILIES,
    _netbox_interface_entry,
    _service_protocols,
    object_entries,
    resolve_group,
)

__all__ = (
    'FieldResult',
    'hidden_warning_keys',
    'RuleResult',
    'RuleRow',
    'TargetWarning',
    'policy_rule_rows',
    'calculate_policy',
    'policy_targets',
    'resolve_rule',
    'rule_queryset',
    'target_policy_stack',
    'target_warnings',
)

ADDRESS_FIELDS = (RuleFieldChoices.FIELD_SOURCE, RuleFieldChoices.FIELD_DESTINATION)
FIELD_ORDER = [value for value, _label in RuleFieldChoices]
FIELD_LABELS = dict(RuleFieldChoices)


@dataclass
class ValueResult:
    """
    A value of a field of a rule (an object, a group or a NetBox interface)
    and the entries it stands for.
    """

    kind: str
    obj: object
    entries: list
    # Reference for the content hash of the policy
    ref: list

    @property
    def label(self):
        if self.kind == 'interface':
            return f'{self.obj.name} ({self.obj.device})'
        if self.kind == 'vm_interface':
            return f'{self.obj.name} ({self.obj.virtual_machine})'
        return str(self.obj)

    @property
    def is_group(self):
        return self.kind == 'member_group'


@dataclass
class FieldResult:
    field: str
    any: bool = False
    values: list = field(default_factory=list)
    # Entries of the values, after the IPv4/IPv6 filter
    entries: list = field(default_factory=list)
    # The field has values, but they resolve to nothing (an empty group)
    empty: bool = False
    # The values have addresses, but none of the enabled IP versions
    filtered: bool = False
    has_wildcard: bool = False
    has_range: bool = False
    has_except: bool = False
    # ('tcp'|'udp'|'icmp'|'icmpv6', None) or ('ip', <protocol number>)
    protocols: set = field(default_factory=set)

    @property
    def label(self):
        return FIELD_LABELS.get(self.field, self.field)

    @property
    def families(self):
        """
        IP versions of the entries: of addresses for the source and the
        destination, ICMP (IPv4) and ICMPv6 for the service. All versions
        for "any" and for other services.
        """
        if self.any:
            return ALL_FAMILIES
        if self.field in ADDRESS_FIELDS:
            return frozenset(entry.family for entry in self.entries if entry.family)
        if self.field == RuleFieldChoices.FIELD_SERVICE and self.protocols:
            families = set()
            for protocol, _number in self.protocols:
                if protocol == 'icmp':
                    families.add(4)
                elif protocol == 'icmpv6':
                    families.add(6)
                else:
                    families |= ALL_FAMILIES
            return frozenset(families)
        return ALL_FAMILIES


@dataclass
class RuleResult:
    rule: object
    fields: dict = field(default_factory=dict)
    # IP versions the rule is installed for
    families: frozenset = ALL_FAMILIES
    flags: set = field(default_factory=set)
    # {technology: [reasons it is not compliant]}
    noncompliance: dict = field(default_factory=dict)
    # Reasons the rule is not installed on any target
    problems: list = field(default_factory=list)

    @property
    def compliance(self):
        return {technology: not self.noncompliance.get(technology) for technology, _label in TechnologyChoices}

    def is_compliant_with(self, technology):
        return not self.noncompliance.get(technology)

    def policy_problems(self, technologies):
        """
        The problems of the rule, and the firewalls of the policy it is not
        compliant with.
        """
        problems = list(self.problems)
        labels = dict(TechnologyChoices)
        for technology in technologies or ():
            reasons = self.noncompliance.get(technology)
            if reasons:
                problems.append(
                    _('Not compliant with {technology}: {reasons}.').format(
                        technology=labels.get(technology, technology), reasons=', '.join(str(r) for r in reasons)
                    )
                )
        return problems

    @property
    def interface_fields(self):
        return [result for name, result in self.fields.items() if name not in ANY_FIELDS and result.values]

    def hash_content(self):
        rule = self.rule
        return {
            **rule.hash_attributes(),
            'families': sorted(self.families),
            'fields': {
                name: 'any' if result.any else sorted(value.ref for value in result.values)
                for name, result in self.fields.items()
                if result.any or result.values
            },
        }


def rule_queryset(queryset):
    """
    Rules (filter or NAT rules) with what resolve_rule() needs.
    """
    if queryset.model is NatRule:
        queryset = queryset.select_related('translated_address', 'translated_ip_address')
    return queryset.select_related('policy').prefetch_related(
        'values__member_object',
        'values__member_group',
        'values__interface__device',
        'values__vm_interface__virtual_machine',
    )


def _rule_values(rule):
    """
    (field, member field, member) of the saved values of a rule.
    """
    values = []
    for value in rule.values.all():
        member_field = value.member_field
        if member_field is not None:
            values.append((value.field, member_field, value.member))
    return values


def resolve_rule(rule, memo=None, values=None):
    """
    Resolve a FirewallRule or a NatRule. `values` replaces the saved values of the rule:
    a list of (field, member field, member), for a rule being edited.
    memo: shared with resolve_group() between calls.
    """
    if memo is None:
        memo = {}
    if values is None:
        values = _rule_values(rule)
    rule_families = rule.ip_families()

    result = RuleResult(rule=rule)
    by_field = {}
    for name, member_field, member in values:
        by_field.setdefault(name, []).append((member_field, member))

    for name in FIELD_ORDER:
        if name in ANY_FIELDS and rule.is_any(name):
            result.fields[name] = FieldResult(field=name, any=True)
            continue
        if name not in ANY_FIELDS and name not in rule.interface_fields:
            continue
        families = rule_families if name in ADDRESS_FIELDS else None
        result.fields[name] = _resolve_field(name, by_field.get(name, []), families, memo)

    _check(result, rule_families)
    if getattr(rule, 'is_nat', False):
        _check_nat(result)
    return result


def _resolve_field(name, values, families, memo):
    result = FieldResult(field=name)
    unfiltered = False
    for member_field, member in sorted(values, key=lambda value: (value[0], str(value[1]))):
        if member_field == 'member_group':
            group = resolve_group(member, families, memo)
            entries = list(group.include_entries)
            unfiltered |= bool(resolve_group(member, None, memo).include_entries)
            result.has_wildcard |= group.has_wildcard
            result.has_range |= group.has_range
            result.has_except |= group.has_except
            result.protocols |= group.protocols
            ref = ['group', group.hash]
        elif member_field == 'member_object':
            all_entries = object_entries(member)
            entries = [e for e in all_entries if families is None or e.family is None or e.family in families]
            unfiltered |= bool(all_entries)
            result.has_wildcard |= any(e.kind == 'wildcard' for e in entries)
            result.has_range |= any(e.kind == 'range' for e in entries)
            if member.type == ObjectTypeChoices.TYPE_SERVICE:
                result.protocols |= _service_protocols(member)
            ref = ['object', *sorted(e.key for e in all_entries)]
        else:
            entry = _netbox_interface_entry(member_field, member)
            entries = [entry]
            unfiltered = True
            ref = ['interface', entry.key]
        result.values.append(ValueResult(kind=member_field, obj=member, entries=entries, ref=ref))
        result.entries.extend(entries)

    if result.values and not result.entries:
        if unfiltered and families is not None:
            result.filtered = True
        else:
            result.empty = True
    return result


def _field_problems(name, field_result, result):
    """
    Problems of a field that make the rule not installed: no values, values
    that resolve to nothing, addresses of disabled IP versions only.
    """
    label = str(field_result.label).lower()
    if name in ANY_FIELDS and not field_result.values:
        result.flags.add(RuleFlagChoices.FLAG_EMPTY)
        result.problems.append(
            _('The {field} has no values: select values or "any". The rule is not installed.').format(field=label)
        )
    elif field_result.empty:
        result.flags.add(RuleFlagChoices.FLAG_EMPTY)
        result.problems.append(
            _(
                'The {field} resolves to no value (an empty group): the rule is not installed. An empty group '
                'never means "any".'
            ).format(field=label)
        )
    elif field_result.filtered:
        result.flags.add(RuleFlagChoices.FLAG_FILTERED)
        result.problems.append(
            _(
                'All addresses of the {field} are of an IP version that is disabled in the rule or in its groups: '
                'the rule is not installed.'
            ).format(field=label)
        )


def _field_flags(field_result, flags, ufw):
    """
    Flags of a field, and the reasons UFW cannot express it (added to ufw).
    """
    for present, flag, reason in (
        (field_result.has_wildcard, RuleFlagChoices.FLAG_WILDCARD, _('wildcard addresses')),
        (field_result.has_range, RuleFlagChoices.FLAG_RANGE, _('address ranges')),
        (field_result.has_except, RuleFlagChoices.FLAG_EXCEPT, _('excluded addresses (except)')),
    ):
        if present:
            flags.add(flag)
            ufw.append(reason)
    for protocol, number in field_result.protocols:
        if protocol in ('icmp', 'icmpv6'):
            flags.add(RuleFlagChoices.FLAG_ICMP)
        elif protocol == 'ip' and number not in UFW_IP_PROTOCOLS:
            flags.add(RuleFlagChoices.FLAG_IP_PROTOCOL)
    if any(value.kind in ('interface', 'vm_interface') for value in field_result.values) or any(
        entry.key.startswith(('device:', 'vm:')) for entry in field_result.entries
    ):
        flags.add(RuleFlagChoices.FLAG_NETBOX_INTERFACE)


def _check(result, rule_families):
    """
    Flags, compliance and problems of a resolved rule.
    """
    flags = result.flags
    ufw = []
    families = set(rule_families)
    for name, field_result in result.fields.items():
        if field_result.any:
            flags.add(RuleFlagChoices.FLAG_ANY)
            continue
        _field_problems(name, field_result, result)
        if name in ANY_FIELDS:
            families &= field_result.families
        _field_flags(field_result, flags, ufw)

    if RuleFlagChoices.FLAG_ICMP in flags:
        ufw.append(_('ICMP'))
    if RuleFlagChoices.FLAG_IP_PROTOCOL in flags:
        ufw.append(_('IP protocols other than ESP, AH, GRE, IGMP and IPv6'))
    if ufw:
        result.noncompliance[TechnologyChoices.TECHNOLOGY_UFW] = list(dict.fromkeys(ufw))

    result.families = frozenset(families)
    if not result.families and not (flags & {RuleFlagChoices.FLAG_EMPTY, RuleFlagChoices.FLAG_FILTERED}):
        flags.add(RuleFlagChoices.FLAG_FILTERED)
        result.problems.append(
            _(
                'The source, the destination, the service and the IPv4/IPv6 switches of the rule have no IP version '
                'in common: the rule is not installed.'
            )
        )


def _check_nat(result):
    """
    What nftables needs to install a NAT rule. UFW has no NAT.
    """
    rule = result.rule
    reasons = []
    if rule.translated_port and rule.type in PORT_NAT_TYPES:
        service = result.fields.get(RuleFieldChoices.FIELD_SERVICE)
        protocols = service.protocols if service is not None and not service.any else set()
        if not protocols or not protocols <= {('tcp', None), ('udp', None)}:
            reasons.append(_('a port translation needs a service of TCP or UDP ports only'))
    if rule.translates_address and rule.translated_value is None:
        reasons.append(_('the translated address has no IP address'))
    if reasons:
        result.noncompliance[TechnologyChoices.TECHNOLOGY_NFTABLES] = reasons
    result.noncompliance[TechnologyChoices.TECHNOLOGY_UFW] = [_('NAT')]


#
# Policies
#


def _hash(content):
    data = json.dumps(content, sort_keys=True, separators=(',', ':'), default=str)
    return hashlib.sha256(data.encode()).hexdigest()


def calculate_policy(policy, rules=None, memo=None):
    """
    Resolve the rules of a policy. Returns (rule results in rule order, the
    calculated fields of the policy). Only enabled rules make up the content
    and the compliance of the policy.
    """
    if memo is None:
        memo = {}
    if rules is None:
        rules = list(rule_queryset(policy.rules.all()))
    results = [resolve_rule(rule, memo) for rule in rules]
    enabled = [result for result in results if result.rule.enabled]

    values = {
        f'compliant_{technology}': all(result.is_compliant_with(technology) for result in enabled)
        for technology in policy.COMPLIANCE_TECHNOLOGIES
    }
    flags = set()
    for result in enabled:
        flags |= result.flags
    order = [value for value, _label in RuleFlagChoices]
    values['flags'] = sorted(flags, key=order.index)
    values['content_hash'] = _hash({
        'technologies': sorted(policy.technologies or ()),
        'rules': [result.hash_content() for result in enabled],
    })
    return results, values


def rule_values(result):
    """
    The calculated fields of a rule.
    """
    order = [value for value, _label in RuleFlagChoices]
    return {
        **{
            f'compliant_{technology}': result.is_compliant_with(technology)
            for technology in result.rule.COMPLIANCE_TECHNOLOGIES
        },
        'flags': sorted(result.flags, key=order.index),
    }


def _targets_of_groups(group_ids, memo):
    """
    {target pk: group} of the targets in the given target groups (nested
    groups expanded).
    """
    from .models import FirewallGroup

    found = {}
    for group in FirewallGroup.objects.filter(pk__in=group_ids):
        for entry in resolve_group(group, memo=memo).include_entries:
            if entry.key.startswith('target:'):
                found.setdefault(int(entry.key.split(':', 1)[1]), group)
    return found


def policy_targets(policy, memo=None):
    """
    The targets a policy is installed on: list of (target, weight, via)
    where via is the target group it comes from (None for a direct
    assignment). A target that gets the policy more than once keeps the
    lowest weight.
    """
    if memo is None:
        memo = {}
    found = {}
    group_weights = {}
    for assignment in policy.assignments.all():
        if assignment.target_id:
            found[assignment.target_id] = (assignment.weight, None)
        else:
            group_weights[assignment.target_group_id] = assignment.weight
    if group_weights:
        for target_id, group in _targets_of_groups(group_weights, memo).items():
            weight = group_weights[group.pk]
            if target_id not in found or weight < found[target_id][0]:
                found[target_id] = (weight, group)
    targets = FirewallObject.objects.filter(pk__in=found).select_related('device', 'virtual_machine')
    return sorted(
        ((target, *found[target.pk]) for target in targets),
        key=lambda item: (str(item[0]), item[0].pk),
    )


def target_policy_stack(target, assignment_model=FirewallPolicyAssignment):
    """
    The policies installed on a target, in order: list of (weight, policy,
    via) where via is the target group the assignment comes from (None for
    a direct assignment). A policy assigned more than once keeps the lowest
    weight. assignment_model: FirewallPolicyAssignment or
    NatPolicyAssignment.
    """
    from .recalc import with_parent_groups

    group_ids = with_parent_groups(
        set(FirewallGroupMember.objects.filter(member_object=target).values_list('group_id', flat=True))
    )
    assignments = assignment_model.objects.filter(target=target) | assignment_model.objects.filter(
        target_group_id__in=group_ids
    )
    stack = {}
    for assignment in assignments.select_related('policy', 'target_group'):
        current = stack.get(assignment.policy_id)
        if current is None or assignment.weight < current[0]:
            stack[assignment.policy_id] = (assignment.weight, assignment.policy, assignment.target_group)
    return sorted(stack.values(), key=lambda item: (item[0], item[1].name))


@dataclass
class TargetWarning:
    """
    Values of the interface fields of a rule that are skipped on a target
    (NetBox interfaces of other devices). ignored: the rule keeps no value
    in an interface field on this target and is not installed there.
    """

    rule: object
    target: object
    skipped: list
    ignored: bool
    key: str
    hidden: bool = False

    @property
    def text(self):
        labels = ', '.join(entry.label for entry in self.skipped[:10])
        if len(self.skipped) > 10:
            labels += ', …'
        if self.ignored:
            return _(
                'On {target}, the rule is ignored: its interfaces {interfaces} are not interfaces of the target.'
            ).format(target=self.target, interfaces=labels)
        return _('On {target}, the interfaces {interfaces} of the rule are skipped.').format(
            target=self.target, interfaces=labels
        )


def _interface_scope(target):
    if target.device_id:
        return f'device:{target.device_id}:'
    if target.virtual_machine_id:
        return f'vm:{target.virtual_machine_id}:'
    return None


def target_warnings(rule_result, target):
    """
    The TargetWarning of a rule on a target, or None.
    """
    scope = _interface_scope(target)
    skipped = []
    ignored = False
    for field_result in rule_result.interface_fields:
        kept = []
        for entry in field_result.entries:
            if entry.key.startswith('name:') or (scope and entry.key.startswith(scope)):
                kept.append(entry)
            else:
                skipped.append(entry)
        if field_result.entries and not kept:
            ignored = True
    if not skipped:
        return None
    key = _hash({'skipped': sorted(entry.key for entry in skipped), 'ignored': ignored})
    return TargetWarning(rule=rule_result.rule, target=target, skipped=skipped, ignored=ignored, key=key)


ROW_CSS = {
    'danger': 'bg-red-lt',
    'warning': 'bg-orange-lt',
}
MAX_MESSAGES = 5


class RuleRow:
    """
    A rule in the rule table of a policy: its problems and the warnings
    about its interfaces on the targets of the policy, for the current user
    (who may have hidden some warnings).

    level: 'danger' when the rule is not installed (on any target),
    'warning' when it is skipped on some targets or some of its interfaces
    are skipped, None otherwise. Disabled rules are not checked.
    """

    def __init__(self, result, technologies, targets, hidden):
        self.result = result
        self.rule = rule = result.rule
        self.problems = result.policy_problems(technologies) if rule.enabled else []
        warnings = []
        if rule.enabled:
            for target in targets:
                warning = target_warnings(result, target)
                if warning is not None:
                    warning.hidden = hidden.get((rule.pk, target.pk)) == warning.key
                    warnings.append(warning)
        self.visible_warnings = [warning for warning in warnings if not warning.hidden]
        self.hidden_warnings = [warning for warning in warnings if warning.hidden]

        ignored_everywhere = bool(targets) and sum(1 for w in warnings if w.ignored) == len(targets)
        if self.problems:
            self.level = 'danger'
        elif self.visible_warnings:
            self.level = 'danger' if ignored_everywhere else 'warning'
        else:
            self.level = None
        self.css = ROW_CSS.get(self.level, '')

        messages = [str(problem) for problem in self.problems]
        if ignored_everywhere and self.visible_warnings:
            messages.append(str(_('The rule is ignored on all targets of the policy.')))
        messages.extend(str(warning.text) for warning in self.visible_warnings[:MAX_MESSAGES])
        if len(self.visible_warnings) > MAX_MESSAGES:
            messages.append(str(_('… and {count} more targets.').format(
                count=len(self.visible_warnings) - MAX_MESSAGES
            )))
        self.messages = messages

    @property
    def flag_badges(self):
        labels = dict(RuleFlagChoices)
        return [
            {'label': labels.get(flag, flag), 'color': RuleFlagChoices.colors.get(flag, 'gray')}
            for flag in sorted(self.result.flags, key=[value for value, _label in RuleFlagChoices].index)
        ]


def hidden_warning_keys(user, rule_model, policy=None, rule=None):
    """
    {(rule pk, target pk): key} of the warnings `user` hid, for the rules of
    a policy or for one rule. rule_model: FirewallRule or NatRule.
    """
    from .models import HiddenRuleWarning

    if user is None or not user.is_authenticated:
        return {}
    field = rule_model.HIDDEN_WARNING_FIELD
    filters = {f'{field}__policy': policy} if policy is not None else {field: rule}
    return {
        (getattr(item, f'{field}_id'), item.target_id): item.key
        for item in HiddenRuleWarning.objects.filter(user=user, **filters)
    }


def policy_rule_rows(policy, user, rules=None):
    """
    Context of the page of a policy or NAT policy: the rule rows, the
    targets of the policy and the warnings for `user`.
    """
    memo = {}
    if rules is None:
        rules = list(rule_queryset(policy.rules.all()))
    results = [resolve_rule(rule, memo) for rule in rules]
    supported = set(policy.technologies or ())
    target_items = [
        {'target': target, 'weight': weight, 'via': via, 'supported': target.technology in supported}
        for target, weight, via in policy_targets(policy, memo)
    ]
    installed = [item['target'] for item in target_items if item['supported']]
    hidden = hidden_warning_keys(user, policy.rules.model, policy=policy)
    rows = [RuleRow(result, policy.technologies, installed, hidden) for result in results]
    return {
        'rule_rows': rows,
        'policy_targets': target_items,
        'skipped_targets': [item['target'] for item in target_items if not item['supported']],
        'warnings': [warning for row in rows for warning in row.visible_warnings],
        'hidden_warnings': [warning for row in rows for warning in row.hidden_warnings],
    }
