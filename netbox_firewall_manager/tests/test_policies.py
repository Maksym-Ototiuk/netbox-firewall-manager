import netaddr
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.db.models import ProtectedError
from django.test import TestCase

from dcim.models import Interface
from utilities.testing import create_test_device

from .helpers import (
    add_member,
    add_value,
    assign,
    make_address,
    make_group,
    make_interface,
    make_policy,
    make_rule,
    make_service,
    make_target,
)
from netbox_firewall_manager.filtersets import (
    FirewallGroupFilterSet,
    FirewallObjectFilterSet,
    FirewallPolicyFilterSet,
    FirewallRuleFilterSet,
)
from netbox_firewall_manager.forms import disable_noncompliant_rules
from netbox_firewall_manager.models import (
    FirewallObject,
    FirewallPolicy,
    FirewallPolicyAssignment,
    FirewallRule,
    FirewallRuleValue,
    HiddenRuleWarning,
)
from netbox_firewall_manager.recalc import recalculate_policy_revision
from netbox_firewall_manager.rules import (
    policy_rule_rows,
    policy_targets,
    resolve_rule,
    target_policy_stack,
)
from netbox_firewall_manager.utils import parse_port_ranges


def net(value):
    return netaddr.IPNetwork(value)


class PolicyModelTestCase(TestCase):

    def test_technologies_required_and_sorted(self):
        with self.assertRaises(ValidationError):
            make_policy('Empty', technologies=())
        policy = make_policy('Both', technologies=('nftables', 'ufw', 'nftables'))
        self.assertEqual(policy.technologies, ['ufw', 'nftables'])
        self.assertEqual(policy.get_technologies_display(), 'UFW, nftables')

    def test_name_unique_case_insensitive(self):
        make_policy('Web')
        with self.assertRaises(ValidationError):
            make_policy('web')

    def test_rule_positions(self):
        policy = make_policy('Web')
        first = make_rule(policy)
        second = make_rule(policy)
        explicit = make_rule(policy, position=15)
        self.assertEqual((first.position, second.position, explicit.position), (10, 20, 15))
        self.assertEqual(list(policy.rules.all()), [first, explicit, second])
        self.assertEqual(str(first), 'Web: #10')
        self.assertEqual(str(make_rule(policy, name='SSH')), 'Web: SSH')

    def test_rule_needs_an_ip_version(self):
        with self.assertRaises(ValidationError):
            make_rule(make_policy('Web'), ipv4=False, ipv6=False)

    def test_rule_values_validated(self):
        policy = make_policy('Web')
        host = make_address('Host', net('10.0.0.1/32'))
        ssh = make_service('SSH', ports=parse_port_ranges('22'))
        device = create_test_device('Device 1')
        eth0 = Interface.objects.create(device=device, name='eth0', type='1000base-t')
        rule = make_rule(policy, values=[('destination', 'member_object', host)])

        cases = (
            # "any" takes no values
            ('source', {'member_object': host}),
            # a service in an address field
            ('destination', {'member_object': ssh}),
            # an inbound rule has no outgoing interface
            ('out_interface', {'member_object': make_interface('WireGuard', 'wg0')}),
            # NetBox interfaces only in the interface fields
            ('destination', {'interface': eth0}),
            # the same value twice
            ('destination', {'member_object': host}),
            # a service group in the service field is fine, an address group is not
            ('service', {'member_group': make_group('Hosts')}),
        )
        rule.service_any = False
        rule.save()
        for field, member in cases:
            with self.subTest(field=field, member=member), self.assertRaises(ValidationError):
                add_value(rule, field, **member)

        add_value(rule, 'service', member_group=make_group('Services', type='service'))
        add_value(rule, 'in_interface', interface=eth0)
        self.assertEqual(rule.values.count(), 3)

    def test_rule_value_needs_one_member(self):
        rule = make_rule(make_policy('Web'))
        with self.assertRaises(ValidationError):
            add_value(rule, 'in_interface')
        with self.assertRaises(ValidationError):
            add_value(rule, 'in_interface', member_object=make_interface('WireGuard', 'wg0'),
                      member_group=make_group('Interfaces', type='interface'))


class PolicyAssignmentTestCase(TestCase):

    def test_target_technology_must_be_in_policy(self):
        policy = make_policy('Web', technologies=('nftables',))
        ufw_target = make_target('UFW host', technology='ufw')
        with self.assertRaises(ValidationError):
            assign(policy, target=ufw_target)
        policy.technologies = ['ufw', 'nftables']
        policy.save()
        assign(policy, target=ufw_target)

    def test_target_or_group(self):
        policy = make_policy('Web')
        target = make_target('Server')
        group = make_group('Servers', type='target')
        with self.assertRaises(ValidationError):
            assign(policy)
        with self.assertRaises(ValidationError):
            assign(policy, target=target, target_group=group)
        with self.assertRaises(ValidationError):
            assign(policy, target_group=make_group('Hosts'))
        with self.assertRaises(ValidationError):
            assign(policy, target=make_address('Host', net('10.0.0.1/32')))
        assign(policy, target_group=group)
        with self.assertRaises(ValidationError):
            assign(policy, target_group=group)

    def test_weight_range(self):
        policy = make_policy('Web')
        target = make_target('Server')
        for weight in (0, 65536):
            with self.subTest(weight=weight), self.assertRaises(ValidationError):
                assign(policy, weight=weight, target=target)
        self.assertEqual(assign(policy, weight=65535, target=target).weight, 65535)

    def test_policy_targets_and_stack(self):
        a = make_target('A', address='192.0.2.1/32')
        b = make_target('B', technology='ufw', address='192.0.2.2/32')
        servers = make_group('Servers', type='target')
        all_targets = make_group('All', type='target')
        add_member(servers, member_object=a)
        add_member(servers, member_object=b)
        add_member(all_targets, member_group=servers)
        base = make_policy('Base', technologies=('ufw', 'nftables'))
        web = make_policy('Web')
        assign(base, weight=100, target_group=all_targets)
        assign(base, weight=50, target=a)
        assign(web, weight=2000, target=a)
        assign(web, weight=10, target_group=servers)

        self.assertEqual(policy_targets(base), [(a, 50, None), (b, 100, all_targets)])
        self.assertEqual(target_policy_stack(a), [(10, web, servers), (50, base, None)])
        self.assertEqual(target_policy_stack(b), [(10, web, servers), (100, base, all_targets)])

        # Web is written for nftables: it is not installed on the UFW target B
        context = policy_rule_rows(web, None)
        self.assertEqual(context['skipped_targets'], [b])
        self.assertEqual([item['target'] for item in context['policy_targets']], [a, b])

    def test_protected(self):
        target = make_target('Server')
        group = make_group('Servers', type='target')
        policy = make_policy('Web')
        assign(policy, target=target)
        assign(policy, target_group=group)
        with self.assertRaises(ProtectedError):
            target.delete()
        with self.assertRaises(ProtectedError):
            group.delete()

    def test_policy_deletion_cascades(self):
        policy = make_policy('Web')
        host = make_address('Host', net('10.0.0.1/32'))
        make_rule(policy, values=[('source', 'member_object', host)])
        assign(policy, target=make_target('Server'))
        policy.delete()
        self.assertFalse(FirewallRule.objects.exists())
        self.assertFalse(FirewallRuleValue.objects.exists())
        self.assertFalse(FirewallPolicyAssignment.objects.exists())
        self.assertTrue(FirewallObject.objects.filter(pk=host.pk).exists())


class RuleValueProtectionTestCase(TestCase):

    def test_values_protected(self):
        host = make_address('Host', net('10.0.0.1/32'))
        group = make_group('Hosts')
        device = create_test_device('Device 1')
        eth0 = Interface.objects.create(device=device, name='eth0', type='1000base-t')
        make_rule(make_policy('Web'), values=[
            ('source', 'member_object', host),
            ('destination', 'member_group', group),
            ('in_interface', 'interface', eth0),
        ])
        for obj in (host, group, eth0, device):
            with self.subTest(obj=obj), self.assertRaises(ProtectedError):
                obj.delete()


class RuleResolutionTestCase(TestCase):

    def test_any(self):
        result = resolve_rule(make_rule(make_policy('Web')))
        self.assertEqual(result.flags, {'any'})
        self.assertEqual(result.problems, [])
        self.assertTrue(result.is_compliant_with('ufw'))
        self.assertEqual(result.families, frozenset({4, 6}))

    def test_ufw_noncompliance(self):
        policy = make_policy('Web')
        wildcard = make_address('Wildcard', net('10.0.0.1/32'), address_type='wildcard', wildcard_mask='0.0.255.0')
        address_range = make_address(
            'Range', net('10.0.0.10/32'), address_type='range', end_address=net('10.0.0.20/32')
        )
        excluded = make_group('Excluded')
        add_member(excluded, member_object=make_address('Network', net('10.1.0.0/16'), address_type='network'))
        add_member(excluded, excluded=True, member_object=make_address('Host', net('10.1.0.1/32')))
        cases = (
            ('source', 'member_object', wildcard, 'wildcard'),
            ('destination', 'member_object', address_range, 'range'),
            ('destination', 'member_group', excluded, 'except'),
            ('service', 'member_object', make_service('Ping', service_type='icmp', icmp_type=8), 'icmp'),
            ('service', 'member_object', make_service('SCTP', service_type='ip', ip_protocol=132), 'ip-protocol'),
        )
        for field, member_field, member, flag in cases:
            with self.subTest(flag=flag):
                result = resolve_rule(make_rule(policy, values=[(field, member_field, member)]))
                self.assertIn(flag, result.flags)
                self.assertFalse(result.is_compliant_with('ufw'))
                self.assertTrue(result.is_compliant_with('nftables'))
                self.assertEqual(result.problems, [])

        # IP protocols UFW knows by name are compliant
        gre = make_service('GRE', service_type='ip', ip_protocol=47)
        result = resolve_rule(make_rule(policy, values=[('service', 'member_object', gre)]))
        self.assertTrue(result.is_compliant_with('ufw'))

    def test_field_without_values(self):
        result = resolve_rule(make_rule(make_policy('Web'), source_any=False))
        self.assertIn('empty', result.flags)
        self.assertEqual(len(result.problems), 1)

    def test_empty_group_is_not_any(self):
        result = resolve_rule(make_rule(make_policy('Web'), values=[('source', 'member_group', make_group('Empty'))]))
        self.assertIn('empty', result.flags)
        self.assertIn('never means "any"', str(result.problems[0]))

    def test_ip_version_filter(self):
        policy = make_policy('Web')
        host6 = make_address('Host 6', net('2001:db8::1/128'))
        host4 = make_address('Host 4', net('10.0.0.1/32'))

        result = resolve_rule(make_rule(policy, ipv6=False, values=[('source', 'member_object', host6)]))
        self.assertIn('filtered', result.flags)
        self.assertEqual(len(result.problems), 1)

        result = resolve_rule(make_rule(policy, values=[
            ('source', 'member_object', host6), ('source', 'member_object', host4),
        ]))
        self.assertEqual(result.families, frozenset({4, 6}))

        result = resolve_rule(make_rule(policy, values=[
            ('source', 'member_object', host4), ('destination', 'member_object', host6),
        ]))
        self.assertIn('filtered', result.flags)

        ping6 = make_service('Ping 6', service_type='icmpv6', icmp_type=128)
        result = resolve_rule(make_rule(policy, ipv6=False, values=[('service', 'member_object', ping6)]))
        self.assertIn('filtered', result.flags)
        result = resolve_rule(make_rule(policy, values=[('service', 'member_object', ping6)]))
        self.assertEqual(result.families, frozenset({6}))
        self.assertEqual(result.problems, [])

    def test_interfaces(self):
        policy = make_policy('Web')
        device = create_test_device('Device 1')
        eth0 = Interface.objects.create(device=device, name='eth0', type='1000base-t')
        wg0 = make_interface('WireGuard', 'wg0')

        result = resolve_rule(make_rule(policy, direction='forward', values=[
            ('in_interface', 'interface', eth0), ('out_interface', 'member_object', wg0),
        ]))
        self.assertIn('netbox-interface', result.flags)
        self.assertEqual(
            {name: [entry.key for entry in field.entries] for name, field in result.fields.items() if field.entries},
            {'in_interface': [f'device:{device.pk}:eth0'], 'out_interface': ['name:wg0']},
        )
        self.assertTrue(result.is_compliant_with('ufw'))

        # No interface values: any interface
        result = resolve_rule(make_rule(policy, direction='out'))
        self.assertEqual(list(result.fields), ['source', 'destination', 'service', 'out_interface'])
        self.assertEqual(result.problems, [])


class PolicyRecalculationTestCase(TestCase):

    def test_content_hash_and_pending(self):
        nested = make_group('Nested')
        add_member(nested, member_object=make_address('Host 1', net('10.0.0.1/32')))
        servers = make_group('Servers')
        add_member(servers, member_group=nested)
        with self.captureOnCommitCallbacks(execute=True):
            policy = make_policy('Web')
            make_rule(policy, values=[('destination', 'member_group', servers)])
        policy.refresh_from_db()
        self.assertTrue(policy.content_hash)
        self.assertTrue(policy.pending)

        policy = recalculate_policy_revision(policy)
        self.assertFalse(policy.pending)
        self.assertIsNotNone(policy.recalculated)
        revision = policy.revision_hash

        # A change in a nested group changes the content
        with self.captureOnCommitCallbacks(execute=True):
            add_member(nested, member_object=make_address('Host 2', net('10.0.0.2/32')))
        policy.refresh_from_db()
        self.assertNotEqual(policy.content_hash, revision)
        self.assertTrue(policy.pending)
        self.assertEqual(
            FirewallPolicy.objects.filter(pk=policy.pk).values_list('revision_hash', flat=True).get(), revision
        )

    def test_disabled_rules_are_not_content(self):
        ping = make_service('Ping', service_type='icmp', icmp_type=8)
        with self.captureOnCommitCallbacks(execute=True):
            policy = make_policy('Web')
            make_rule(policy)
        policy.refresh_from_db()
        before = policy.content_hash

        with self.captureOnCommitCallbacks(execute=True):
            rule = make_rule(policy, enabled=False, values=[('service', 'member_object', ping)])
        policy.refresh_from_db()
        rule.refresh_from_db()
        self.assertEqual(policy.content_hash, before)
        self.assertTrue(policy.compliant_ufw)
        self.assertEqual(policy.flags, ['any'])
        # The rule itself is calculated
        self.assertFalse(rule.compliant_ufw)
        self.assertEqual(rule.flags, ['any', 'icmp'])

        with self.captureOnCommitCallbacks(execute=True):
            rule.enabled = True
            rule.save()
        policy.refresh_from_db()
        self.assertNotEqual(policy.content_hash, before)
        self.assertFalse(policy.compliant_ufw)
        self.assertTrue(policy.compliant)
        self.assertEqual(policy.flags, ['any', 'icmp'])

    def test_object_change(self):
        host = make_address('Host', net('10.0.0.1/32'))
        with self.captureOnCommitCallbacks(execute=True):
            policy = make_policy('Web')
            make_rule(policy, values=[('source', 'member_object', host)])
        before = FirewallPolicy.objects.get(pk=policy.pk).content_hash

        with self.captureOnCommitCallbacks(execute=True):
            host.address = net('10.0.0.2/32')
            host.save()
        self.assertNotEqual(FirewallPolicy.objects.get(pk=policy.pk).content_hash, before)

    def test_netbox_interface_renamed(self):
        device = create_test_device('Device 1')
        eth0 = Interface.objects.create(device=device, name='eth0', type='1000base-t')
        with self.captureOnCommitCallbacks(execute=True):
            policy = make_policy('Web')
            make_rule(policy, values=[('in_interface', 'interface', eth0)])
        before = FirewallPolicy.objects.get(pk=policy.pk).content_hash

        with self.captureOnCommitCallbacks(execute=True):
            eth0.name = 'eth1'
            eth0.save()
        self.assertNotEqual(FirewallPolicy.objects.get(pk=policy.pk).content_hash, before)

    def test_technology_added(self):
        ping = make_service('Ping', service_type='icmp', icmp_type=8)
        with self.captureOnCommitCallbacks(execute=True):
            policy = make_policy('Web')
            rule = make_rule(policy, values=[('service', 'member_object', ping)])
            compliant = make_rule(policy)
        policy.refresh_from_db()
        before = policy.content_hash

        policy.technologies = ['ufw', 'nftables']
        policy.full_clean()
        with self.captureOnCommitCallbacks(execute=True):
            policy.save()
            self.assertEqual(disable_noncompliant_rules(policy), [rule])
        rule.refresh_from_db()
        compliant.refresh_from_db()
        self.assertFalse(rule.enabled)
        self.assertTrue(compliant.enabled)
        policy.refresh_from_db()
        self.assertNotEqual(policy.content_hash, before)
        self.assertTrue(policy.compliant)

        # A rule that is not compliant cannot be enabled
        rule.enabled = True
        with self.assertRaises(ValidationError):
            rule.full_clean()


class RuleWarningTestCase(TestCase):

    @classmethod
    def setUpTestData(cls):
        cls.user = get_user_model().objects.create_user(username='user')
        cls.device1 = create_test_device('Device 1')
        cls.device2 = create_test_device('Device 2')
        cls.eth0 = Interface.objects.create(device=cls.device1, name='eth0', type='1000base-t')
        cls.target1 = make_target('Target 1', address='192.0.2.1/32', device=cls.device1)
        cls.target2 = make_target('Target 2', address='192.0.2.2/32', device=cls.device2)
        cls.policy = make_policy('Web')
        assign(cls.policy, target=cls.target1)
        assign(cls.policy, target=cls.target2)

    def rows(self):
        return policy_rule_rows(self.policy, self.user)

    def test_interface_of_another_device(self):
        rule = make_rule(self.policy, values=[('in_interface', 'interface', self.eth0)])
        row = self.rows()['rule_rows'][0]
        self.assertEqual([warning.target for warning in row.visible_warnings], [self.target2])
        warning = row.visible_warnings[0]
        self.assertTrue(warning.ignored)
        self.assertIn('is ignored', str(warning.text))
        self.assertEqual((row.level, row.css), ('warning', 'bg-orange-lt'))

        # With an interface object, the rule keeps a value on Target 2: eth0 is only skipped there
        add_value(rule, 'in_interface', member_object=make_interface('WireGuard', 'wg0'))
        row = self.rows()['rule_rows'][0]
        self.assertFalse(row.visible_warnings[0].ignored)
        self.assertNotEqual(row.visible_warnings[0].key, warning.key)

    def test_ignored_on_all_targets(self):
        FirewallPolicyAssignment.objects.filter(target=self.target1).delete()
        make_rule(self.policy, values=[('in_interface', 'interface', self.eth0)])
        row = self.rows()['rule_rows'][0]
        self.assertEqual(row.level, 'danger')
        self.assertIn('ignored on all targets', ' '.join(row.messages))

    def test_hidden_per_user(self):
        rule = make_rule(self.policy, values=[('in_interface', 'interface', self.eth0)])
        warning = self.rows()['warnings'][0]
        HiddenRuleWarning.objects.create(user=self.user, rule=rule, target=self.target2, key=warning.key)

        context = self.rows()
        self.assertEqual(context['warnings'], [])
        self.assertEqual(len(context['hidden_warnings']), 1)
        self.assertIsNone(context['rule_rows'][0].level)
        # Other users still see it
        other = get_user_model().objects.create_user(username='other')
        self.assertEqual(len(policy_rule_rows(self.policy, other)['warnings']), 1)

        # A new conflict shows the warning again
        eth1 = Interface.objects.create(device=self.device1, name='eth1', type='1000base-t')
        add_value(rule, 'in_interface', interface=eth1)
        self.assertEqual(len(self.rows()['warnings']), 1)

    def test_problems_and_disabled_rules(self):
        make_rule(self.policy, values=[('source', 'member_group', make_group('Empty'))])
        make_rule(self.policy, enabled=False, values=[('in_interface', 'interface', self.eth0)])
        empty, disabled = self.rows()['rule_rows']
        self.assertEqual((empty.level, empty.css), ('danger', 'bg-red-lt'))
        self.assertEqual(disabled.level, None)
        self.assertEqual(disabled.visible_warnings, [])

    def test_ufw_target_not_checked(self):
        # Targets of firewalls the policy is not written for get no warnings: the policy is not installed there
        FirewallPolicyAssignment.objects.filter(target=self.target2).delete()
        ufw_target = make_target('UFW', technology='ufw', address='192.0.2.3/32', device=self.device2)
        group = make_group('UFW targets', type='target')
        add_member(group, member_object=ufw_target)
        assign(self.policy, target_group=group)
        make_rule(self.policy, values=[('in_interface', 'interface', self.eth0)])
        context = self.rows()
        self.assertEqual(context['warnings'], [])
        self.assertEqual(context['skipped_targets'], [ufw_target])


class PolicyFilterSetTestCase(TestCase):

    @classmethod
    def setUpTestData(cls):
        cls.host = make_address('Host', net('10.0.0.1/32'))
        cls.unused = make_address('Unused', net('10.0.0.2/32'))
        cls.child = make_group('Child')
        cls.parent = make_group('Parent')
        add_member(cls.parent, member_group=cls.child)
        cls.ping = make_service('Ping', service_type='icmp', icmp_type=8)
        cls.target = make_target('Server')
        with cls.captureOnCommitCallbacks(execute=True):
            cls.web = make_policy('Web')
            cls.mgmt = make_policy('Mgmt')
            cls.rule = make_rule(cls.web, values=[
                ('source', 'member_object', cls.host), ('destination', 'member_group', cls.parent),
            ])
            make_rule(cls.mgmt, values=[('service', 'member_object', cls.ping)])
        assign(cls.mgmt, target=cls.target)
        recalculate_policy_revision(cls.web)

    def filter(self, filterset, **params):
        return set(filterset(params, filterset.Meta.model.objects.all()).qs)

    def test_policy_filters(self):
        self.assertEqual(self.filter(FirewallPolicyFilterSet, pending=True), {self.mgmt})
        self.assertEqual(self.filter(FirewallPolicyFilterSet, is_assigned=True), {self.mgmt})
        self.assertEqual(self.filter(FirewallPolicyFilterSet, compliant_ufw=False), {self.mgmt})
        self.assertEqual(self.filter(FirewallPolicyFilterSet, flags=['icmp']), {self.mgmt})
        self.assertEqual(self.filter(FirewallPolicyFilterSet, technologies=['nftables']), {self.web, self.mgmt})
        # The policies that use a group, directly or through a parent group
        self.assertEqual(self.filter(FirewallPolicyFilterSet, group_id=[self.child.pk]), {self.web})
        self.assertEqual(self.filter(FirewallPolicyFilterSet, object_id=[self.host.pk]), {self.web})
        self.assertEqual(self.filter(FirewallPolicyFilterSet, target_id=[self.target.pk]), {self.mgmt})

    def test_rule_filters(self):
        self.assertEqual(self.filter(FirewallRuleFilterSet, object_id=[self.host.pk]), {self.rule})
        self.assertEqual(self.filter(FirewallRuleFilterSet, group_id=[self.child.pk]), {self.rule})
        self.assertEqual(self.filter(FirewallRuleFilterSet, policy_id=[self.web.pk]), {self.rule})

    def test_used_by_rules_and_assignments(self):
        used = self.filter(FirewallObjectFilterSet, is_used=True)
        self.assertIn(self.host, used)
        self.assertIn(self.ping, used)
        self.assertIn(self.target, used)
        self.assertNotIn(self.unused, used)
        self.assertEqual(self.filter(FirewallGroupFilterSet, is_used=True), {self.child, self.parent})
