import netaddr
from django.test import override_settings
from django.urls import reverse

from dcim.models import Interface
from utilities.testing import ViewTestCases, create_tags, create_test_device, post_data

from .custom import ModelViewTestCase
from .helpers import (
    add_member,
    assign,
    make_address,
    make_group,
    make_interface,
    make_policy,
    make_rule,
    make_service,
    make_target,
)
from netbox_firewall_manager.models import (
    FirewallPolicy,
    FirewallPolicyAssignment,
    FirewallRule,
    HiddenRuleWarning,
)
from netbox_firewall_manager.rules import policy_rule_rows
from netbox_firewall_manager.utils import parse_port_ranges


def net(value):
    return netaddr.IPNetwork(value)


class FirewallPolicyViewTestCase(ModelViewTestCase, ViewTestCases.PrimaryObjectViewTestCase):
    model = FirewallPolicy

    @classmethod
    def setUpTestData(cls):
        host = make_address('Host', net('10.0.0.1/32'))
        servers = make_group('Servers')
        add_member(servers, member_object=host)
        policies = [make_policy('Policy 1'), make_policy('Policy 2'), make_policy('Policy 3')]
        make_rule(policies[0], name='Web', values=[('destination', 'member_group', servers)])
        make_rule(policies[0], values=[('source', 'member_object', host)], enabled=False)
        assign(policies[0], target=make_target('Server'))
        tags = create_tags('Alpha', 'Bravo', 'Charlie')

        cls.form_data = {
            'name': 'Policy X',
            'technologies': ['ufw', 'nftables'],
            'description': 'New policy',
            'tags': [t.pk for t in tags],
        }
        cls.csv_data = (
            'name,technologies,description',
            'Policy 4,nftables,',
            'Policy 5,"ufw,nftables",Both',
            'Policy 6,ufw,',
        )
        cls.csv_update_data = (
            'id,name,description',
            f'{policies[0].pk},Policy 7,New description 7',
            f'{policies[1].pk},Policy 8,New description 8',
            f'{policies[2].pk},Policy 9,New description 9',
        )
        cls.bulk_edit_data = {
            'description': 'New description',
        }

    def test_detail_view_with_rules(self):
        self.add_permissions('netbox_firewall_manager.view_firewallpolicy')
        policy = FirewallPolicy.objects.get(name='Policy 1')
        response = self.client.get(policy.get_absolute_url())
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'Rules')
        self.assertContains(response, 'Web')
        self.assertContains(response, 'Servers')
        self.assertContains(response, 'Assignments')
        self.assertContains(response, 'Server')
        # The button needs the permission to change the policy
        self.assertNotContains(response, 'Recalculate now')
        self.add_permissions('netbox_firewall_manager.change_firewallpolicy')
        response = self.client.get(policy.get_absolute_url())
        self.assertContains(response, 'Recalculate now')

    def test_recalculate(self):
        policy = FirewallPolicy.objects.get(name='Policy 1')
        policy.content_hash = 'a' * 64
        policy.save()
        url = reverse('plugins:netbox_firewall_manager:firewallpolicy_recalculate', kwargs={'pk': policy.pk})
        self.add_permissions('netbox_firewall_manager.view_firewallpolicy')
        self.assertHttpStatus(self.client.post(url), 403)

        self.add_permissions('netbox_firewall_manager.change_firewallpolicy')
        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(url)
        self.assertRedirects(response, policy.get_absolute_url(), fetch_redirect_response=False)
        policy.refresh_from_db()
        self.assertFalse(policy.pending)
        self.assertNotEqual(policy.content_hash, 'a' * 64)
        self.assertIsNotNone(policy.recalculated)

    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_adding_firewall_disables_noncompliant_rules(self):
        policy = make_policy('Mgmt')
        ping = make_service('Ping', service_type='icmp', icmp_type=8)
        with self.captureOnCommitCallbacks(execute=True):
            rule = make_rule(policy, values=[('service', 'member_object', ping)])
        self.add_permissions('netbox_firewall_manager.change_firewallpolicy')
        data = {'name': 'Mgmt', 'technologies': ['ufw', 'nftables']}
        response = self.client.post(self._get_url('edit', policy), data, follow=True)
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'Disabled 1 rule that is not compliant')
        rule.refresh_from_db()
        self.assertFalse(rule.enabled)

    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_firewall_of_assigned_target_kept(self):
        policy = FirewallPolicy.objects.get(name='Policy 1')
        self.add_permissions('netbox_firewall_manager.change_firewallpolicy')
        response = self.client.post(self._get_url('edit', policy), {'name': 'Policy 1', 'technologies': ['ufw']})
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'assigned to targets that use other firewalls')
        policy.refresh_from_db()
        self.assertEqual(policy.technologies, ['nftables'])

    def test_list_pending(self):
        self.add_permissions('netbox_firewall_manager.view_firewallpolicy')
        policy = FirewallPolicy.objects.get(name='Policy 1')
        FirewallPolicy.objects.filter(pk=policy.pk).update(content_hash='a' * 64)
        response = self.client.get(f'{self._get_url("list")}?pending=true')
        self.assertContains(response, 'Policy 1')
        self.assertNotContains(response, 'Policy 2')


class FirewallRuleViewTestCase(ModelViewTestCase, ViewTestCases.PrimaryObjectViewTestCase):
    model = FirewallRule

    @classmethod
    def setUpTestData(cls):
        cls.policy = make_policy('Web')
        cls.host = make_address('Host', net('10.0.0.1/32'))
        cls.web = make_service('HTTP', ports=parse_port_ranges('80'))
        cls.services = make_group('Services', type='service')
        cls.wg0 = make_interface('WireGuard', 'wg0')
        rules = [
            make_rule(cls.policy, name='Rule 1', values=[('destination', 'member_object', cls.host)]),
            make_rule(cls.policy, name='Rule 2'),
            make_rule(cls.policy, name='Rule 3', direction='out'),
        ]
        tags = create_tags('Alpha', 'Bravo', 'Charlie')

        cls.form_data = {
            'policy': cls.policy.pk,
            'name': 'Rule X',
            'enabled': True,
            'direction': 'in',
            'action': 'deny',
            'log': True,
            'ipv4': True,
            'ipv6': False,
            'source_any': True,
            'destination_objects': [cls.host.pk],
            'service_objects': [cls.web.pk],
            'in_interface_objects': [cls.wg0.pk],
            'description': 'New rule',
            'tags': [t.pk for t in tags],
        }
        cls.csv_data = (
            'policy,name,direction,action,source_any,destination_any,destination_objects,service_any',
            f'Web,Rule 4,in,allow,true,false,{cls.host.pk},true',
            'Web,Rule 5,out,deny,true,true,,true',
            f'Web,Rule 6,forward,reject,true,false,"{cls.host.pk}",true',
        )
        cls.csv_update_data = (
            'id,name,description',
            f'{rules[0].pk},Rule 7,New description 7',
            f'{rules[1].pk},Rule 8,New description 8',
            f'{rules[2].pk},Rule 9,New description 9',
        )
        cls.bulk_edit_data = {
            'action': 'reject',
            'description': 'New description',
        }

    def values(self, rule):
        return sorted((value.field, value.member_field, str(value.member)) for value in rule.values.all())

    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_values_saved(self):
        self.add_permissions('netbox_firewall_manager.add_firewallrule', 'netbox_firewall_manager.change_firewallrule')
        response = self.client.post(self._get_url('add'), post_data(self.form_data))
        self.assertHttpStatus(response, 302)
        rule = FirewallRule.objects.get(name='Rule X')
        self.assertEqual(self.values(rule), [
            ('destination', 'member_object', 'Host'),
            ('in_interface', 'member_object', 'WireGuard'),
            ('service', 'member_object', 'HTTP'),
        ])

        # Outbound: the incoming interface is dropped, the other values are replaced
        data = {**self.form_data, 'direction': 'out', 'destination_objects': [], 'destination_any': True,
                'service_objects': [], 'service_groups': [self.services.pk], 'out_interface_objects': [self.wg0.pk]}
        response = self.client.post(self._get_url('edit', rule), post_data(data))
        self.assertHttpStatus(response, 302)
        rule.refresh_from_db()
        self.assertTrue(rule.destination_any)
        self.assertEqual(self.values(rule), [
            ('out_interface', 'member_object', 'WireGuard'),
            ('service', 'member_group', 'Services'),
        ])

    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_any_or_values(self):
        self.add_permissions('netbox_firewall_manager.add_firewallrule')
        response = self.client.post(self._get_url('add'), post_data({**self.form_data, 'destination_any': True}))
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'not both')
        response = self.client.post(self._get_url('add'), post_data({**self.form_data, 'source_any': False}))
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'Select values or &quot;any&quot; for the source.')
        self.assertFalse(FirewallRule.objects.filter(name='Rule X').exists())

    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_compliance_checked(self):
        self.policy.technologies = ['ufw', 'nftables']
        self.policy.save()
        ping = make_service('Ping', service_type='icmp', icmp_type=8)
        self.add_permissions('netbox_firewall_manager.add_firewallrule')
        data = {**self.form_data, 'service_objects': [ping.pk]}
        response = self.client.post(self._get_url('add'), post_data(data))
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'Not compliant with UFW: ICMP.')
        self.assertFalse(FirewallRule.objects.filter(name='Rule X').exists())

        # A disabled rule can have values UFW cannot express
        response = self.client.post(self._get_url('add'), post_data({**data, 'enabled': False}))
        self.assertHttpStatus(response, 302)
        self.assertFalse(FirewallRule.objects.get(name='Rule X').enabled)

    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_form_by_direction(self):
        self.add_permissions('netbox_firewall_manager.add_firewallrule')
        response = self.client.get(f'{self._get_url("add")}?direction=forward')
        self.assertContains(response, 'name="in_interface_objects"')
        self.assertContains(response, 'name="out_interface_interfaces"')
        response = self.client.get(f'{self._get_url("add")}?direction=in')
        self.assertContains(response, 'name="in_interface_objects"')
        self.assertNotContains(response, 'name="out_interface_objects"')

    def test_import_keeps_values(self):
        self.add_permissions('netbox_firewall_manager.add_firewallrule', 'netbox_firewall_manager.change_firewallrule')
        rule = FirewallRule.objects.get(name='Rule 1')
        data = {'data': f'id,name\n{rule.pk},Renamed', 'format': 'csv', 'csv_delimiter': ','}
        response = self.client.post(self._get_url('bulk_import'), data)
        self.assertHttpStatus(response, 302)
        rule.refresh_from_db()
        self.assertEqual(rule.name, 'Renamed')
        self.assertEqual(self.values(rule), [('destination', 'member_object', 'Host')])

    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_import_values_without_any_column(self):
        self.add_permissions('netbox_firewall_manager.add_firewallrule', 'netbox_firewall_manager.change_firewallrule')
        rule = FirewallRule.objects.get(name='Rule 2')
        self.assertTrue(rule.destination_any)
        data = {'data': f'id,destination_objects\n{rule.pk},{self.host.pk}', 'format': 'csv', 'csv_delimiter': ','}
        response = self.client.post(self._get_url('bulk_import'), data)
        self.assertHttpStatus(response, 302)
        rule.refresh_from_db()
        self.assertFalse(rule.destination_any)
        self.assertEqual(self.values(rule), [('destination', 'member_object', 'Host')])

        # Direction changed: the values of the interface fields it does not have are removed
        rule = FirewallRule.objects.get(name='Rule 3')
        rule.direction = 'forward'
        rule.save()
        add_value = FirewallRule.values.rel.related_model
        add_value.objects.create(rule=rule, field='in_interface', member_object=self.wg0)
        add_value.objects.create(rule=rule, field='out_interface', member_object=self.wg0)
        data = {'data': f'id,direction\n{rule.pk},out', 'format': 'csv', 'csv_delimiter': ','}
        self.assertHttpStatus(self.client.post(self._get_url('bulk_import'), data), 302)
        self.assertEqual(self.values(rule), [('out_interface', 'member_object', 'WireGuard')])

    def test_detail_view_with_values(self):
        device = create_test_device('Device 1')
        eth0 = Interface.objects.create(device=device, name='eth0', type='1000base-t')
        rule = make_rule(self.policy, name='Uplink', values=[('in_interface', 'interface', eth0)])
        assign(self.policy, target=make_target('Server'))
        self.add_permissions('netbox_firewall_manager.view_firewallrule')
        response = self.client.get(rule.get_absolute_url())
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'eth0 (Device 1)')
        # The target is not Device 1: the rule is ignored on it
        self.assertContains(response, 'the rule is ignored')


class FirewallPolicyAssignmentViewTestCase(
    ModelViewTestCase,
    ViewTestCases.GetObjectChangelogViewTestCase,
    ViewTestCases.CreateObjectViewTestCase,
    ViewTestCases.EditObjectViewTestCase,
    ViewTestCases.DeleteObjectViewTestCase,
    ViewTestCases.ListObjectsViewTestCase,
    ViewTestCases.BulkImportObjectsViewTestCase,
    ViewTestCases.BulkEditObjectsViewTestCase,
    ViewTestCases.BulkDeleteObjectsViewTestCase,
):
    model = FirewallPolicyAssignment

    @classmethod
    def setUpTestData(cls):
        # The page of an assignment is the page of its policy
        policies = [make_policy(f'Policy {i}') for i in range(1, 4)]
        other = make_policy('Mgmt', technologies=('ufw', 'nftables'))
        targets = [make_target(f'Target {i}', address=f'192.0.2.{i}/32') for i in range(1, 5)]
        group = make_group('Servers', type='target')
        assignments = [
            assign(policies[0], target=targets[0]),
            assign(policies[1], target=targets[1]),
            assign(policies[2], target_group=group),
        ]
        tags = create_tags('Alpha', 'Bravo', 'Charlie')

        cls.form_data = {
            'policy': other.pk,
            'target': targets[3].pk,
            'weight': 500,
            'tags': [t.pk for t in tags],
        }
        cls.csv_data = (
            'policy,target,target_group,weight',
            f'Mgmt,{targets[0].pk},,100',
            f'Mgmt,{targets[1].pk},,200',
            'Mgmt,,Servers,300',
        )
        cls.csv_update_data = (
            'id,weight',
            f'{assignments[0].pk},10',
            f'{assignments[1].pk},20',
            f'{assignments[2].pk},30',
        )
        cls.bulk_edit_data = {
            'weight': 2000,
        }

    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_target_technology_checked(self):
        self.add_permissions('netbox_firewall_manager.add_firewallpolicyassignment')
        ufw = make_target('UFW', technology='ufw', address='192.0.2.9/32')
        policy = FirewallPolicy.objects.get(name='Policy 1')
        response = self.client.post(self._get_url('add'), {'policy': policy.pk, 'target': ufw.pk, 'weight': 1000})
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'Add UFW to the firewalls of the policy first.')


@override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
class RuleWarningViewTestCase(ModelViewTestCase):
    model = FirewallRule

    @classmethod
    def setUpTestData(cls):
        device = create_test_device('Device 1')
        eth0 = Interface.objects.create(device=device, name='eth0', type='1000base-t')
        cls.target = make_target('Server', device=create_test_device('Device 2'))
        cls.policy = make_policy('Web')
        cls.rule = make_rule(cls.policy, name='Uplink', values=[('in_interface', 'interface', eth0)])
        assign(cls.policy, target=cls.target)

    def test_hide_and_show(self):
        response = self.client.get(self.policy.get_absolute_url())
        self.assertContains(response, "Don't show again")
        # Ignored on the only target of the policy
        self.assertContains(response, 'ignored on all targets')
        warning = policy_rule_rows(self.policy, self.user)['warnings'][0]

        url = reverse('plugins:netbox_firewall_manager:firewallrule_hide_warning', kwargs={'pk': self.rule.pk})
        response = self.client.post(url, {'target': self.target.pk, 'key': warning.key,
                                          'return_url': self.policy.get_absolute_url()})
        self.assertRedirects(response, self.policy.get_absolute_url(), fetch_redirect_response=False)
        self.assertEqual(HiddenRuleWarning.objects.get(user=self.user).key, warning.key)
        response = self.client.get(self.policy.get_absolute_url())
        self.assertNotContains(response, "Don't show again")
        self.assertContains(response, '1 hidden warning')

        url = reverse('plugins:netbox_firewall_manager:firewallrule_show_warning', kwargs={'pk': self.rule.pk})
        self.client.post(url, {'target': self.target.pk, 'return_url': 'https://example.com/'})
        self.assertFalse(HiddenRuleWarning.objects.exists())

    def test_needs_view_permission_on_rule(self):
        url = reverse('plugins:netbox_firewall_manager:firewallrule_hide_warning', kwargs={'pk': self.rule.pk})
        with override_settings(EXEMPT_VIEW_PERMISSIONS=[]):
            response = self.client.post(url, {'target': self.target.pk, 'key': 'x'})
        self.assertHttpStatus(response, 404)
        self.assertFalse(HiddenRuleWarning.objects.exists())


@override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
class PolicyPanelsViewTestCase(ModelViewTestCase):
    model = FirewallPolicy

    def test_group_pending_policies(self):
        group = make_group('Servers')
        add_member(group, member_object=make_address('Host', net('10.0.0.1/32')))
        with self.captureOnCommitCallbacks(execute=True):
            policy = make_policy('Web')
            make_rule(policy, values=[('destination', 'member_group', group)])
        response = self.client.get(group.get_absolute_url())
        self.assertContains(response, '1 policy waits for recalculation')
        self.assertContains(response, f'group_id={group.pk}')
        # The group is used by the rule
        self.assertContains(response, 'Web: #10')

    def test_target_policies(self):
        target = make_target('Server')
        group = make_group('All', type='target')
        add_member(group, member_object=target)
        assign(make_policy('Base'), weight=10, target_group=group)
        assign(make_policy('Web'), weight=20, target=target)
        assign(make_policy('UFW only', technologies=('ufw',)), weight=30, target_group=group)
        response = self.client.get(target.get_absolute_url())
        self.assertHttpStatus(response, 200)
        content = response.content.decode()
        self.assertLess(content.index('>Base</a>'), content.index('>Web</a>'))
        self.assertIn('>UFW only</a>', content)
        self.assertIn('it is not installed', content)
