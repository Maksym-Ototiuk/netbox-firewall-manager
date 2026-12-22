import netaddr
from rest_framework import status

from dcim.models import Interface
from utilities.testing import APIViewTestCases, create_test_device

from .custom import APITestCase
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
    FirewallGroup,
    FirewallPolicy,
    FirewallPolicyAssignment,
    FirewallRule,
    FirewallRuleValue,
)
from netbox_firewall_manager.utils import parse_port_ranges


def net(value):
    return netaddr.IPNetwork(value)


def values(rule):
    return sorted((value.field, value.member_field, str(value.member)) for value in rule.values.all())


class FirewallPolicyAPITestCase(APITestCase, APIViewTestCases.APIViewTestCase):
    model = FirewallPolicy
    graphql_base_name = 'firewall_policy'
    brief_fields = ['description', 'display', 'id', 'name', 'url']
    create_data = [
        {'name': 'Policy 4', 'technologies': ['nftables']},
        {'name': 'Policy 5', 'technologies': ['ufw', 'nftables']},
        {'name': 'Policy 6', 'technologies': ['ufw'], 'description': 'UFW only'},
    ]
    update_data = {
        'description': 'Updated',
    }
    bulk_update_data = {
        'description': 'New description',
    }
    bulk_update_invalid_data = {
        'technologies': [],
    }

    @classmethod
    def setUpTestData(cls):
        policy = make_policy('Policy 1')
        make_policy('Policy 2')
        make_policy('Policy 3')
        make_rule(policy, values=[('source', 'member_object', make_address('Host', net('10.0.0.1/32')))])

    def test_technologies_normalized(self):
        self.add_permissions('netbox_firewall_manager.add_firewallpolicy')
        data = {'name': 'Both', 'technologies': ['nftables', 'ufw', 'nftables']}
        response = self.client.post(self._get_list_url(), data, format='json', **self.header)
        self.assertHttpStatus(response, status.HTTP_201_CREATED)
        self.assertEqual(response.data['technologies'], ['ufw', 'nftables'])
        self.assertEqual(FirewallPolicy.objects.get(name='Both').technologies, ['ufw', 'nftables'])

        response = self.client.post(
            self._get_list_url(), {'name': 'Bad', 'technologies': ['pf']}, format='json', **self.header
        )
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)

    def test_calculated_fields_read_only(self):
        self.add_permissions('netbox_firewall_manager.change_firewallpolicy')
        policy = FirewallPolicy.objects.get(name='Policy 1')
        data = {'content_hash': 'x', 'revision_hash': 'x', 'compliant_ufw': False, 'flags': ['icmp']}
        self.client.patch(self._get_detail_url(policy), data, format='json', **self.header)
        policy.refresh_from_db()
        self.assertNotEqual(policy.content_hash, 'x')
        self.assertNotEqual(policy.revision_hash, 'x')
        self.assertTrue(policy.compliant_ufw)
        self.assertEqual(policy.flags, [])

    def test_firewall_added(self):
        policy = FirewallPolicy.objects.get(name='Policy 2')
        ping = make_service('Ping', service_type='icmp', icmp_type=8)
        with self.captureOnCommitCallbacks(execute=True):
            rule = make_rule(policy, values=[('service', 'member_object', ping)])
        self.add_permissions('netbox_firewall_manager.change_firewallpolicy')
        response = self.client.patch(
            self._get_detail_url(policy), {'technologies': ['ufw', 'nftables']}, format='json', **self.header
        )
        self.assertHttpStatus(response, status.HTTP_200_OK)
        rule.refresh_from_db()
        self.assertFalse(rule.enabled)

    def test_firewall_of_assigned_target_kept(self):
        policy = FirewallPolicy.objects.get(name='Policy 3')
        assign(policy, target=make_target('Server'))
        self.add_permissions('netbox_firewall_manager.change_firewallpolicy')
        response = self.client.patch(
            self._get_detail_url(policy), {'technologies': ['ufw']}, format='json', **self.header
        )
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)
        self.assertIn('technologies', response.data)


class FirewallRuleAPITestCase(APITestCase, APIViewTestCases.APIViewTestCase):
    model = FirewallRule
    graphql_base_name = 'firewall_rule'
    brief_fields = ['description', 'display', 'id', 'name', 'position', 'url']
    update_data = {
        'description': 'Updated',
        'action': 'deny',
    }
    bulk_update_data = {
        'description': 'New description',
    }
    bulk_update_invalid_data = {
        'ipv4': False,
        'ipv6': False,
    }
    # GraphQL returns the related objects only if the user may view them (as in NetBox core)
    user_permissions = (
        'netbox_firewall_manager.view_firewallpolicy',
    )

    @classmethod
    def setUpTestData(cls):
        cls.policy = make_policy('Web')
        cls.host = make_address('Host', net('10.0.0.1/32'))
        cls.other = make_address('Other', net('10.0.0.2/32'))
        cls.ssh = make_service('SSH', ports=parse_port_ranges('22'))
        cls.services = make_group('Services', type='service')
        add_member(cls.services, member_object=cls.ssh)
        cls.wg0 = make_interface('WireGuard', 'wg0')
        cls.eth0 = Interface.objects.create(device=create_test_device('Device 1'), name='eth0', type='1000base-t')
        make_rule(cls.policy, name='Rule 1', values=[('destination', 'member_object', cls.host)])
        make_rule(cls.policy, name='Rule 2')
        make_rule(cls.policy, name='Rule 3', direction='forward', values=[('in_interface', 'interface', cls.eth0)])

        cls.create_data = [
            {
                'policy': cls.policy.pk, 'name': 'Rule 4', 'source_any': True, 'destination_objects': [cls.host.pk],
                'service_any': True,
            },
            {
                'policy': cls.policy.pk, 'name': 'Rule 5', 'direction': 'out', 'action': 'deny', 'source_any': True,
                'destination_any': True, 'service_groups': [cls.services.pk], 'out_interface_objects': [cls.wg0.pk],
            },
            {
                'policy': cls.policy.pk, 'name': 'Rule 6', 'direction': 'forward', 'action': 'reject',
                'position': 5, 'source_any': True, 'destination_any': True, 'service_any': True,
                'in_interface_interfaces': [cls.eth0.pk], 'out_interface_objects': [cls.wg0.pk], 'log': True,
                'ipv6': False,
            },
        ]

    def test_values_written(self):
        self.add_permissions('netbox_firewall_manager.add_firewallrule')
        response = self.client.post(self._get_list_url(), self.create_data[1], format='json', **self.header)
        self.assertHttpStatus(response, status.HTTP_201_CREATED)
        rule = FirewallRule.objects.get(pk=response.data['id'])
        self.assertEqual(values(rule), [
            ('out_interface', 'member_object', 'WireGuard'),
            ('service', 'member_group', 'Services'),
        ])
        # Read as nested objects
        self.assertEqual([group['name'] for group in response.data['service_groups']], ['Services'])
        self.assertEqual(response.data['source_objects'], [])
        self.assertEqual(rule.position, 40)

    def test_value_lists_replaced_or_kept(self):
        self.add_permissions('netbox_firewall_manager.change_firewallrule')
        rule = FirewallRule.objects.get(name='Rule 1')
        url = self._get_detail_url(rule)

        # A list that is not given is kept
        response = self.client.patch(url, {'name': 'Renamed'}, format='json', **self.header)
        self.assertHttpStatus(response, status.HTTP_200_OK)
        self.assertEqual(values(rule), [('destination', 'member_object', 'Host')])

        # A list that is given replaces the values of its kind
        response = self.client.patch(
            url, {'destination_objects': [self.other.pk], 'in_interface_objects': [self.wg0.pk]},
            format='json', **self.header,
        )
        self.assertHttpStatus(response, status.HTTP_200_OK)
        self.assertEqual(values(rule), [
            ('destination', 'member_object', 'Other'), ('in_interface', 'member_object', 'WireGuard'),
        ])

        # "any" and values, or neither, are refused
        for data in ({'destination_any': True}, {'destination_objects': []}):
            with self.subTest(data=data):
                response = self.client.patch(url, data, format='json', **self.header)
                self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)
                self.assertIn('destination_any', response.data)
        response = self.client.patch(
            url, {'destination_any': True, 'destination_objects': []}, format='json', **self.header
        )
        self.assertHttpStatus(response, status.HTTP_200_OK)
        self.assertEqual(values(rule), [('in_interface', 'member_object', 'WireGuard')])

    def test_direction(self):
        self.add_permissions('netbox_firewall_manager.change_firewallrule')
        rule = FirewallRule.objects.get(name='Rule 3')
        url = self._get_detail_url(rule)
        # An inbound rule has no outgoing interface
        response = self.client.patch(
            url, {'direction': 'in', 'out_interface_objects': [self.wg0.pk]}, format='json', **self.header
        )
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)
        # The values of the interface fields the new direction does not have must be removed
        response = self.client.patch(url, {'direction': 'out'}, format='json', **self.header)
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)
        response = self.client.patch(url, {'direction': 'out', 'in_interface_interfaces': []}, format='json',
                                     **self.header)
        self.assertHttpStatus(response, status.HTTP_200_OK)
        self.assertEqual(values(rule), [])

    def test_compliance(self):
        self.policy.technologies = ['ufw', 'nftables']
        self.policy.save()
        ping = make_service('Ping', service_type='icmp', icmp_type=8)
        self.add_permissions('netbox_firewall_manager.add_firewallrule')
        data = {'policy': self.policy.pk, 'source_any': True, 'destination_any': True, 'service_objects': [ping.pk]}
        response = self.client.post(self._get_list_url(), data, format='json', **self.header)
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)
        self.assertIn('enabled', response.data)
        response = self.client.post(self._get_list_url(), {**data, 'enabled': False}, format='json', **self.header)
        self.assertHttpStatus(response, status.HTTP_201_CREATED)

    def test_calculated_fields(self):
        self.add_permissions('netbox_firewall_manager.view_firewallrule')
        ping = make_service('Ping', service_type='icmp', icmp_type=8)
        with self.captureOnCommitCallbacks(execute=True):
            rule = make_rule(self.policy, values=[('service', 'member_object', ping)])
        response = self.client.get(self._get_detail_url(rule), **self.header)
        self.assertEqual(response.data['flags'], ['any', 'icmp'])
        self.assertFalse(response.data['compliant_ufw'])
        self.assertTrue(response.data['compliant_nftables'])


class FirewallRuleValueAPITestCase(APITestCase, APIViewTestCases.APIViewTestCase):
    model = FirewallRuleValue
    graphql_base_name = 'firewall_rule_value'
    brief_fields = ['display', 'field', 'id', 'rule', 'url']
    bulk_update_invalid_data = {
        'field': 'source',
    }
    user_permissions = (
        'netbox_firewall_manager.view_firewallrule',
        'netbox_firewall_manager.view_firewallobject',
        'netbox_firewall_manager.view_firewallgroup',
    )

    @classmethod
    def setUpTestData(cls):
        policy = make_policy('Web')
        hosts = [make_address(f'Host {i}', net(f'10.0.0.{i}/32')) for i in range(1, 6)]
        ssh = make_service('SSH', ports=parse_port_ranges('22'))
        first = make_rule(policy, name='First', values=[('destination', 'member_object', host) for host in hosts[:3]])
        second = make_rule(policy, name='Second', values=[
            ('destination', 'member_object', hosts[4]), ('service', 'member_object', ssh),
        ])
        cls.update_data = {'member_object': hosts[3].pk}
        cls.bulk_update_data = {'rule': second.pk}
        cls.create_data = [
            {'rule': first.pk, 'field': 'destination', 'member_object': hosts[3].pk},
            {'rule': second.pk, 'field': 'in_interface', 'member_object': make_interface('WireGuard', 'wg0').pk},
            {'rule': second.pk, 'field': 'service', 'member_group': make_group('Services', type='service').pk},
        ]

    def test_netbox_interface(self):
        self.add_permissions('netbox_firewall_manager.add_firewallrulevalue', 'dcim.view_interface')
        rule = FirewallRule.objects.get(name='Second')
        eth0 = Interface.objects.create(device=create_test_device('Device 1'), name='eth0', type='1000base-t')
        response = self.client.post(
            self._get_list_url(), {'rule': rule.pk, 'field': 'in_interface', 'interface': eth0.pk},
            format='json', **self.header,
        )
        self.assertHttpStatus(response, status.HTTP_201_CREATED)
        response = self.client.post(
            self._get_list_url(), {'rule': rule.pk, 'field': 'destination', 'interface': eth0.pk},
            format='json', **self.header,
        )
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)

    def test_any_field_takes_no_values(self):
        self.add_permissions('netbox_firewall_manager.add_firewallrulevalue')
        rule = FirewallRule.objects.get(name='First')
        host = make_address('Host 9', net('10.0.0.9/32'))
        response = self.client.post(
            self._get_list_url(), {'rule': rule.pk, 'field': 'source', 'member_object': host.pk},
            format='json', **self.header,
        )
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)


class FirewallPolicyAssignmentAPITestCase(APITestCase, APIViewTestCases.APIViewTestCase):
    model = FirewallPolicyAssignment
    graphql_base_name = 'firewall_policy_assignment'
    brief_fields = ['display', 'id', 'policy', 'target', 'target_group', 'url', 'weight']
    update_data = {
        'weight': 100,
    }
    bulk_update_data = {
        'weight': 2000,
    }
    bulk_update_invalid_data = {
        'weight': 0,
    }
    user_permissions = (
        'netbox_firewall_manager.view_firewallpolicy',
        'netbox_firewall_manager.view_firewallobject',
        'netbox_firewall_manager.view_firewallgroup',
    )

    @classmethod
    def setUpTestData(cls):
        policies = [make_policy(f'Policy {i}') for i in range(1, 4)]
        targets = [make_target(f'Target {i}', address=f'192.0.2.{i}/32') for i in range(1, 4)]
        groups = [make_group(f'Group {i}', type='target') for i in range(1, 3)]
        assign(policies[0], target=targets[0])
        assign(policies[1], target=targets[1])
        assign(policies[2], target_group=groups[0])
        cls.create_data = [
            {'policy': policies[0].pk, 'target': targets[1].pk, 'weight': 10},
            {'policy': policies[1].pk, 'target_group': groups[1].pk},
            {'policy': policies[2].pk, 'target': targets[2].pk, 'weight': 65535},
        ]

    def test_target_technology(self):
        self.add_permissions('netbox_firewall_manager.add_firewallpolicyassignment')
        policy = FirewallPolicy.objects.get(name='Policy 1')
        ufw = make_target('UFW', technology='ufw', address='192.0.2.9/32')
        response = self.client.post(
            self._get_list_url(), {'policy': policy.pk, 'target': ufw.pk}, format='json', **self.header
        )
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)
        self.assertIn('target', response.data)

        response = self.client.post(
            self._get_list_url(),
            {'policy': policy.pk, 'target': ufw.pk, 'target_group': FirewallGroup.objects.get(name='Group 2').pk},
            format='json', **self.header,
        )
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)
