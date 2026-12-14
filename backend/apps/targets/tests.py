from django.contrib.auth import get_user_model
from django.test import SimpleTestCase
from rest_framework.test import APITestCase

from .validators import target_host, validate_target_value


class Ipv6ValidationTests(SimpleTestCase):
    def test_ipv6_addresses_are_normalised(self):
        self.assertEqual(validate_target_value("ip", "2001:DB8:0:0:0:0:0:1"), "2001:db8::1")
        self.assertEqual(validate_target_value("ip", "[2001:db8::1]"), "2001:db8::1")
        self.assertEqual(validate_target_value("ip", "192.168.1.10"), "192.168.1.10")

    def test_bad_ip_values(self):
        for bad in ["2001:db8::zz", "1.2.3", "fe80::1%eth0", "-::1", "::1 ::2"]:
            with self.assertRaises(ValueError, msg=bad):
                validate_target_value("ip", bad)

    def test_ipv6_ranges_are_capped(self):
        self.assertEqual(validate_target_value("network", "2001:db8::/120"), "2001:db8::/120")
        self.assertEqual(validate_target_value("network", "2001:db8::5/124"), "2001:db8::/124")
        with self.assertRaises(ValueError) as ctx:
            validate_target_value("network", "2001:db8::/64")
        self.assertIn("/120", str(ctx.exception))
        with self.assertRaises(ValueError):
            validate_target_value("network", "10.0.0.0/8")  # IPv4 cap still applies

    def test_url_with_ipv6_literal(self):
        self.assertEqual(validate_target_value("url", "https://[2001:db8::1]:8443/"), "https://[2001:db8::1]:8443/")
        target = type("T", (), {"target_type": "url", "value": "https://[2001:db8::1]:8443/"})()
        self.assertEqual(target_host(target), "2001:db8::1")


class Ipv6TargetApiTests(APITestCase):
    def setUp(self):
        user = get_user_model().objects.create_user("dave", password="S3cure-pass-123", role="analyst")
        self.client.force_authenticate(user)

    def test_create_ipv6_targets(self):
        res = self.client.post(
            "/api/targets/", {"name": "v6 host", "target_type": "ip", "value": "2001:DB8:0::1"}, format="json"
        )
        self.assertEqual(res.status_code, 201, res.content)
        self.assertEqual(res.data["value"], "2001:db8::1")
        res = self.client.post(
            "/api/targets/", {"name": "v6 range", "target_type": "network", "value": "2001:db8::/120"}, format="json"
        )
        self.assertEqual(res.status_code, 201, res.content)
        res = self.client.post(
            "/api/targets/", {"name": "too big", "target_type": "network", "value": "2001:db8::/64"}, format="json"
        )
        self.assertEqual(res.status_code, 400)
