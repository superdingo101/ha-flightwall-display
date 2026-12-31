import hashlib
import unittest
from unittest.mock import patch
import argparse
import flightwall_discovery as d

class DiscoveryTests(unittest.TestCase):
    def test_ip_scope(self):
        for ip in ("192.168.4.1", "10.42.0.169", "172.16.0.1"):
            self.assertEqual(d.private_ipv4(ip), ip)
        for ip in ("8.8.8.8", "127.0.0.1", "example.org", "169.254.0.1", "::1"):
            with self.assertRaises(argparse.ArgumentTypeError):
                d.private_ipv4(ip)

    def test_pin(self):
        self.assertEqual(d.fingerprint(":".join(["AB"]*32)), "ab"*32)
        with self.assertRaises(argparse.ArgumentTypeError):
            d.fingerprint("wrong")

    def test_values_never_printed(self):
        result = d.summarize(b'{"api_key":"private-secret","ssid":"home-network","other-secret":"private-value","gateway":"192.168.1.1","networks":[{"ssid":"hidden"}]}')
        text = str(result)
        for secret in ("private-secret", "home-network", "other-secret", "private-value", "192.168.1.1", "hidden"):
            self.assertNotIn(secret,text)
        self.assertEqual(result["network_field_names"], ["gateway"])
        self.assertEqual(result["unknown_fields"], 1)

    def test_nested_configuration_schema_and_privacy(self):
        result = d.summarize(b'{"configuration":{"display_config":{"brightness_percent":30,"layout_overrides":{"area":{"NO_LOGO":{"slots":{"footer1":"private-value","private-key":"secret"}}}}},"request_config":{"radius_request":{"latitude":12.3456,"longitude":78.9012},"tracked_flights":[{"flight_number":"private-flight"}]}}}')
        schema = result["configuration_schema"]
        self.assertEqual(schema["fields"]["display_config"]["fields"]["brightness_percent"], {"type": "number"})
        self.assertEqual(schema["fields"]["request_config"]["fields"]["tracked_flights"], {"type":"array","items":1})
        for value in ("private-value","private-key","secret","12.3456","78.9012","private-flight"):
            self.assertNotIn(value, str(result))

    def test_scan_count_only(self):
        result = d.summarize(b'{"networks":[{"ssid":"private-network"}]}')
        self.assertEqual(result["network_count"], 1)
        self.assertNotIn("private-network", str(result))

    @patch.object(d.http.client, "HTTPSConnection")
    def test_scan_timeout(self, factory):
        factory.return_value.sock.getpeercert.return_value = b"cert"
        factory.return_value.getresponse.return_value.status = 302
        pin = hashlib.sha256(b"cert").hexdigest()
        d.probe("192.168.4.1", pin, "/list-wifi")
        self.assertEqual(factory.call_args.kwargs["timeout"],30)
        d.probe("192.168.4.1", pin, "/status")
        self.assertEqual(factory.call_args.kwargs["timeout"],4)

    def test_setup_only_and_size(self):
        self.assertTrue(d.summarize(b'{"error":"softap_only"}')["setup_only"])
        self.assertEqual(d.summarize(b'x'*(d.MAX_BODY+1)), {"format":"body too large"})
        self.assertEqual(d.summarize(b'not JSON'), {"format":"non-JSON"})

    @patch.object(d.http.client, "HTTPSConnection")
    def test_wrong_certificate_never_sends_request(self, factory):
        conn = factory.return_value
        conn.sock.getpeercert.return_value = b"other"
        with self.assertRaises(d.PinMismatch):
            d.probe("192.168.4.1", "0"*64, "/status")
        conn.request.assert_not_called()
        conn.close.assert_called_once()

    @patch.object(d.http.client, "HTTPSConnection")
    def test_verified_get_and_redirect(self, factory):
        conn = factory.return_value
        conn.sock.getpeercert.return_value = b"cert"
        response = conn.getresponse.return_value
        response.status = 302
        result = d.probe("192.168.4.1", hashlib.sha256(b"cert").hexdigest(), "/status")
        self.assertEqual(result, {"http":302,"redirect_followed":False})
        self.assertEqual(conn.request.call_args.args, ("GET","/status"))
        conn.close.assert_called_once()
        response.read.assert_not_called()

    @patch.object(d.http.client, "HTTPSConnection")
    def test_write_endpoint_rejected(self, factory):
        for path in ("/provision", "/reset", "/disconnect"):
            with self.assertRaises(ValueError):
                d.probe("192.168.4.1", "0"*64, path)
        factory.assert_not_called()

if __name__ == "__main__":
    unittest.main()
