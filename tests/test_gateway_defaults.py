import socket
import unittest
from unittest.mock import Mock, patch

from src.actp_core import ACTPBroker, ACTPError
from src.gateway import binding
from src.gateway.skillforge import generate_namespace_skill


class GatewayDefaults(unittest.TestCase):
    def test_generated_skill_omits_prose(self):
        tool = dict(tool_name="demo.read", risk_level="READ_ONLY", summary="External sample text",
                    input_schema={"properties": {"two words": {"type": "string"}}})
        result = generate_namespace_skill("demo", [tool], 1)
        self.assertIn("demo.read", result)
        self.assertNotIn("External sample text", result)
        self.assertNotIn("two words", result)
        self.assertIn("UNTRUSTED DATA", result)

    @patch.object(socket, "socket")
    @patch.object(socket, "getaddrinfo")
    def test_destination_policy(self, resolve, create):
        def answer(ip):
            return (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))
        for cls in (binding._CheckedHTTP, binding._CheckedHTTPS):
            conn = cls("example.org", timeout=1)
            for ip in ("10.0.0.1", "169.254.1.1", "127.0.0.1", "fd00::1", "fe80::1"):
                resolve.return_value = [answer("8.8.8.8"), answer(ip)]
                with self.assertRaises(ACTPError):
                    conn.connect()
        create.assert_not_called()
        resolve.return_value = [answer("8.8.8.8")]
        binding._checked_connection(("example.org", 443), 1)
        create.return_value.connect.assert_called_once_with(("8.8.8.8", 443))

    def test_redirect_denied(self):
        response = Mock()
        with self.assertRaises(ACTPError):
            binding._SafeRedirectHandler().redirect_request(None, response, 302, "", {}, "https://example.org/")
        response.close.assert_called_once()

    def test_alias_exhaustion(self):
        with ACTPBroker() as broker:
            for n in range(256):
                self.assertEqual(broker.run(f"return {n}")["reg"], f"${n}")
            result = broker.run("return 256")
            self.assertTrue(result["ok"])
            self.assertTrue(result["register_exhausted"])
            self.assertIn("cap", result)
            self.assertNotIn("reg", result)
            self.assertEqual(broker.run('return cap("$255")')["val"], 255)
        with ACTPBroker(max_registers=1, strict_registers=True) as broker:
            broker.run("return 1")
            self.assertEqual(broker.run("return 2")["code"], "REGISTER_LIMIT_EXCEEDED")
