"""Regression tests for real loopback MCP -> ACTP -> MCP, no remote API required."""
import copy
import http.client
import http.server
import json
from pathlib import Path
import tempfile
import threading
import unittest

from src.gateway.binding import MODERN_MCP_VERSION, _classify_tools
from src.gateway.mcp_server import ACTPGatewayEngine, ACTPHTTPGateway
from src.labels import ACTPError
from src.schema import _normalize_input_schema, validate_object_against_schema


SEARCH_SCHEMA = {
    "type": "object",
    "$defs": {"domainFilter": {"type": "object", "properties": {
        "include_domains": {"type": "array", "items": {"type": "string"}, "uniqueItems": True},
        "exclude_domains": {"type": "array", "items": {"type": "string"}},
    }, "additionalProperties": False}},
    "properties": {
        "objective": {"type": "string", "minLength": 1},
        "search_queries": {"anyOf": [{"type": "array", "items": {"type": "string"}, "minItems": 1}, {"type": "null"}]},
        "source_policy": {"anyOf": [{"$ref": "#/$defs/domainFilter"}, {"type": "null"}]},
        "max_results": {"oneOf": [{"type": "integer", "minimum": 1, "maximum": 20}, {"type": "null"}]},
    },
    "required": ["objective"], "additionalProperties": False,
}
SEARCH_ARGS = {"objective": "Find official documentation", "search_queries": ["Parallel Search API"]}
RESULT = {"content": [{"type": "text", "text": "Fixture result"},
                      {"type": "image", "mimeType": "image/png", "data": "aGVsbG8="}],
          "structuredContent": {"results": [{"title": "Fixture result"}]}, "isError": False}


class SchemaCases(unittest.TestCase):
    def check(self, schema, valid, invalid):
        _normalize_input_schema(schema)
        for args in valid:
            with self.subTest(valid=args):
                validate_object_against_schema("demo", args, schema)
        for args in invalid:
            with self.subTest(invalid=args), self.assertRaises(ACTPError):
                validate_object_against_schema("demo", args, schema)

    def test_parallel_shaped_union_and_refs(self):
        self.check(SEARCH_SCHEMA, [SEARCH_ARGS, {"objective": "a", "source_policy": None},
                                 {"objective": "a", "source_policy": {"include_domains": ["example.org"]}}],
                   [{}, {"objective": ""}, {"objective": "x", "search_queries": 5},
                    {"objective": "x", "search_queries": []}, {"objective": "x", "max_results": True},
                    {"objective": "x", "source_policy": {"include_domains": ["a", "a"]}},
                    {"objective": "x", "source_policy": {"unexpected": 1}}, {"objective": "x", "unexpected": True}])

    def test_composition_semantics(self):
        self.check({"properties": {"n": {"oneOf": [{"type": "number"}, {"type": "integer"}]}}},
                   [{"n": 1.5}], [{"n": 1}, {"n": "a"}])
        self.check({"allOf": [{"required": ["a"]}, {"properties": {"a": {"not": {"const": "blocked"}}}}]},
                   [{"a": "ok"}], [{}, {"a": "blocked"}])
        self.check({"if": {"required": ["mode"], "properties": {"mode": {"const": "strict"}}},
                    "then": {"required": ["token"]}, "else": {"not": {"required": ["token"]}}},
                   [{}, {"mode": "strict", "token": "x"}], [{"mode": "strict"}, {"token": "x"}])

    def test_collection_constraints(self):
        self.check({"properties": {"v": {"type": "array", "prefixItems": [{"const": "a"}], "items": {"type": "integer"},
                                        "contains": {"type": "integer", "minimum": 3}, "minContains": 1, "maxContains": 1,
                                        "uniqueItems": True}}},
                   [{"v": ["a", 3, 1]}], [{"v": ["a", 1]}, {"v": ["a", 3, 4]}, {"v": ["a", 3, 3]}, {"v": ["b", 3]}])
        self.check({"patternProperties": {"^x_": {"type": "integer", "multipleOf": 2}}, "additionalProperties": False,
                    "propertyNames": {"minLength": 3}, "minProperties": 1, "maxProperties": 2,
                    "dependentRequired": {"x_a": ["x_b"]}, "dependentSchemas": {"x_b": {"required": ["x_a"]}}},
                   [{"x_a": 2, "x_b": 4}], [{}, {"a": 2}, {"x_a": 3, "x_b": 4}, {"x_a": 2}, {"x_b": 2}, {"x_": 2}])
        self.check({"properties": {"a": False, "b": True}}, [{"b": 1}], [{"a": 1}])

    def test_draft7(self):
        schema = {"$schema": "http://json-schema.org/draft-07/schema#", "type": "object", "definitions": {"word": {"type": "string"}},
                  "properties": {"v": {"items": [{"$ref": "#/definitions/word", "type": "integer"}, {"type": "integer"}],
                                          "additionalItems": False}, "a": {}}, "dependencies": {"a": ["v"]}}
        self.check(schema, [{"v": ["a", 2]}, {"a": 1, "v": []}], [{"a": 1}, {"v": [2]}, {"v": ["a", 2, 3]}])

    def test_no_remote_refs_or_budget_bypass(self):
        for bad in [{"$ref": "https://example.com/schema"}, {"$ref": "#/$defs/missing"},
                    {"properties": {"a": {"pattern": "(?=x)"}}}, {"anyOf": []}, {"unevaluatedProperties": False},
                    {"properties": {"a": {"$id": "https://example.com/"}}}]:
            with self.subTest(bad=bad), self.assertRaises(ACTPError):
                _normalize_input_schema(bad)
        recursive = {"not": {"$ref": "#"}}
        with self.assertRaises(ACTPError):
            validate_object_against_schema("demo", {}, recursive)

    def test_differential_with_jsonschema_if_installed(self):
        try:
            from jsonschema import Draft202012Validator
        except ImportError:
            self.skipTest("optional differential validator is not installed")
        cases = [SEARCH_SCHEMA,
                 {"properties": {"v": {"oneOf": [{"type": "null"}, {"type": "integer", "minimum": 2}]}}},
                 {"properties": {"v": {"type": "array", "contains": {"const": 1}, "uniqueItems": True}}},
                 {"if": {"required": ["v"]}, "then": {"properties": {"v": {"not": {"const": False}}}}}]
        values = [None, True, False, 0, 1, 2, 3, "", "x", [], [1], [1, True], [1, 1], {}, {"x": 1}]
        for schema in cases:
            validator = Draft202012Validator(schema)
            for args in [SEARCH_ARGS, {}, *({"v": v} for v in values), *({"objective": "x", "search_queries": v} for v in values)]:
                try:
                    validate_object_against_schema("test", args, schema)
                    actual = True
                except ACTPError:
                    actual = False
                self.assertEqual(actual, validator.is_valid(args), (schema, args))


class BridgeCases(unittest.TestCase):
    def setup_bridge(self, legacy):
        case = self
        self.calls = []
        self.schema = copy.deepcopy(SEARCH_SCHEMA)
        self.tool_result = copy.deepcopy(RESULT)
        self.events = []

        class Upstream(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                method = req["method"]
                case.events.append(method)
                headers = {}
                status = 200
                result = None
                error = None
                if legacy and method == "tools/list" and self.headers.get("Mcp-Session-Id") != "test-session":
                    status, error = 400, {"code": -32600, "message": "Initialize first"}
                elif method == "initialize":
                    headers["Mcp-Session-Id"] = "test-session"
                    result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "fixture", "version": "1"}}
                elif method == "notifications/initialized":
                    status = 202
                elif method == "tools/list":
                    if req.get("params", {}).get("cursor") == "next":
                        result = {"tools": [{"name": "web_fetch", "inputSchema": {"type": "object"}}]}
                    else:
                        result = {"tools": [{"name": "web_search", "description": "Search the public web", "inputSchema": case.schema,
                                             "annotations": {"readOnlyHint": True, "openWorldHint": True}}], "nextCursor": "next"}
                elif method == "tools/call":
                    if legacy:
                        assert self.headers["Mcp-Session-Id"] == "test-session"
                        assert self.headers["MCP-Protocol-Version"] == "2025-06-18"
                    case.calls.append(req["params"])
                    result = case.tool_result
                else:
                    error = {"code": -32601, "message": "Not found"}
                body = b""
                ctype = "application/json"
                if status != 202:
                    response = {"jsonrpc": "2.0", "id": req["id"], **({"error": error} if error else {"result": result})}
                    body = json.dumps(response).encode()
                    if method == "tools/call" and legacy:
                        ctype = "text/event-stream"
                        body = b": heartbeat\n\ndata: " + body + b"\n\n"
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                for k, v in headers.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

        upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        self.addCleanup(upstream.server_close)
        self.addCleanup(upstream.shutdown)
        threading.Thread(target=upstream.serve_forever, daemon=True).start()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.engine = ACTPGatewayEngine(home_dir=Path(temp.name))
        self.addCleanup(self.engine.close)
        self.url = f"http://127.0.0.1:{upstream.server_port}/mcp"
        bound = self.engine.binder.bind_http(self.url, "parallel")
        self.assertEqual(bound["tool_count"], 2)
        _, self.token = self.engine.tokens.create_token("test", "test")
        self.gateway = ACTPHTTPGateway(self.engine, port=0)
        _, self.port = self.gateway.start()
        self.addCleanup(self.gateway.shutdown)
        threading.Thread(target=self.gateway.serve_forever, daemon=True).start()
        self.counter = 0

    def rpc(self, method, params=None, mode="compat"):
        self.counter += 1
        path = "/mcp/compat" if mode == "compat" else "/mcp"
        request = {"jsonrpc": "2.0", "id": self.counter, "method": method, "params": params or {}}
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("POST", path, json.dumps(request), {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                         "MCP-Protocol-Version": MODERN_MCP_VERSION, "Authorization": "Bearer " + self.token})
            response = conn.getresponse()
            self.assertEqual(response.status, 200)
            data = json.loads(response.read())
            self.assertEqual(data["id"], self.counter)
            return data["result"]
        finally:
            conn.close()

    def call(self, args, mode="compat"):
        return self.rpc("tools/call", {"name": "parallel.web_search" if mode == "compat" else "actp.run", "arguments": args}, mode)

    def exercise_compat(self):
        tools = self.rpc("tools/list")["tools"]
        self.assertEqual(len(tools), 2)
        search = next(t for t in tools if t["name"] == "parallel.web_search")
        self.assertEqual(search["inputSchema"], SEARCH_SCHEMA)
        invalid = self.call({"objective": "x", "search_queries": 42})
        self.assertIn("SCHEMA_VIOLATION", str(invalid))
        self.assertFalse(self.calls)
        pending = self.call(SEARCH_ARGS)["structuredContent"]
        self.assertEqual(pending["code"], "APPROVAL_REQUIRED")
        self.assertFalse(self.calls)
        self.engine.registry.approve(pending["approval_id"])
        result = self.call(SEARCH_ARGS)
        self.assertEqual(result["content"], RESULT["content"])
        self.assertEqual(result["structuredContent"], RESULT["structuredContent"])
        self.assertFalse(result["isError"])
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0]["name"], "web_search")
        self.assertEqual(self.calls[0]["arguments"], SEARCH_ARGS)
        self.assertEqual(self.engine.registry.get_approval(pending["approval_id"])["status"], "CONSUMED")
        self.assertEqual(self.call(SEARCH_ARGS)["structuredContent"]["code"], "APPROVAL_REQUIRED")
        self.assertEqual(len(self.calls), 1)

    def test_modern_json_end_to_end(self):
        self.setup_bridge(False)
        self.exercise_compat()
        self.assertNotIn("initialize", self.events)

    def test_legacy_session_sse_end_to_end(self):
        self.setup_bridge(True)
        self.exercise_compat()
        self.assertIn("initialize", self.events)
        self.assertIn("notifications/initialized", self.events)

    def test_native_validation_and_approved_execution(self):
        self.setup_bridge(False)
        discover = self.rpc("tools/call", {"name": "actp.find", "arguments": {"query": "parallel", "detail": "full"}}, "native")
        self.assertIn("anyOf", str(discover))
        invalid = self.call({"plan": 'return parallel.web_search(objective="x", search_queries=42)'}, "native")
        self.assertIn("SCHEMA_VIOLATION", str(invalid))
        self.assertFalse(self.calls)
        args = {"plan": 'return parallel.web_search(objective="Find official documentation", search_queries=["Parallel Search API"])'}
        pending = self.call(args, "native")["structuredContent"]
        self.assertIn("approval_id", pending)
        self.engine.registry.approve(pending["approval_id"])
        out = self.call(dict(args, approval_id=pending["approval_id"]), "native")["structuredContent"]
        self.assertTrue(out["ok"], out)
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0]["arguments"], SEARCH_ARGS)

    def test_upstream_tool_error_preserved(self):
        self.setup_bridge(False)
        self.tool_result = {"isError": True, "content": [{"type": "text", "text": "fixture rate limited"}]}
        pending = self.call(SEARCH_ARGS)["structuredContent"]
        self.engine.registry.approve(pending["approval_id"])
        result = self.call(SEARCH_ARGS)
        self.assertTrue(result["isError"])
        self.assertEqual(result["content"], self.tool_result["content"])
        self.assertEqual(self.engine.registry.get_approval(pending["approval_id"])["status"], "FAILED")
