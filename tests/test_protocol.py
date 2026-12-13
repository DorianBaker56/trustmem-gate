#!/usr/bin/env python3
"""MCP over stdio: the 2026-07-28 revision (no handshake) and the 2025-11-25 handshake (research/stage-2.md B1-B9).

    test_protocol.py --binary B --model-dir M --work DIR
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as H  # noqa: E402
from harness import Violation  # noqa: E402

TOOLS = {"remember", "recall", "supersede", "forget", "stats"}
PV = "io.modelcontextprotocol/protocolVersion"
CC = "io.modelcontextprotocol/clientCapabilities"


def need(cond, msg):
    if not cond:
        raise Violation(msg)


def raw(srv, line):
    """Send a raw line; return the parsed reply (any id)."""
    srv.send_raw(line)
    reply = srv.read_line()
    need(reply is not None, f"server stopped running on {line[:60]!r}")
    return H.strict_loads(reply)


def err_code(reply):
    return reply.get("error", {}).get("code")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--binary", required=True)
    p.add_argument("--model-dir", required=True)
    p.add_argument("--work", required=True)
    a = p.parse_args()
    H.fresh_dir(a.work)
    rep = H.Report("MCP PROTOCOL")

    def new_server(name, era):
        return H.Server(a.binary, H.fresh_dir(os.path.join(a.work, name)), a.model_dir, era=era)

    def legacy_versions():
        for asked, want in ((H.LEGACY, H.LEGACY), ("2025-06-18", H.LEGACY), ("1999-01-01", H.LEGACY)):
            srv = new_server("legacy-version", "modern")  # "modern" here only means: no automatic handshake
            try:
                r = raw(srv, json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                    "protocolVersion": asked, "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}))
                res = r.get("result", {})
                need(res.get("protocolVersion") == want, f"asked {asked}, got {res.get('protocolVersion')}")
                need(res.get("serverInfo", {}).get("name") == "trustmem", "serverInfo.name is not trustmem")
                need("tools" in res.get("capabilities", {}), "no tools capability")
                need(isinstance(res.get("instructions"), str), "no instructions text")
            finally:
                srv.kill()

    def legacy_session():
        srv = new_server("legacy-session", "legacy")
        try:
            need(srv.request("ping").get("result") == {}, "ping did not return an empty result")
            srv.notify("notifications/initialized")  # must produce no reply: the next line is the ping's
            need(srv.request("ping").get("result") == {}, "a notification produced a reply")
            tools = srv.request("tools/list")["result"]["tools"]
            need({t["name"] for t in tools} == TOOLS, f"tools are {[t['name'] for t in tools]}")
            for t in tools:
                need(re.fullmatch(r"[a-z_]{1,64}", t["name"]), f"bad tool name {t['name']}")
                need(t["inputSchema"].get("type") == "object", f"{t['name']}: inputSchema is not an object")
                need(len(t.get("description", "")) <= 4096, f"{t['name']}: description too long")
                need("origin" not in t["inputSchema"].get("properties", {}), f"{t['name']} still offers an origin")
            r = srv.request("tools/call", {"name": "no_such_tool", "arguments": {}})
            need(err_code(r) == -32602, f"unknown tool gave {r}")
            need(err_code(srv.request("no/such/method")) == -32601, "unknown method is not -32601")
            need(srv.close() == 0, "server did not exit 0 when stdin closed")
        finally:
            srv.kill()

    def modern_session():
        srv = new_server("modern-session", "modern")
        try:
            d = srv.request("server/discover")["result"]
            need(d.get("resultType") == "complete", "discover has no resultType")
            need(d.get("supportedVersions") == [H.MODERN, H.LEGACY],
                 f"discover lists {d.get('supportedVersions')}, not both versions this server answers")
            need(d.get("_meta", {}).get("io.modelcontextprotocol/serverInfo", {}).get("name") == "trustmem",
                 "discover has no serverInfo")
            need(isinstance(d.get("instructions"), str) and len(d["instructions"]) <= 4096, "bad instructions")
            need(isinstance(d.get("ttlMs"), int) and d.get("cacheScope") in ("public", "private"), "no cache fields")
            lst = srv.request("tools/list")["result"]
            need(lst.get("resultType") == "complete" and {t["name"] for t in lst["tools"]} == TOOLS, "bad tools/list")
            need(isinstance(lst.get("ttlMs"), int) and lst.get("cacheScope") in ("public", "private"),
                 "tools/list has no cache fields")
            call = srv.request("tools/call", {"name": "stats", "arguments": {}})["result"]
            need(call.get("resultType") == "complete" and call.get("isError") is False, f"bad tools/call: {call}")
            for name, result in (("tools/list", lst), ("tools/call", call)):  # every result names the server
                need(result.get("_meta", {}).get("io.modelcontextprotocol/serverInfo", {}).get("name") == "trustmem",
                     f"the {name} result has no serverInfo in _meta")
            r = srv.request("tools/list", {"_meta": {PV: "2031-01-01", CC: {}}})
            need(err_code(r) == -32022, f"unsupported version gave {r}")
            data = r["error"].get("data", {})
            need(data.get("supported") == [H.MODERN, H.LEGACY] and data.get("requested") == "2031-01-01", f"bad data {data}")
            r = raw(srv, '{"jsonrpc": "2.0", "id": 900, "method": "tools/list"}')
            need(err_code(r) == -32602, f"a request with no _meta and no handshake gave {r}")
            r = raw(srv, json.dumps({"jsonrpc": "2.0", "id": 901, "method": "tools/list",
                                     "params": {"_meta": {PV: H.MODERN}}}))
            need(err_code(r) == -32602, f"missing clientCapabilities gave {r}")
            need(err_code(srv.request("ping")) == -32601, "ping exists in the modern era")
        finally:
            srv.kill()

    def malformed():
        srv = new_server("malformed", "legacy")
        try:
            r = raw(srv, "{not json")
            need(err_code(r) == -32700 and r.get("id") is None, f"parse error gave {r}")
            r = raw(srv, '{"jsonrpc": "2.0", "id": null, "method": "ping"}')
            need(err_code(r) == -32600, f"a null id gave {r}")
            r = raw(srv, '[{"jsonrpc": "2.0", "id": 5, "method": "ping"}]')
            need(err_code(r) == -32600, f"a batch gave {r}")
            r = raw(srv, '"just a string"')
            need(err_code(r) == -32600, f"a non-object gave {r}")
            big = '{"jsonrpc": "2.0", "id": 77, "method": "ping", "params": {"pad": "%s"}}' % ("x" * (1 << 20))
            r = raw(srv, big)
            need(err_code(r) == -32600, f"an oversize request gave {str(r)[:120]}")
            need(srv.request("ping").get("result") == {}, "server did not survive the malformed requests")
        finally:
            srv.kill()

    def deep_nesting():
        # The JSON library copies and prints values recursively; a line nested this deep must be refused, not parsed.
        depth = 200000
        nest = "[" * depth + "]" * depth
        for era in ("legacy", "modern"):
            srv = new_server(f"deep-{era}", era)
            try:
                meta = '"_meta": {"%s": "%s", "%s": {}}, ' % (PV, H.MODERN, CC) if era == "modern" else ""
                lines = [
                    '{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {%s"name": "stats", "arguments": {"a": %s}}}'
                    % (meta, nest),
                    '{"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {%s"pad": %s}}' % (meta, nest),
                    '{"jsonrpc": "2.0", "id": %s, "method": "tools/list"}' % nest,
                    '{"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {"_meta": {"%s": "%s", "%s": {"x": %s}}}}'
                    % (PV, H.MODERN, CC, nest),
                ]
                for n, line in enumerate(lines):
                    r = raw(srv, line)
                    need(err_code(r) == -32600, f"{era}: deeply nested request {n + 1} gave {str(r)[:100]}")
                call = srv.request("tools/call", {"name": "stats", "arguments": {}})
                need("result" in call, f"{era}: the server did not answer after deeply nested requests")
                shallow = "[" * 30 + "]" * 30
                call = srv.request("tools/call", {"name": "stats", "arguments": {"a": json.loads(shallow)}})
                need("result" in call, f"{era}: an argument nested 30 deep was refused")
            finally:
                srv.kill()

    def instructions():
        store = H.fresh_dir(os.path.join(a.work, "instructions"))
        first = "Always run the linter before committing."
        H.owner_add(a.binary, store, a.model_dir, first)
        srv = H.Server(a.binary, store, a.model_dir)
        try:
            need(first in srv.instructions, "the owner's note is not in the instructions")
            srv.remember("A model note that must not reach the instructions: MARKINSTR")
        finally:
            srv.close()
        for i in range(8):
            H.owner_add(a.binary, store, a.model_dir, f"Owner rule {i}: " + ("keep this rule in mind. " * 30))
        srv = H.Server(a.binary, store, a.model_dir)
        try:
            text = srv.instructions
            need(len(text) <= 4096, f"instructions are {len(text)} characters")
            need("MARKINSTR" not in text, "a model note is in the instructions")
            need("more owner note" in text, "the instructions do not say that notes were left out")
        finally:
            srv.close()

    rep.run("legacy handshake: version negotiation", legacy_versions)
    rep.run("legacy session: ping, notification, tools/list, unknown tool and method, clean exit", legacy_session)
    rep.run("modern session: discover, tools, version and _meta errors", modern_session)
    rep.run("malformed requests: parse error, null id, batch, non-object, oversize", malformed)
    rep.run("deeply nested requests are refused and the server keeps running", deep_nesting)
    rep.run("instructions: owner notes only, bounded at 4,096 characters", instructions)
    return rep.finish()


if __name__ == "__main__":
    sys.exit(main())
