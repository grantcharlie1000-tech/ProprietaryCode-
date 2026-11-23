"""Minimal Model Context Protocol server (JSON-RPC 2.0 over stdio, newline-delimited).

Gives any MCP-capable agent (Cursor, Codex, Claude Code, Gemini CLI, Windsurf, ...) the
same vault through the same permission model as the CLI. No third-party MCP SDK needed.
"""

from __future__ import annotations

import json
import os
import sys
import traceback
from pathlib import Path

from . import __version__, core, indexer
from .errors import AgentVaultError
from .vault import Vault

PROTOCOL = "2025-06-18"

TOOLS = [
    {"name": "agentvault_context",
     "description": "Load the most relevant private project knowledge (architecture, conventions, decisions, "
                    "known failures, related code and dependencies) for a task. Call before substantial edits.",
     "inputSchema": {"type": "object", "properties": {
         "task": {"type": "string", "description": "Short description of the intended change"},
         "paths": {"type": "array", "items": {"type": "string"}, "description": "Files you expect to touch"},
         "budget": {"type": "integer", "description": "Max tokens of context (default from settings)"},
         "cwd": {"type": "string", "description": "Project directory (default: server cwd)"}},
         "required": ["task"]}},
    {"name": "agentvault_search",
     "description": "Search recorded project knowledge.",
     "inputSchema": {"type": "object", "properties": {
         "query": {"type": "string"}, "limit": {"type": "integer"},
         "kinds": {"type": "array", "items": {"type": "string"}}, "cwd": {"type": "string"}},
         "required": ["query"]}},
    {"name": "agentvault_record",
     "description": "Record a verified discovery, decision, convention, failure mode, build/debug instruction or "
                    "change summary. Duplicates are merged automatically; secrets are redacted.",
     "inputSchema": {"type": "object", "properties": {
         "kind": {"type": "string", "enum": ["architecture", "decision", "convention", "failure", "build", "test",
                                             "debug", "dependency", "symbol", "discovery", "change", "note"]},
         "title": {"type": "string"}, "body": {"type": "string"},
         "paths": {"type": "array", "items": {"type": "string"}},
         "tags": {"type": "array", "items": {"type": "string"}},
         "key": {"type": "string", "description": "Stable key to update the same fact over time"},
         "verified": {"type": "boolean"}, "evidence": {"type": "string"},
         "confidence": {"type": "number"}, "cwd": {"type": "string"}},
         "required": ["kind", "title", "body"]}},
    {"name": "agentvault_sync",
     "description": "Incrementally re-index changed files and flag knowledge about changed files as stale.",
     "inputSchema": {"type": "object", "properties": {"full": {"type": "boolean"}, "cwd": {"type": "string"}}}},
    {"name": "agentvault_status",
     "description": "Show vault status for the current project.",
     "inputSchema": {"type": "object", "properties": {"cwd": {"type": "string"}}}},
    {"name": "agentvault_graph",
     "description": "Approximate execution paths (call graph) starting at a symbol name.",
     "inputSchema": {"type": "object", "properties": {"symbol": {"type": "string"}, "depth": {"type": "integer"},
                                                      "cwd": {"type": "string"}}, "required": ["symbol"]}},
    {"name": "agentvault_reveal",
     "description": "Show a protected (obfuscated) file with its original identifiers and comments.",
     "inputSchema": {"type": "object", "properties": {"file": {"type": "string"}, "cwd": {"type": "string"}},
                     "required": ["file"]}},
]


class Server:
    def __init__(self, agent: str | None, home: Path | None = None):
        self.agent = agent
        self.vault = Vault(home)

    def _ctx(self, args: dict):
        cwd = Path(args.get("cwd") or os.getcwd())
        session = self.vault.session(self.agent)
        pid = session.require_project(cwd)
        return session, pid, cwd

    def call(self, name: str, args: dict) -> str:
        from . import knowledge

        session, pid, cwd = self._ctx(args)
        root = core.project_root(session, pid, cwd)
        if name == "agentvault_context":
            return core.context(session, pid, args["task"], args.get("paths"), args.get("budget"))
        if name == "agentvault_search":
            doc = session.store(pid).load("knowledge")
            hits = knowledge.search(doc, args["query"], limit=int(args.get("limit", 10)), kinds=args.get("kinds"))
            session.log("search", pid, hits=len(hits))
            return "\n".join(knowledge.render_entry(e) for _, e in hits) or "no matches"
        if name == "agentvault_record":
            res = core.record(session, pid, root, kind=args["kind"], title=args["title"], body=args["body"],
                              paths=args.get("paths"), tags=args.get("tags"), key=args.get("key"),
                              verified=bool(args.get("verified")), evidence=args.get("evidence"),
                              confidence=args.get("confidence"))
            return json.dumps(res)
        if name == "agentvault_sync":
            res = core.sync(session, pid, root, full=bool(args.get("full")))
            return json.dumps({k: (len(v) if isinstance(v, list) else v) for k, v in res.items()})
        if name == "agentvault_status":
            return json.dumps(core.status(session, pid), indent=2)
        if name == "agentvault_graph":
            idx = session.store(pid).load("index")
            return "\n".join(indexer.call_paths(idx, args["symbol"], int(args.get("depth", 4)))) or "symbol not found"
        if name == "agentvault_reveal":
            from .protect import engine

            f = Path(args["file"])
            return engine.reveal(session, pid, f if f.is_absolute() else cwd / f, root)
        raise KeyError(name)

    def handle(self, msg: dict) -> dict | None:
        mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
        if mid is None:
            return None  # notification
        try:
            if method == "initialize":
                result = {"protocolVersion": params.get("protocolVersion", PROTOCOL),
                          "capabilities": {"tools": {"listChanged": False}},
                          "serverInfo": {"name": "agentvault", "version": __version__},
                          "instructions": "Private project knowledge. Call agentvault_context before substantial "
                                          "edits; call agentvault_record and agentvault_sync after verified work."}
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                try:
                    text = self.call(params["name"], params.get("arguments") or {})
                    result = {"content": [{"type": "text", "text": text}], "isError": False}
                except AgentVaultError as exc:
                    result = {"content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}], "isError": True}
                except KeyError as exc:
                    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": f"unknown tool or missing argument {exc}"}}
            else:
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}
            return {"jsonrpc": "2.0", "id": mid, "result": result}
        except Exception as exc:  # never crash the agent's MCP connection
            traceback.print_exc(file=sys.stderr)
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32603, "message": str(exc)}}


def serve(agent: str | None, home: Path | None = None, stdin=None, stdout=None) -> None:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    srv = Server(agent, home)
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        else:
            resp = srv.handle(msg)
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
