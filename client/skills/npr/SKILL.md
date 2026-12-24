---
name: npr
description: 'Restart the NetPaste PowerShell server on Windows. Use when the user says /npr or asks to restart NetPaste.'
---

Call the netpaste MCP tool `restart_netpaste_server` (load it with ToolSearch `select:mcp__netpaste__restart_netpaste_server` if it is deferred) with no arguments.
Don't use the `netpaste.py` command line instead.

Afterwards confirm in one short line whether the request was sent; if it failed, show the error.
