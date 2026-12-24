---
name: npd
description: 'Open a directory in Windows Explorer via NetPaste (default: the current directory). Use when the user says /npd or asks to open a folder in Explorer.'
argument-hint: "[dir]"
---

Call the netpaste MCP tool `open_explorer` (load it with ToolSearch `select:mcp__netpaste__open_explorer` if it is deferred) with `path`: the directory, absolute, or the current directory when none is given.
Don't use the `netpaste.py` command line instead.

Afterwards confirm in one short line whether the request was sent; if it failed, show the error.

Arguments: $ARGUMENTS
