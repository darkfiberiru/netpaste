---
name: npo
description: 'Open a file with its default Windows application via NetPaste. Use when the user says /npo or asks to open a file on the desktop.'
argument-hint: "<file>"
---

Call the netpaste MCP tool `open_file_with_default` (load it with ToolSearch `select:mcp__netpaste__open_file_with_default` if it is deferred) with `file_path`: the file, absolute.
Don't use the `netpaste.py` command line instead.

Afterwards confirm in one short line whether the request was sent; if it failed, show the error.

Arguments: $ARGUMENTS
