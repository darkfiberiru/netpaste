---
name: npurl
description: 'Open a URL in the default Windows browser via NetPaste. Use when the user says /npurl or asks to open a link on the desktop.'
argument-hint: "<url>"
---

Call the netpaste MCP tool `open_url_in_browser` (load it with ToolSearch `select:mcp__netpaste__open_url_in_browser` if it is deferred) with `url`: the URL, http or https (other kinds get a warning dialog on the desktop).
Don't use the `netpaste.py` command line instead.

Afterwards confirm in one short line whether the request was sent; if it failed, show the error.

Arguments: $ARGUMENTS
