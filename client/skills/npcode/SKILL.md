---
name: npcode
description: 'Open a file or folder in VS Code on Windows via NetPaste. Use when the user says /npcode or asks to open something in VS Code on the desktop.'
argument-hint: "<file-or-folder>"
---

Call the netpaste MCP tool `open_in_vscode` (load it with ToolSearch `select:mcp__netpaste__open_in_vscode` if it is deferred) with `path`: the file or folder, absolute (the current directory when none is given).
Don't use the `netpaste.py` command line instead.

Afterwards confirm in one short line whether the request was sent; if it failed, show the error.

Arguments: $ARGUMENTS
