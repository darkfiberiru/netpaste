---
name: npf
description: 'Send a file''s contents to the Windows clipboard via NetPaste, formatted when the file is markdown, Slack markup or HTML. Use when the user says /npf or asks to put a file on their clipboard.'
argument-hint: "<file> [plain|markdown|slack|html]"
---

Send the file to the Windows clipboard with the netpaste MCP tool `send_file_to_clipboard`
(load it with ToolSearch `select:mcp__netpaste__send_file_to_clipboard` if it is deferred).
Pass an absolute `file_path`.

**`format`**
- A format given after the file name: pass it.
- None given: leave `format` out, and the tool takes it from the extension (`.md` and
  `.markdown` markdown, `.html` and `.htm` html, anything else plain). Override it when the
  content says otherwise: look at the start of a `.md` file, and if it uses Slack markup
  (`*bold*` with single asterisks, `<url|label>` links) pass `slack`. A `.txt` file of
  markdown prose headed for email or Docs gets `markdown`.
- To send only part of the file (the body without a filing header, say), read it and send
  that part with `send_to_clipboard` and a format instead, as the np skill describes.

Afterwards say in one line what was sent and in which format. The user approves the paste in
a dialog on the desktop.

Arguments: $ARGUMENTS
