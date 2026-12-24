---
name: np
description: 'Send text to the Windows clipboard via NetPaste, formatted for Slack, Gmail, Docs or Word when it is written in markdown or Slack markup. Use when the user says /np, "np me", "np that", or asks to put text, an answer, a draft or part of a file on their clipboard.'
argument-hint: "[text]"
---

Send text to the Windows clipboard with the netpaste MCP tool `send_to_clipboard`
(load it with ToolSearch `select:mcp__netpaste__send_to_clipboard` if it is deferred).
Don't use the `netpaste.py` command line: it has no markdown support on most boxes.

**What to send**
- Argument text given: send exactly that.
- No argument: send what the user most likely means, usually the answer, draft or snippet
  just produced. Part of a file (only the body below a header, say): read the file and send
  just that part. Don't send framing such as "Here's the draft:".

**Pick `format` from what the text is written in, and where it is going**
- `markdown`: markdown prose (`**bold**`, `- ` bullets, `` `code` ``, headings, links) that
  will be pasted into email, Slack, Google Docs, Word or Outlook. Without it, those apps show
  the raw marks.
- `slack`: Slack markup (`*bold*`, `_italic_`, `~strike~`, `<url|label>`). In Slack markup
  `*x*` is bold, but in markdown it is italic. A `.md` file can hold Slack markup, so decide
  from the content, not the file name.
- `html`: an HTML page or fragment.
- `plain` (the default): code, logs, commands, paths, and anything going into a terminal or
  editor.
- If you can't tell where it is going, prose with markdown marks gets `markdown`.

Afterwards say in one line what you sent and in which format. The user approves the paste
in a dialog on the desktop, so "sent" means it was delivered, not that it is on the
clipboard yet.

Argument text: $ARGUMENTS
