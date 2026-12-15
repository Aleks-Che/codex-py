"""Pure HTML/config builders for optional local Monaco diff and xterm.js WebEngine views.

Zero Qt or QtWebEngine imports at module level: these builders generate strict
CSP-protected, XSS-escaped HTML shells ready to load optional local bundles and
a restricted QWebChannel bridge.
"""

from __future__ import annotations

import html
import json
from dataclasses import dataclass
from typing import Any, Literal

_STRICT_CSP = (
    "default-src 'self' 'unsafe-inline'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'none'; "
    "object-src 'none'; "
    "base-uri 'none'"
)


def _safe_json_for_script(payload: Any) -> str:
    """Serialize ``payload`` to JSON safe for embedding inside an HTML ``<script>`` tag.

    Escapes ``<``, ``>``, ``&``, and Unicode line separators so untrusted inputs
    such as ``</script>`` or ``<!--`` can never break out of the script context.
    """
    raw = json.dumps(payload, ensure_ascii=True)
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


@dataclass(frozen=True, slots=True)
class MonacoDiffConfig:
    """Configuration for building an optional local Monaco diff editor HTML shell."""

    file_path: str
    original_text: str
    modified_text: str
    theme: Literal["dark", "light"] = "dark"


def build_monaco_diff_html(cfg: MonacoDiffConfig) -> str:
    """Generate a self-contained, CSP-hardened HTML shell for an optional Monaco diff view."""
    escaped_title = html.escape(cfg.file_path, quote=True)
    is_dark = cfg.theme == "dark"
    bg_color = "#0d1117" if is_dark else "#ffffff"
    fg_color = "#e6edf3" if is_dark else "#1f2328"
    header_bg = "#161b22" if is_dark else "#f6f8fa"
    border_color = "#30363d" if is_dark else "#d0d7de"

    payload_json = _safe_json_for_script(
        {
            "filePath": cfg.file_path,
            "originalText": cfg.original_text,
            "modifiedText": cfg.modified_text,
            "theme": "vs-dark" if is_dark else "vs",
        }
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta http-equiv="Content-Security-Policy" content="{_STRICT_CSP}" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Diff - {escaped_title}</title>
  <style>
    html, body {{
      margin: 0;
      padding: 0;
      width: 100%;
      height: 100%;
      background: {bg_color};
      color: {fg_color};
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }}
    #header {{
      padding: 6px 12px;
      background: {header_bg};
      border-bottom: 1px solid {border_color};
      font-size: 12px;
      font-weight: 600;
    }}
    #editor-root {{
      flex: 1 1 auto;
      width: 100%;
      height: 100%;
      overflow: auto;
    }}
    pre.fallback-diff {{
      margin: 0;
      padding: 12px;
      font-family: Consolas, "SF Mono", Menlo, monospace;
      font-size: 12px;
      white-space: pre;
    }}
  </style>
</head>
<body>
  <div id="header">{escaped_title}</div>
  <div id="editor-root" data-theme="{html.escape(cfg.theme, quote=True)}"></div>
  <script>
    (function () {{
      "use strict";
      var CONFIG = {payload_json};
      var diffBridge = null;

      function attachBridge() {{
        if (
          window.qt &&
          window.qt.webChannelTransport &&
          typeof window.QWebChannel === "function"
        ) {{
          new window.QWebChannel(window.qt.webChannelTransport, function (channel) {{
            diffBridge = channel.objects && channel.objects.codexDiffBridge
              ? channel.objects.codexDiffBridge
              : null;
          }});
        }}
      }}

      function submitInlineComment(lineRange, selectedText) {{
        if (diffBridge && typeof diffBridge.onInlineComment === "function") {{
          diffBridge.onInlineComment(CONFIG.filePath, String(lineRange), String(selectedText));
        }}
      }}

      function mountEditor() {{
        var root = document.getElementById("editor-root");
        if (!root) {{
          return;
        }}
        if (window.monaco && window.monaco.editor) {{
          var diffEditor = window.monaco.editor.createDiffEditor(root, {{
            theme: CONFIG.theme,
            readOnly: true,
            automaticLayout: true
          }});
          diffEditor.setModel({{
            original: window.monaco.editor.createModel(CONFIG.originalText, "plaintext"),
            modified: window.monaco.editor.createModel(CONFIG.modifiedText, "plaintext")
          }});
          window.__codexDiffEditor = diffEditor;
        }} else {{
          var pre = document.createElement("pre");
          pre.className = "fallback-diff";
          pre.textContent = (
            "--- original\\n" + CONFIG.originalText + "\\n+++ modified\\n" + CONFIG.modifiedText
          );
          root.appendChild(pre);
        }}
      }}

      window.__codexDiffConfig = CONFIG;
      window.__codexSubmitInlineComment = submitInlineComment;
      attachBridge();
      mountEditor();
    }})();
  </script>
</body>
</html>
"""


@dataclass(frozen=True, slots=True)
class XtermTerminalConfig:
    """Configuration for building an optional local xterm.js PTY terminal HTML shell."""

    session_id: str
    font_family: str = "Consolas, monospace"
    font_size: int = 13


def build_xterm_html(cfg: XtermTerminalConfig) -> str:
    """Generate a self-contained, CSP-hardened HTML shell for an optional xterm.js PTY bridge."""
    escaped_session = html.escape(cfg.session_id, quote=True)
    clamped_font_size = max(8, min(int(cfg.font_size), 48))

    payload_json = _safe_json_for_script(
        {
            "sessionId": cfg.session_id,
            "fontFamily": cfg.font_family,
            "fontSize": clamped_font_size,
        }
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta http-equiv="Content-Security-Policy" content="{_STRICT_CSP}" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Terminal - {escaped_session}</title>
  <style>
    html, body {{
      margin: 0;
      padding: 0;
      width: 100%;
      height: 100%;
      background: #0b0f14;
      color: #e6edf3;
      overflow: hidden;
    }}
    #terminal-root {{
      width: 100%;
      height: 100%;
      box-sizing: border-box;
      padding: 6px;
      font-family: var(--term-font, monospace);
      font-size: {clamped_font_size}px;
    }}
    pre.fallback-terminal {{
      margin: 0;
      width: 100%;
      height: 100%;
      overflow: auto;
      white-space: pre-wrap;
      font-family: inherit;
      font-size: inherit;
    }}
  </style>
</head>
<body>
  <div id="terminal-root" data-session-id="{escaped_session}"></div>
  <script>
    (function () {{
      "use strict";
      var CONFIG = {payload_json};
      var terminalBridge = null;
      var terminalInstance = null;
      var fallbackNode = null;

      document.documentElement.style.setProperty("--term-font", CONFIG.fontFamily);

      function writeOutput(chunk) {{
        var text = String(chunk);
        if (terminalInstance && typeof terminalInstance.write === "function") {{
          terminalInstance.write(text);
        }} else if (fallbackNode) {{
          fallbackNode.textContent += text;
        }}
      }}

      function sendInput(data) {{
        if (terminalBridge && typeof terminalBridge.writeInput === "function") {{
          terminalBridge.writeInput(CONFIG.sessionId, String(data));
        }}
      }}

      function attachBridge() {{
        if (
          window.qt &&
          window.qt.webChannelTransport &&
          typeof window.QWebChannel === "function"
        ) {{
          new window.QWebChannel(window.qt.webChannelTransport, function (channel) {{
            terminalBridge = channel.objects && channel.objects.codexTerminalBridge
              ? channel.objects.codexTerminalBridge
              : null;
          }});
        }}
      }}

      function mountTerminal() {{
        var root = document.getElementById("terminal-root");
        if (!root) {{
          return;
        }}
        if (typeof window.Terminal === "function") {{
          terminalInstance = new window.Terminal({{
            fontFamily: CONFIG.fontFamily,
            fontSize: CONFIG.fontSize,
            cursorBlink: true
          }});
          terminalInstance.open(root);
          terminalInstance.onData(function (data) {{
            sendInput(data);
          }});
        }} else {{
          fallbackNode = document.createElement("pre");
          fallbackNode.className = "fallback-terminal";
          root.appendChild(fallbackNode);
        }}
      }}

      window.__codexXtermConfig = CONFIG;
      window.__codexXtermWrite = writeOutput;
      window.__codexXtermSendInput = sendInput;
      attachBridge();
      mountTerminal();
    }})();
  </script>
</body>
</html>
"""
