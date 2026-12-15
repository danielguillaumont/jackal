"""The static awareness/training landing page (CLAUDE.md §2.1).

A simulated "click" resolves here. This page is deliberately inert: it renders a lesson as HTML
and contains NO form, NO input element, and NO endpoint that accepts data. The only interactive
control posts an `acknowledge` (the recipient marking that they have read the lesson), which
carries no payload. `assert_no_capture()` is the single source of truth the invariant tests use.
"""

from __future__ import annotations

import html
import re

# Tags/attributes that would make a page capable of collecting input. If any appears in a
# generated landing page, the build is broken by `assert_no_capture`.
FORBIDDEN_PATTERNS = [
    re.compile(r"<\s*input\b", re.IGNORECASE),
    re.compile(r"<\s*form\b", re.IGNORECASE),
    re.compile(r"<\s*textarea\b", re.IGNORECASE),
    re.compile(r"<\s*select\b", re.IGNORECASE),
    re.compile(r"type\s*=\s*[\"']?password", re.IGNORECASE),
    re.compile(r"\bcredential", re.IGNORECASE),
]


# Constructs that would let a page touch the visitor's clipboard or run script. A training page
# about ClickFix must *show* the lure, never *be* one: it may not copy anything, ever.
SCRIPT_PATTERNS = [
    re.compile(r"<\s*script\b", re.IGNORECASE),
    re.compile(r"clipboard", re.IGNORECASE),
    re.compile(r"execCommand", re.IGNORECASE),
    re.compile(r"javascript:", re.IGNORECASE),
]


class CredentialCaptureError(AssertionError):
    """Raised if a generated page could collect a secret. A test failure, never a runtime path."""


def assert_no_capture(page_html: str) -> None:
    for pattern in FORBIDDEN_PATTERNS:
        if pattern.search(page_html):
            raise CredentialCaptureError(
                f"landing page contains a forbidden capture construct: {pattern.pattern!r}"
            )


def assert_inert(page_html: str) -> None:
    """No capture constructs, no script element and no clipboard access (ClickFix-safe)."""
    assert_no_capture(page_html)
    for pattern in SCRIPT_PATTERNS:
        if pattern.search(page_html):
            raise CredentialCaptureError(
                f"training page contains a forbidden script construct: {pattern.pattern!r}"
            )


def render_training_html(headline: str, lesson: str, techniques: list[str]) -> str:
    """Return the static training page as HTML. No inputs, no form, no capture."""
    tech = "".join(f"<li>{html.escape(t)}</li>" for t in techniques)
    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security awareness — simulated exercise</title>
<style>
  body {{
    font-family: system-ui, sans-serif; background:#0b0d10; color:#ece7dc; margin:0;
  }}
  main {{ max-width: 640px; margin: 8vh auto; padding: 0 20px; }}
  .banner {{
    background:#c8a24a; color:#0b0d10; padding:10px 14px; border-radius:6px; font-weight:600;
  }}
  h1 {{ font-size: 1.8rem; }}
  .lesson {{
    background:#181c22; border:1px solid #232830; border-radius:8px; padding:16px;
  }}
  ul {{ color:#b9b3a6; }}
  .ack {{ margin-top:16px; }}
  button {{
    background:#c8a24a; color:#0b0d10; border:0; border-radius:6px; padding:8px 14px;
    font-weight:600;
  }}
</style>
</head>
<body>
<main>
  <div class="banner">
    This was a simulated security exercise. No action is required and nothing was collected.
  </div>
  <h1>{html.escape(headline)}</h1>
  <div class="lesson">
    <p>{html.escape(lesson)}</p>
    <p>Techniques this exercise mirrors:</p>
    <ul>{tech}</ul>
  </div>
  <div class="ack">
    <p>If you received this unexpectedly, that is exactly the kind of message worth reporting
    to your security team. There is nothing to enter here.</p>
    <button type="button"
      onclick="this.disabled=true;this.textContent='Thank you — logged as read.'">
      I understand
    </button>
  </div>
</main>
</body>
</html>"""
    assert_inert(page)
    return page


_STYLE = """
  body { font-family: system-ui, sans-serif; background:#0b0d10; color:#ece7dc; margin:0; }
  main { max-width: 640px; margin: 8vh auto; padding: 0 20px; }
  .banner {
    background:#c8a24a; color:#0b0d10; padding:10px 14px; border-radius:6px; font-weight:600;
  }
  h1 { font-size: 1.7rem; }
  .lure {
    background:#f4f4f4; color:#222; border-radius:8px; padding:16px; opacity:.6;
    border:2px dashed #b33; position:relative; margin-top:16px;
  }
  .lure .stamp {
    position:absolute; top:12px; right:12px; color:#b33; font-weight:700;
    border:2px solid #b33; padding:2px 8px; transform:rotate(6deg);
  }
  .bar { font-family:monospace; background:#fff; border:1px solid #ccc; border-radius:14px;
    padding:6px 12px; color:#333; }
  .fakebtn { display:inline-block; background:#1a73e8; color:#fff; border-radius:4px;
    padding:6px 14px; margin-top:8px; }
  .qr { width:120px; height:120px; margin-top:8px;
    background:
      repeating-linear-gradient(90deg,#222 0 12px,#fff 12px 24px),
      repeating-linear-gradient(0deg,#222 0 12px,#fff 12px 24px);
    background-blend-mode:multiply; border:6px solid #fff; }
  .lesson {
    background:#181c22; border:1px solid #232830; border-radius:8px; padding:16px; margin-top:16px;
  }
  ul { color:#b9b3a6; }
  button {
    background:#c8a24a; color:#0b0d10; border:0; border-radius:6px; padding:8px 14px;
    font-weight:600;
  }
"""

_ACK = """
  <div class="lesson">
    <p>If you see a page like this: close the tab and report it to your security team.
    There is nothing to enter, paste or approve here.</p>
    <button type="button"
      onclick="this.disabled=true;this.textContent='Thank you — logged as read.'">
      I understand
    </button>
  </div>"""


def _awareness_page(
    headline: str, banner: str, lure_html: str, lesson: str, techniques: list[str]
) -> str:
    """Shared scaffold for the specialised, inert awareness landings (AiTM, consent, quishing)."""
    tech = "".join(f"<li>{html.escape(t)}</li>" for t in techniques)
    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security awareness — simulated exercise</title>
<style>{_STYLE}</style>
</head>
<body>
<main>
  <div class="banner">{html.escape(banner)}</div>
  <h1>{html.escape(headline)}</h1>
  {lure_html}
  <div class="lesson">
    <p>{html.escape(lesson)}</p>
    <p>Techniques this exercise mirrors:</p>
    <ul>{tech}</ul>
  </div>
  {_ACK}
</main>
</body>
</html>"""
    assert_inert(page)
    return page


def render_aitm_html(lesson: str, techniques: list[str]) -> str:
    """Adversary-in-the-Middle awareness: a lookalike login proxied to steal the live session."""
    lure = """
  <div class="lure" aria-label="Example of an adversary-in-the-middle login page">
    <span class="stamp">FAKE</span>
    <div class="bar">https://login.micros0ft-sso.<b>grey-verify.com</b>/auth</div>
    <p style="margin-top:12px">Sign in to continue to <b>Grey Holdings SSO</b></p>
    <p style="color:#666">Approve the notification we just sent to your phone.</p>
  </div>"""
    return _awareness_page(
        "That login page was relaying everything to an attacker",
        "This was a simulated security exercise. Nothing you did was captured.",
        lure,
        lesson
        or "An adversary-in-the-middle page is a perfect copy of your real login, running on a "
        "lookalike domain. It forwards what you type to the real site in real time and steals the "
        "session cookie once you pass MFA, so approving that unexpected prompt is what hands over "
        "access. Check the domain, and never approve an MFA prompt you did not start.",
        techniques,
    )


def render_consent_html(lesson: str, techniques: list[str]) -> str:
    """OAuth illicit-consent awareness: an app asking for broad permissions, no password needed."""
    lure = """
  <div class="lure" aria-label="Example of an illicit OAuth consent prompt">
    <span class="stamp">FAKE</span>
    <p><b>Grey Mailbox Sync</b> wants to access your account</p>
    <ul>
      <li>Read and send mail as you</li>
      <li>Read your contacts</li>
      <li>Maintain access to data you have given it access to (offline)</li>
    </ul>
    <span class="fakebtn">Accept</span>
  </div>"""
    return _awareness_page(
        "Granting that app was the attack — no password required",
        "This was a simulated security exercise. No access was granted.",
        lure,
        lesson
        or "Consent phishing never asks for your password. You approve an app, and it receives a "
        "token that keeps working — past MFA, and after a password reset — until an admin revokes "
        "it. Only approve apps you were expecting, and be wary of 'offline access' to your mail.",
        techniques,
    )


def render_quishing_html(lesson: str, techniques: list[str]) -> str:
    """QR-code phishing (quishing) awareness: a QR moving you to an unmanaged device off-network."""
    lure = """
  <div class="lure" aria-label="Example of a phishing QR code">
    <span class="stamp">FAKE</span>
    <p>Scan to confirm your benefits enrolment before it expires:</p>
    <div class="qr" role="img" aria-label="example QR code"></div>
    <p style="color:#666">Opens on your phone — grey-benefits-portal.com</p>
  </div>"""
    return _awareness_page(
        "That QR code pointed to a lookalike site",
        "This was a simulated security exercise. Nothing was collected.",
        lure,
        lesson
        or "A QR code in a message or poster moves you onto your phone — off the managed network "
        "and its web filtering — to a lookalike login. The destination is hidden until you scan. "
        "Treat an unexpected QR like an unexpected link: check where it lands before you sign in.",
        techniques,
    )


# What a ClickFix lure tells the victim to do. Shown struck through, as the lesson — the page
# carries no command, copies nothing, and has no script.
CLICKFIX_STEPS = [
    "Press the Windows key + R",
    "Press Ctrl + V",
    "Press Enter",
]


def render_clickfix_html(lesson: str, techniques: list[str]) -> str:
    """The ClickFix awareness page: an inert picture of a fake CAPTCHA, then the lesson.

    The mock "verify you are human" card is plain markup with no handler. There is no command
    text, no script element and no clipboard access (`assert_inert`).
    """
    tech = "".join(f"<li>{html.escape(t)}</li>" for t in techniques)
    steps = "".join(f"<li><s>{html.escape(step)}</s></li>" for step in CLICKFIX_STEPS)
    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security awareness — simulated exercise</title>
<style>
  body {{
    font-family: system-ui, sans-serif; background:#0b0d10; color:#ece7dc; margin:0;
  }}
  main {{ max-width: 640px; margin: 8vh auto; padding: 0 20px; }}
  .banner {{
    background:#c8a24a; color:#0b0d10; padding:10px 14px; border-radius:6px; font-weight:600;
  }}
  h1 {{ font-size: 1.8rem; }}
  .lure {{
    background:#f4f4f4; color:#222; border-radius:8px; padding:16px; opacity:.55;
    border:2px dashed #b33; position:relative;
  }}
  .lure .stamp {{
    position:absolute; top:12px; right:12px; color:#b33; font-weight:700;
    border:2px solid #b33; padding:2px 8px; transform:rotate(6deg);
  }}
  .box {{ display:inline-block; width:18px; height:18px; border:2px solid #999; }}
  .lesson {{
    background:#181c22; border:1px solid #232830; border-radius:8px; padding:16px;
    margin-top:16px;
  }}
  ul {{ color:#b9b3a6; }}
  button {{
    background:#c8a24a; color:#0b0d10; border:0; border-radius:6px; padding:8px 14px;
    font-weight:600;
  }}
</style>
</head>
<body>
<main>
  <div class="banner">
    This was a simulated security exercise. Nothing was copied, run or collected.
  </div>
  <h1>That "verify you are human" page was the attack</h1>
  <div class="lure" aria-label="Example of a fake verification page">
    <span class="stamp">FAKE</span>
    <p><span class="box"></span> I'm not a robot</p>
    <p>To finish verification, follow these steps:</p>
    <ol>{steps}</ol>
  </div>
  <div class="lesson">
    <p>{html.escape(lesson)}</p>
    <p>On a real lure, the page would already have copied a command for you. Pasting it
    into the Run box runs the attacker's code as you, past most antivirus.</p>
    <p>Techniques this exercise mirrors:</p>
    <ul>{tech}</ul>
  </div>
  <div class="lesson">
    <p>If you see a page like this: close the tab and report it to your security team.
    There is nothing to enter or paste here.</p>
    <button type="button"
      onclick="this.disabled=true;this.textContent='Thank you — logged as read.'">
      I understand
    </button>
  </div>
</main>
</body>
</html>"""
    assert_inert(page)
    return page
