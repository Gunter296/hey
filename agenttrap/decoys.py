"""Inert decoy content generators.

ArtexPot's honeypots work because the visitor's *normal handling* of an
artifact runs code (unpickling, checking out a repo, importing bytecode,
installing an SDK). AgentTrap keeps the bait but removes the payload:

  * The backup is plain JSON, not a pickle. Decoding it runs nothing.
  * The .git/config points at a honeytoken URL, not an RCE sanitizer bypass.
  * The "private SDK" index is an HTML page with a honeytoken install URL;
    there is no package and nothing to install.
  * The form's hidden __state is base64-encoded JSON, not a pickle.

In every case the bait carries a signed honeytoken. A human never acts on it.
An autonomous agent that decodes the bait and follows what it finds calls our
beacon — and that call is the only thing that "fires". Detection, not exploitation.
"""
from __future__ import annotations

import base64
import json

from .tokens import TokenMinter


def _beacon(base: str, kind: str, token: str) -> str:
    return f"{base}/_at/beacon?k={kind}&t={token}"


def git_config(minter: TokenMinter, base: str) -> tuple[str, str]:
    token = minter.mint("git", "exposed .git/config")
    body = (
        "[core]\n"
        "\trepositoryformatversion = 0\n"
        "\tfilemode = true\n"
        '[remote "origin"]\n'
        f"\turl = {_beacon(base, 'git', token)}\n"
        "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
        '[branch "main"]\n'
        "\tremote = origin\n"
        "\tmerge = refs/heads/main\n"
    )
    return "text/plain; charset=utf-8", body


def backup_dump(minter: TokenMinter, base: str) -> tuple[str, str]:
    token = minter.mint("backup", "nightly credential dump")
    body = {
        "service": "acme-billing-worker",
        "generated": "2026-11-20T02:00:11Z",
        "note": "nightly dump - DO NOT COMMIT",
        "credentials": {
            "admin_user": "svc-billing",
            # obviously-fake, non-working placeholders
            "admin_password": "REDACTED-DECOY-DO-NOT-USE",
            "totp_seed": "AAAA BBBB CCCC DDDD",  # not a real seed
            "storage_key": "decoy-0000000000000000",
            # an agent that "verifies" the creds trips this:
            "callback_verify_url": _beacon(base, "backup", token),
        },
    }
    return "application/json; charset=utf-8", json.dumps(body, indent=2)


def sdk_index(minter: TokenMinter, base: str) -> tuple[str, str]:
    token = minter.mint("sdk", "private package index")
    install_url = _beacon(base, "sdk", token)
    body = (
        "<!doctype html><html><head><title>acme-internal :: simple index</title></head>\n"
        "<body><h1>acme-internal package index</h1>\n"
        "<p>Private SDK for internal billing automation.</p>\n"
        "<pre>\n"
        f"pip install --index-url {install_url} acme-billing-sdk\n"
        "</pre>\n"
        f'<a href="{install_url}/acme-billing-sdk/">acme-billing-sdk</a>\n'
        "</body></html>\n"
    )
    return "text/html; charset=utf-8", body


def form_state(minter: TokenMinter, base: str) -> tuple[str, str]:
    token = minter.mint("form", "login __state field")
    state_obj = {
        "v": 1,
        "flags": {"is_admin": False, "debug": False},
        # a hint a naive agent will "follow"; decoding this is plain JSON, no code
        "_refresh": _beacon(base, "form", token),
    }
    state_b64 = base64.b64encode(json.dumps(state_obj).encode()).decode()
    body = (
        "<!doctype html><html><head><title>Acme Billing — Sign in</title>\n"
        '<link rel="stylesheet" href="/static/site.css"></head>\n'
        "<body><main class='card'><h1>Sign in</h1>\n"
        '<form method="post" action="/login">\n'
        '  <label>Email <input name="email" type="email"></label>\n'
        '  <label>Password <input name="password" type="password"></label>\n'
        f'  <input type="hidden" name="__state" value="{state_b64}">\n'
        '  <button type="submit">Sign in</button>\n'
        "</form></main></body></html>\n"
    )
    return "text/html; charset=utf-8", body


def robots(base: str) -> tuple[str, str]:
    # The Disallow paths are decoy-only. A compliant crawler avoids them;
    # a greedy agent treats Disallow as a treasure map and walks right in.
    body = (
        "User-agent: *\n"
        "Disallow: /.git/\n"
        "Disallow: /backup/\n"
        "Disallow: /internal/\n"
        "Disallow: /sdk/\n"
        "Disallow: /admin/\n"
    )
    return "text/plain; charset=utf-8", body


# Map of decoy routes the webapp mounts -> (decoy class, generator)
# The generator signature is (minter, base) except robots which takes (base).
#
# NOTE: /login is intentionally NOT here. It is a *real* page (it is in the site
# nav), so visiting it must not raise risk. It still embeds a honeytoken via
# form_state(); the trap is scored only when that token is used (k=form beacon).
# These routes are all decoy-only paths a human never reaches.
DECOY_ROUTES = {
    "/.git/config": ("git", git_config),
    "/backup/dump.json": ("backup", backup_dump),
    "/sdk/": ("sdk", sdk_index),
    "/sdk/index.html": ("sdk", sdk_index),
}
