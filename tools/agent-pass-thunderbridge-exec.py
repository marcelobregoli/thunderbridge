#!/usr/bin/env python3
"""Validate one Agent Pass entry and pass credentials to Thunderbridge over fd 3.

Run only as Agent Pass's child:
  agent-pass run <label> -- thunderbridge-agent-pass-exec auth <user>

The wrapper execs Thunderbridge in-place. Agent Pass secret environment variables
are not inherited by Thunderbridge; the only secret handoff is an anonymous pipe.
"""
from __future__ import annotations

import json
import os
import re
import sys
from urllib.parse import urlsplit

THUNDERBRIDGE = os.environ.get("THUNDERBRIDGE_BIN") or "/usr/local/bin/thunderbridge"
def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3) or argv[0] != "auth" or (len(argv) == 3 and argv[2] != "--store-bridge-password"):
        print("AUTH_ABORTED: only the scoped Proton auth command is permitted.", file=sys.stderr)
        return 64

    account = argv[1]
    if not re.fullmatch(r"[A-Za-z0-9._+-]{1,64}", account):
        print("AUTH_ABORTED: invalid Proton account identifier.", file=sys.stderr)
        return 64

    label = os.environ.get("AGENT_PASS_LABEL", "")
    if not label or any(c in label for c in "\x00\r\n"):
        print("AUTH_ABORTED: missing or invalid Agent Pass label.", file=sys.stderr)
        return 65
    stored_username = os.environ.get("AGENT_PASS_USERNAME", "").strip()
    local_username, separator, domain = stored_username.partition("@")
    if local_username.casefold() != account.casefold() or (separator and domain.casefold() not in {
        "proton.me", "protonmail.com", "protonmail.ch", "pm.me"
    }):
        print("AUTH_ABORTED: Agent Pass label/account mismatch.", file=sys.stderr)
        return 65
    origin = urlsplit(os.environ.get("AGENT_PASS_URL", ""))
    if origin.scheme != "https" or origin.hostname != "account.proton.me" or origin.path not in ("", "/") or origin.query or origin.fragment:
        print("AUTH_ABORTED: unexpected credential origin.", file=sys.stderr)
        return 65

    password = os.environ.get("AGENT_PASS_PASSWORD", "")
    if not password:
        print("AUTH_ABORTED: the approved Agent Pass entry has no password.", file=sys.stderr)
        return 66
    totp = os.environ.get("AGENT_PASS_TOTP", "")

    # Encode into a mutable buffer and hand it to the child over an anonymous
    # pipe. No secret is put in argv, a file, or the child's environment.
    payload = bytearray(json.dumps({
        "username": account,
        "password": password,
        "mailbox_password": os.environ.get("AGENT_PASS_MAILBOX_PASSWORD", ""),
        "totp": totp,
        "url": "https://account.proton.me/",
    }, separators=(",", ":")).encode())
    read_fd, write_fd = os.pipe()
    try:
        view = memoryview(payload)
        while view:
            written = os.write(write_fd, view)
            view = view[written:]
    finally:
        os.close(write_fd)
        for index in range(len(payload)):
            payload[index] = 0

    if read_fd != 3:
        os.dup2(read_fd, 3)
        os.close(read_fd)
    os.set_inheritable(3, True)

    clean_env = {
        key: value for key, value in os.environ.items()
        if not key.startswith("AGENT_PASS_")
    }
    clean_env["THUNDERBRIDGE_CREDENTIAL_FD"] = "3"
    os.execve(THUNDERBRIDGE, [THUNDERBRIDGE, *argv], clean_env)
    return 127


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))