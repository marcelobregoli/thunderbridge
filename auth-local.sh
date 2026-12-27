#!/usr/bin/env bash
# Local-only login helper. Passwords/OTP are entered through no-echo TTY prompts.
# The Proton password is entered through a no-echo prompt and is not copied anywhere.
set -euo pipefail
cd "$(dirname "$0")"

# Route Proton verification URLs through the isolated Brave profile that has
# the reviewed Violentmonkey callback script installed.
export PATH="$HOME/.local/share/proton-bridge-bin:$PATH"

BIN="$HOME/.local/bin/thunderbridge"
if [[ ! -x "$BIN" ]]; then
  ./build.sh
fi
username="${1:-}"
if [[ -z "$username" ]]; then
  read -r -p "Proton username/address: " username
fi
if [[ -z "$username" ]]; then
  echo "No username entered." >&2
  exit 1
fi

exec "$BIN" auth "$username"