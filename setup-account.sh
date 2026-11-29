#!/usr/bin/env bash
# Interactive, local-only Proton account setup. Never accepts passwords as arguments.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  cat <<'HELP'
Usage: ./setup-account.sh

Prompts for a Proton email address, then starts the local authentication flow.
The Proton password (and any separate mailbox password / 2FA code) is entered
at hidden terminal prompts. Nothing is saved to shell history or passed as an
argument. A generated thunderbridge password is copied to the clipboard.
HELP
  exit 0
fi

if [[ $# -gt 0 ]]; then
  echo "This setup intentionally takes no arguments; run it and enter the email at the prompt." >&2
  exit 2
fi

printf '\nProton account setup — local terminal only\n'
read -r -p 'Proton email address: ' email
email="${email//[[:space:]]/}"
if [[ ! "$email" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]]; then
  echo 'That does not look like a valid email address.' >&2
  exit 2
fi

printf '\nAccount: %s\n' "$email"
printf '%s\n' 'Next, enter the Proton password at the hidden prompt. It will not be displayed.'
printf '%s\n' 'If Proton uses a separate mailbox password or 2FA, the bridge will prompt for those too.'
printf '\n'
exec ./auth-local.sh "$email"
