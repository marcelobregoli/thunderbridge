# Oracle-only Thunderbridge CAPTCHA helper

A dedicated Manifest V3 extension for a dedicated Oracle Brave profile. It runs only on
https://verify.proton.me/ and only when the one-time tb_nonce query parameter is present.
It sends a manually solved CAPTCHA response directly to Oracle's existing one-time
callback at 127.0.0.1:8722.

The extension does not solve CAPTCHAs, store tokens, log tokens, contact a third-party
relay, or operate outside the dedicated browser profile. The service worker checks the
sender origin, nonce, token type and length, and permits one callback per nonce.
The browser profile must be launched with --disable-extensions-except and --load-extension
pointing only to this directory.

No Cloudflare Worker, AWS relay, desktop host, SSH tunnel, or session transfer is needed.