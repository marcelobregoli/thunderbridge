"use strict";
(() => {
  window.addEventListener("tb-captcha-token", (event) => {
    const detail = event.detail;
    if (!detail || typeof detail.token !== "string" ||
        typeof detail.nonce !== "string" ||
        !/^[A-Za-z0-9_-]{32}$/.test(detail.nonce) ||
        detail.token.length < 1 || detail.token.length > 4096) return;
    chrome.runtime.sendMessage({
      type: "THUNDERBRIDGE_CAPTCHA_TOKEN",
      nonce: detail.nonce,
      token: detail.token
    }).then((result) => {
      const box = document.getElementById("tb-captcha-status") || document.createElement("div");
      box.id = "tb-captcha-status";
      box.textContent = result && result.ok
        ? "Thunderbridge: CAPTCHA response delivered to the local Oracle callback."
        : "Thunderbridge: local callback unavailable; stop and retry authentication.";
      box.style.cssText = "position:fixed;z-index:2147483647;top:0;left:0;right:0;padding:10px;background:#222;color:#fff;font:14px monospace";
      (document.body || document.documentElement).appendChild(box);
    }).catch(() => {});
  }, true);
})();