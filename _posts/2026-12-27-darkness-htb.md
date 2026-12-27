---
title: "Darkness HackTheBox"
date: 2026-12-27 19:30:00 +0530
tags: [WriteUp, Darkness, HTB, Enumeration, Active Directory, TeamCity, CVE-2026-63077, CVE-2026-54121, Certighost, ADCS, PKINIT, DCSync, WinRM, Password Decryption, Privilege Escalation, Windows]
categories: [WriteUps, HackTheBox]
image:
  path: /assets/images/Darkness_HTB/preview_darkness.png
---
<style>
article:has(#darkness-lock) .readtime { display: none; }

#darkness-lock { margin: 0.4rem 0 1.6rem; }
#darkness-lock .dl-card {
  position: relative;
  max-width: 640px;
  margin: 0 auto;
  padding: clamp(1.6rem, 4vw, 2.6rem) clamp(1.2rem, 4vw, 2.4rem);
  text-align: center;
  border: 1px solid var(--main-border-color);
  border-radius: var(--radius-panel, 20px);
  background: linear-gradient(180deg, rgba(255, 255, 255, 0.035), rgba(255, 255, 255, 0)), var(--card-bg);
  box-shadow: var(--card-shadow);
  overflow: hidden;
  isolation: isolate;
}
#darkness-lock .dl-card::before {
  content: '';
  position: absolute;
  inset: 0 0 auto 0;
  height: 2px;
  background: var(--grad-accent);
  opacity: 0.9;
}
#darkness-lock .dl-card::after {
  content: '';
  position: absolute;
  inset: -45% -25% auto -35%;
  height: 135%;
  z-index: -1;
  background: radial-gradient(52% 62% at 35% 30%, rgba(245, 40, 63, 0.18), transparent 70%);
  pointer-events: none;
}
#darkness-lock .dl-icon {
  display: inline-grid;
  place-items: center;
  width: 4rem;
  height: 4rem;
  margin-bottom: 1rem;
  border: 1px solid var(--accent-line);
  border-radius: 50%;
  background: radial-gradient(circle at 30% 25%, rgba(245, 40, 63, 0.28), rgba(245, 40, 63, 0.08));
  color: var(--accent-bright);
  font-size: 1.5rem;
  box-shadow: 0 0 0 6px rgba(245, 40, 63, 0.06), 0 14px 34px -18px var(--accent);
  animation: dl-pulse 2.8s ease-in-out infinite;
}
@keyframes dl-pulse {
  0%, 100% { box-shadow: 0 0 0 6px rgba(245, 40, 63, 0.06), 0 14px 34px -18px var(--accent); }
  50% { box-shadow: 0 0 0 10px rgba(245, 40, 63, 0.09), 0 16px 40px -16px var(--accent); }
}
#darkness-lock .dl-kicker {
  display: block;
  margin-bottom: 0.45rem;
  font-family: var(--font-mono);
  font-size: 0.6rem;
  font-weight: 600;
  letter-spacing: 0.18em;
  text-transform: uppercase;
  color: var(--accent-bright);
}
#darkness-lock .dl-title {
  margin: 0 0 0.65rem;
  font-family: var(--font-display);
  font-size: clamp(1.3rem, 2.6vw, 1.7rem);
  font-weight: 700;
  letter-spacing: -0.01em;
  color: var(--heading-color);
}
#darkness-lock .dl-copy {
  max-width: 46ch;
  margin: 0 auto 1.35rem;
  color: var(--text-muted-color);
  font-size: 0.88rem;
  line-height: 1.65;
}
#darkness-lock .dl-copy strong { color: var(--text-color); }
#darkness-lock .dl-form { max-width: 440px; margin: 0 auto; text-align: left; }
#darkness-lock .dl-label {
  display: block;
  margin: 0 0 0.4rem;
  font-family: var(--font-mono);
  font-size: 0.58rem;
  letter-spacing: 0.14em;
  text-transform: uppercase;
  color: var(--text-muted-color);
}
#darkness-lock .dl-field {
  position: relative;
  display: flex;
  align-items: center;
  border: 1px solid var(--main-border-color);
  border-radius: 12px;
  background: rgba(128, 128, 128, 0.06);
  transition: border-color 0.2s ease, box-shadow 0.2s ease, background 0.2s ease;
}
#darkness-lock .dl-field:focus-within {
  border-color: var(--accent-line);
  background: rgba(128, 128, 128, 0.09);
  box-shadow: 0 0 0 3px var(--accent-soft);
}
#darkness-lock .dl-field-ico { padding: 0 0 0 0.8rem; color: var(--text-muted-color); font-size: 0.78rem; }
#darkness-lock .dl-input {
  flex: 1 1 auto;
  min-width: 0;
  height: 2.75rem;
  padding: 0 0.6rem;
  border: 0;
  outline: none;
  background: transparent;
  color: var(--heading-color);
  font-family: var(--font-mono);
  font-size: 0.8rem;
  letter-spacing: 0.04em;
}
#darkness-lock .dl-input::placeholder { color: var(--text-muted-color); opacity: 0.7; }
#darkness-lock .dl-reveal {
  display: inline-grid;
  place-items: center;
  width: 2.4rem;
  height: 2.4rem;
  margin-right: 0.2rem;
  border: 0;
  border-radius: 9px;
  background: transparent;
  color: var(--text-muted-color);
  cursor: pointer;
  transition: color 0.18s ease, background 0.18s ease;
}
#darkness-lock .dl-reveal:hover { color: var(--accent-bright); background: var(--accent-soft); }
#darkness-lock .dl-hint { margin: 0.5rem 0 0; font-size: 0.7rem; line-height: 1.5; color: var(--text-muted-color); }
#darkness-lock .dl-error {
  margin: 0.55rem 0 0;
  padding: 0.5rem 0.7rem;
  border: 1px solid rgba(245, 40, 63, 0.4);
  border-radius: 9px;
  background: rgba(245, 40, 63, 0.1);
  color: var(--accent-bright);
  font-size: 0.74rem;
  line-height: 1.5;
}
#darkness-lock .dl-error[hidden] { display: none; }
#darkness-lock .dl-submit {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 0.5rem;
  width: 100%;
  margin-top: 0.9rem;
  padding: 0.72rem 1.1rem;
  border: 1px solid transparent;
  border-radius: 12px;
  background: var(--grad-accent);
  color: #fff;
  font-family: var(--font-display);
  font-size: 0.84rem;
  font-weight: 600;
  letter-spacing: 0.02em;
  cursor: pointer;
  box-shadow: 0 16px 34px -20px var(--accent);
  transition: transform 0.2s ease, filter 0.2s ease, opacity 0.2s ease;
}
#darkness-lock .dl-submit:hover { transform: translateY(-1px); filter: brightness(1.07); }
#darkness-lock .dl-submit:active { transform: translateY(0); }
#darkness-lock .dl-submit:disabled { opacity: 0.65; cursor: progress; transform: none; }
#darkness-lock .dl-note {
  display: flex;
  align-items: flex-start;
  gap: 0.5rem;
  max-width: 44ch;
  margin: 1.15rem auto 0;
  color: var(--text-muted-color);
  font-size: 0.68rem;
  line-height: 1.55;
  text-align: left;
}
#darkness-lock .dl-note i { margin-top: 0.2rem; color: var(--accent-bright); font-size: 0.7rem; }
#darkness-lock.dl-shake .dl-card { animation: dl-shake 0.4s ease; }
@keyframes dl-shake {
  0%, 100% { transform: translateX(0); }
  20% { transform: translateX(-6px); }
  40% { transform: translateX(5px); }
  60% { transform: translateX(-4px); }
  80% { transform: translateX(3px); }
}
#darkness-lock .dl-unlocked { animation: dl-reveal 0.35s ease; }
@keyframes dl-reveal {
  from { opacity: 0; transform: translateY(6px); }
  to { opacity: 1; transform: none; }
}
@media (prefers-reduced-motion: reduce) {
  #darkness-lock *, #darkness-lock *::before, #darkness-lock *::after { animation: none !important; transition: none !important; }
}
</style>

<div id="darkness-lock" data-locked-content>
  <div class="dl-card">
    <div class="dl-icon" aria-hidden="true"><i class="fas fa-lock"></i></div>
    <span class="dl-kicker">// classified &middot; active box</span>
    <p class="dl-title" role="heading" aria-level="2">This writeup is locked</p>
    <p class="dl-copy">
      <strong>Darkness</strong> is still an active HackTheBox machine, so the walkthrough is encrypted.
      Enter the <strong>Administrator NT hash</strong> to decrypt and read it.
    </p>
    <form class="dl-form" id="dl-form" autocomplete="off" novalidate>
      <label class="dl-label" for="dl-hash">Administrator NT hash</label>
      <div class="dl-field">
        <i class="fas fa-key dl-field-ico" aria-hidden="true"></i>
        <input
          id="dl-hash"
          class="dl-input"
          type="password"
          inputmode="text"
          spellcheck="false"
          autocapitalize="off"
          autocomplete="off"
          placeholder="32-character hex hash"
          maxlength="64"
          aria-describedby="dl-hint dl-error"
        >
        <button type="button" class="dl-reveal" id="dl-reveal" aria-label="Show hash">
          <i class="fas fa-eye"></i>
        </button>
      </div>
      <p class="dl-hint" id="dl-hint">The 32-character NT hash of the <code>DARKNESS\Administrator</code> account. Case-insensitive; spaces are ignored.</p>
      <p class="dl-error" id="dl-error" role="alert" hidden></p>
      <button type="submit" class="dl-submit" id="dl-submit">
        <i class="fas fa-unlock"></i><span>Decrypt writeup</span>
      </button>
    </form>
    <p class="dl-note">
      <i class="fas fa-shield-halved" aria-hidden="true"></i>
      <span>The writeup is AES-GCM encrypted in your browser. The hash is never sent anywhere or stored on this site.</span>
    </p>
  </div>
</div>

<script type="application/json" id="dl-payload">{"v":1,"kdf":"PBKDF2-SHA256","iter":200000,"salt":"jmVjaHd4nERQdeIFRzgmYQ==","iv":"KFS01zk7oxRdSN15","ct":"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"}</script>

<script>
(function () {
  var payloadEl = document.getElementById('dl-payload');
  var root = document.getElementById('darkness-lock');
  var form = document.getElementById('dl-form');
  var input = document.getElementById('dl-hash');
  var err = document.getElementById('dl-error');
  var submit = document.getElementById('dl-submit');
  var reveal = document.getElementById('dl-reveal');
  if (!payloadEl || !root || !form || !input || !err || !submit || !reveal) return;

  var payload = JSON.parse(payloadEl.textContent);
  var encoder = new TextEncoder();

  function b64ToBytes(b64) {
    var bin = atob(b64);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function setBusy(busy) {
    submit.disabled = busy;
    submit.classList.toggle('is-busy', busy);
    var label = submit.querySelector('span');
    if (label) label.textContent = busy ? 'Decrypting\u2026' : 'Decrypt writeup';
    var icon = submit.querySelector('i');
    if (icon) icon.className = busy ? 'fas fa-spinner fa-spin' : 'fas fa-unlock';
  }

  function showError(msg) {
    err.textContent = msg;
    err.hidden = false;
    root.classList.remove('dl-shake');
    void root.offsetWidth;
    root.classList.add('dl-shake');
  }

  reveal.addEventListener('click', function () {
    var show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    reveal.innerHTML = '<i class="fas fa-' + (show ? 'eye-slash' : 'eye') + '"></i>';
    reveal.setAttribute('aria-label', show ? 'Hide hash' : 'Show hash');
    input.focus();
  });

  input.addEventListener('input', function () {
    if (!err.hidden) err.hidden = true;
  });

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    err.hidden = true;

    var hash = input.value.replace(/\s+/g, '').toLowerCase();
    if (!/^[0-9a-f]{32}$/.test(hash)) {
      showError('Enter the 32-character hexadecimal NT hash.');
      input.focus();
      return;
    }
    if (!(window.crypto && window.crypto.subtle)) {
      showError('WebCrypto is unavailable in this browser context. Open this page over HTTPS.');
      return;
    }

    setBusy(true);

    crypto.subtle
      .importKey('raw', encoder.encode(hash), 'PBKDF2', false, ['deriveKey'])
      .then(function (baseKey) {
        return crypto.subtle.deriveKey(
          { name: 'PBKDF2', salt: b64ToBytes(payload.salt), iterations: payload.iter, hash: 'SHA-256' },
          baseKey,
          { name: 'AES-GCM', length: 256 },
          false,
          ['decrypt']
        );
      })
      .then(function (key) {
        return crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: b64ToBytes(payload.iv), tagLength: 128 },
          key,
          b64ToBytes(payload.ct)
        );
      })
      .then(function (plain) {
        var html = new TextDecoder().decode(plain);
        root.innerHTML = '<div class="dl-unlocked">' + html + '</div>';
        root.classList.add('is-unlocked');
        root.classList.remove('dl-shake');
        var chainEl = root.querySelector('#dl-chain');
        var chain = [];
        if (chainEl) {
          try { chain = JSON.parse(chainEl.textContent) || []; } catch (e) { chain = []; }
          chainEl.remove();
        }
        payloadEl.remove();
        root.dispatchEvent(new CustomEvent('darkness:unlocked', { bubbles: true, detail: { chain: chain } }));
      })
      .catch(function () {
        setBusy(false);
        showError('Incorrect hash \u2014 decryption failed. Check the Administrator NT hash and try again.');
        input.select();
      });
  });
})();
</script>
