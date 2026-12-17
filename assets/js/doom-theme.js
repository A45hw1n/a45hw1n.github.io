/*!
 * A45hw1n - "Doom" theme mode
 * Fourth theme (black-green iron + emerald aura + acid-lime signal) with its
 * own Doctor Doom-style logo, without touching the theme gem or its JS.
 *
 *   - boot (blocking <script> in <head>, right after theme.min.js): restores
 *     Doom from localStorage before the first paint and forces the dark base,
 *     so there is no flash of the old theme.
 *   - hydrate (DOMContentLoaded): injects the floating "Doom Mode" launcher
 *     (#doom-fab) on every page, adds the skull icon to the sidebar theme
 *     button and wires the menu fallback. The Light / Dark / System dropdown
 *     is left exactly as Chirpy renders it - Doom is NOT a menu row.
 *
 * Storage: Doom has its own flag `theme-doom = '1'` (theme.min.js only knows
 * light / dark / system), plus `theme-doom-prev` remembering which of the
 * three stock modes to restore when Doom is switched off again.
 *
 * Everything visual is scoped to html[data-doom]; Light / Dark / System are
 * untouched.
 */
(function () {
  'use strict';

  var KEY = 'theme-doom';
  var PREV_KEY = 'theme-doom-prev';
  var docEl = document.documentElement;
  var VALID_MODES = { light: true, dark: true, system: true };

  /* ------------------------------------------------------------------------
   * Storage helpers
   * ---------------------------------------------------------------------- */

  function readFlag() {
    try {
      return window.localStorage.getItem(KEY) === '1';
    } catch (err) {
      return false;
    }
  }

  function writeFlag(on) {
    try {
      if (on) window.localStorage.setItem(KEY, '1');
      else window.localStorage.removeItem(KEY);
    } catch (err) {
      /* private mode / storage disabled: the mode still works for this page */
    }
  }

  function readPrev() {
    try {
      var v = window.localStorage.getItem(PREV_KEY);
      return VALID_MODES[v] ? v : null;
    } catch (err) {
      return null;
    }
  }

  function writePrev(mode) {
    try {
      if (VALID_MODES[mode]) window.localStorage.setItem(PREV_KEY, mode);
    } catch (err) {
      /* ignore */
    }
  }

  function clearPrev() {
    try {
      window.localStorage.removeItem(PREV_KEY);
    } catch (err) {
      /* ignore */
    }
  }

  function isDoom() {
    return docEl.hasAttribute('data-doom');
  }

  /* Which of light / dark / system is the current base? Read before Doom
     overwrites `theme` with 'dark'. */
  function currentBaseMode() {
    try {
      var stored = window.localStorage.getItem('theme');
      if (VALID_MODES[stored]) return stored;
    } catch (err) {
      /* ignore */
    }
    if (!docEl.hasAttribute('data-theme-persisted')) return 'system';
    return docEl.getAttribute('data-bs-theme') === 'light' ? 'light' : 'dark';
  }

  /* ------------------------------------------------------------------------
   * Boot: runs while <head> is parsed, before the body is painted.
   * ---------------------------------------------------------------------- */

  function applyBase() {
    /* Theme.update('dark') persists theme=dark + data-theme-persisted and
       keeps the rest of Chirpy (mermaid, post scripts, ...) on its dark
       path. Fall back to the attributes directly if Theme is unavailable. */
    try {
      if (window.Theme && typeof window.Theme.update === 'function') {
        window.Theme.update('dark');
      }
    } catch (err) {
      /* fall through */
    }
    docEl.setAttribute('data-bs-theme', 'dark');
    docEl.setAttribute('data-theme-persisted', '');
  }

  function boot() {
    if (!readFlag()) return;
    docEl.setAttribute('data-doom', '');
    applyBase();
  }

  /* ------------------------------------------------------------------------
   * Logo: swap the sidebar avatar + tab icon to avatar-doom.svg only in Doom
   * ---------------------------------------------------------------------- */

  var DOOM_LOGO_FALLBACK = '/assets/img/avatar-doom.svg';

  function logoPath(orig) {
    if (!orig) return '';
    return orig.replace(/avatar\.[a-z0-9]+(\?.*)?$/i, 'avatar-doom.svg');
  }

  function setLogo(on) {
    var img = document.querySelector('#avatar img');
    var orig = img ? img.getAttribute('data-doom-src') || img.getAttribute('src') || '' : '';
    var doomSrc = logoPath(orig) || DOOM_LOGO_FALLBACK;

    if (img) {
      if (on) {
        if (!img.hasAttribute('data-doom-src')) img.setAttribute('data-doom-src', orig);
        if (doomSrc && img.getAttribute('src') !== doomSrc) img.setAttribute('src', doomSrc);
      } else if (img.hasAttribute('data-doom-src')) {
        var back = img.getAttribute('data-doom-src');
        if (back) img.setAttribute('src', back);
        img.removeAttribute('data-doom-src');
      }
    }

    var fav = document.querySelector('link[data-doom-favicon]');
    if (on) {
      if (!fav) {
        fav = document.createElement('link');
        fav.setAttribute('rel', 'icon');
        fav.setAttribute('type', 'image/svg+xml');
        fav.setAttribute('href', doomSrc);
        fav.setAttribute('data-doom-favicon', '');
        document.head.appendChild(fav);
      }
    } else if (fav && fav.parentNode) {
      fav.parentNode.removeChild(fav);
    }
  }

  /* ------------------------------------------------------------------------
   * Sidebar theme dropdown (Light / Dark / System only)
   * ---------------------------------------------------------------------- */

  function getMenu() {
    var toggle = document.getElementById('mode-toggle');
    if (!toggle) return null;
    var menu = toggle.nextElementSibling;
    if (!menu || !menu.classList.contains('dropdown-menu')) {
      menu = toggle.parentNode ? toggle.parentNode.querySelector('.dropdown-menu') : null;
    }
    return menu || null;
  }

  function syncActiveItem(item) {
    var menu = getMenu();
    if (!menu || !item) return;
    var items = menu.querySelectorAll('.dropdown-item');
    for (var i = 0; i < items.length; i++) items[i].classList.remove('active');
    item.classList.add('active');
  }

  /* While Doom is on, data-bs-theme is dark and data-theme-persisted is set,
     so the "Dark" row is the honest base selection in the menu. */
  function syncActiveMode() {
    var menu = getMenu();
    if (!menu) return;
    var mode = docEl.hasAttribute('data-theme-persisted')
      ? docEl.getAttribute('data-bs-theme') === 'light'
        ? 'light'
        : 'dark'
      : 'system';
    var items = menu.querySelectorAll('.dropdown-item');
    for (var i = 0; i < items.length; i++) {
      if (items[i].getAttribute('data-theme-mode') === mode) {
        syncActiveItem(items[i]);
        return;
      }
    }
  }

  function injectToggleIcon() {
    var toggle = document.getElementById('mode-toggle');
    if (!toggle || toggle.querySelector('[data-doom-icon]')) return;
    var skull = document.createElement('i');
    skull.className = 'fa-solid fa-skull';
    skull.setAttribute('data-doom-icon', '');
    skull.setAttribute('aria-hidden', 'true');
    toggle.appendChild(skull);
  }

  /* ------------------------------------------------------------------------
   * Floating "Doom Mode" launcher
   * ---------------------------------------------------------------------- */

  function injectFab() {
    if (document.getElementById('doom-fab')) return;

    var fab = document.createElement('button');
    fab.type = 'button';
    fab.id = 'doom-fab';
    fab.className = 'doom-fab';
    fab.setAttribute('data-doom-fab', '');
    fab.setAttribute('aria-pressed', 'false');
    fab.setAttribute('aria-label', 'Turn on Doom mode');
    fab.innerHTML =
      '<span class="doom-fab-icon" aria-hidden="true"><i class="fa-solid fa-skull"></i></span>' +
      '<span class="doom-fab-text">' +
      '<span class="doom-fab-title">Doom Mode</span>' +
      '<span class="doom-fab-sub" data-doom-fab-sub>Click to enter</span>' +
      '</span>' +
      '<span class="doom-fab-switch" aria-hidden="true"><span class="doom-fab-knob"></span></span>';

    fab.addEventListener('click', onFabClick);
    document.body.appendChild(fab);
  }

  function updateFab() {
    var fab = document.getElementById('doom-fab');
    if (!fab) return;
    var on = isDoom();
    fab.classList.toggle('is-on', on);
    fab.setAttribute('aria-pressed', on ? 'true' : 'false');
    fab.setAttribute(
      'aria-label',
      on ? 'Doom mode is on - click to return to the previous theme' : 'Turn on Doom mode'
    );
    var sub = fab.querySelector('[data-doom-fab-sub]');
    if (sub) sub.textContent = on ? 'Click to exit' : 'Click to enter';
  }

  function enterDoom() {
    if (isDoom()) return;
    writePrev(currentBaseMode());
    docEl.setAttribute('data-doom', '');
    applyBase();
    writeFlag(true);
    setLogo(true);
    syncActiveMode();
    updateFab();
  }

  /* restorePrev = true when leaving via the fab (go back to the base mode);
     false when the visitor picked Light / Dark / System in the dropdown
     (that click already chooses the new mode). */
  function exitDoom(restorePrev) {
    var wasDoom = isDoom();
    if (wasDoom) docEl.removeAttribute('data-doom');
    writeFlag(false);
    setLogo(false);

    if (restorePrev && wasDoom) {
      var prev = readPrev() || 'dark';
      clearPrev();
      try {
        if (window.Theme && typeof window.Theme.update === 'function') {
          window.Theme.update(prev);
        }
      } catch (err) {
        /* ignore */
      }
      syncActiveMode();
    } else {
      clearPrev();
    }
    updateFab();
  }

  function onFabClick() {
    if (isDoom()) exitDoom(true);
    else enterDoom();
  }

  /* Registered after Chirpy's own dropdown handler (deferred theme JS runs
     before DOMContentLoaded): the stock handler has already moved the active
     class and called Theme.update(); this makes sure Doom is cleared first
     and the active row is right even when the stock handler no-ops. */
  function onMenuClick(ev) {
    var item = ev.target && ev.target.closest ? ev.target.closest('.dropdown-item') : null;
    if (!item) return;
    var mode = item.getAttribute('data-theme-mode');
    if (!mode || !VALID_MODES[mode]) return;

    if (isDoom()) exitDoom(false);
    else clearPrev();

    try {
      if (window.Theme && typeof window.Theme.update === 'function') {
        window.Theme.update(mode);
      }
    } catch (err) {
      /* ignore */
    }
    syncActiveItem(item);
    updateFab();
  }

  /* ------------------------------------------------------------------------
   * Hydrate
   * ---------------------------------------------------------------------- */

  function hydrate() {
    injectToggleIcon();
    injectFab();

    var menu = getMenu();
    if (menu && !menu.hasAttribute('data-doom-wired')) {
      menu.setAttribute('data-doom-wired', '');
      menu.addEventListener('click', onMenuClick);
    }

    if (isDoom()) {
      applyBase();
      setLogo(true);
      syncActiveMode();
    } else {
      setLogo(false);
    }

    updateFab();
  }

  /* ------------------------------------------------------------------------
   * Go
   * ---------------------------------------------------------------------- */

  boot();

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', hydrate);
  } else {
    hydrate();
  }
})();
