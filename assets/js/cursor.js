/*!
 * A45hw1n — crimson pointer
 * A small dot that tracks the pointer plus a lagging ring that reacts to
 * links, buttons and text fields. The native cursor is hidden only after
 * this script has mounted, so visitors without JS keep the system arrow.
 */
(function () {
  'use strict';

  if (window.__crimsonCursor) return;
  window.__crimsonCursor = true;

  // Reduced motion keeps the pointer but drops the trailing lag.
  var reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var finePointer = window.matchMedia('(hover: hover) and (pointer: fine)').matches;
  if (!finePointer) return;

  var root = document.documentElement;

  var dot = document.createElement('div');
  dot.className = 'cursor-dot';
  dot.setAttribute('aria-hidden', 'true');

  var ring = document.createElement('div');
  ring.className = 'cursor-ring';
  ring.setAttribute('aria-hidden', 'true');

  // Soft neon trail that drifts behind the reticle.
  var glow = document.createElement('div');
  glow.className = 'cursor-glow';
  glow.setAttribute('aria-hidden', 'true');

  document.body.appendChild(glow);
  document.body.appendChild(ring);
  document.body.appendChild(dot);
  root.classList.add('has-cursor');

  var INTERACTIVE =
    'a, button, [role="button"], summary, label, select, .post-card, .chip, .tag, ' +
    '.btn, .page-link, #search-trigger, .code-header button, .img-link';
  var TEXT_INPUT =
    'textarea, [contenteditable="true"], ' +
    'input:not([type="checkbox"]):not([type="radio"]):not([type="submit"]):not([type="button"]):not([type="range"]):not([type="file"])';

  var x = window.innerWidth / 2;
  var y = window.innerHeight / 2;
  var dx = x;
  var dy = y;
  var rx = x;
  var ry = y;
  var gx = x;
  var gy = y;
  var started = false;
  var last = performance.now();

  window.addEventListener(
    'mousemove',
    function (e) {
      x = e.clientX;
      y = e.clientY;
      if (!started) {
        started = true;
        dx = rx = gx = x;
        dy = ry = gy = y;
        root.classList.add('cursor-on');
      }
    },
    { passive: true }
  );

  window.addEventListener(
    'mouseout',
    function (e) {
      if (!e.relatedTarget) root.classList.remove('cursor-on');
    },
    { passive: true }
  );

  window.addEventListener(
    'mouseover',
    function () {
      if (started) root.classList.add('cursor-on');
    },
    { passive: true }
  );

  window.addEventListener(
    'mousedown',
    function () {
      ring.classList.add('is-down');
    },
    { passive: true }
  );

  window.addEventListener(
    'mouseup',
    function () {
      ring.classList.remove('is-down');
    },
    { passive: true }
  );

  document.addEventListener(
    'mouseover',
    function (e) {
      var t = e.target;
      if (!(t instanceof Element)) return;
      var text = !!t.closest(TEXT_INPUT);
      ring.classList.toggle('is-text', text);
      ring.classList.toggle('is-link', !text && !!t.closest(INTERACTIVE));
    },
    { passive: true }
  );

  function frame(now) {
    var dt = Math.min(now - last, 50);
    last = now;

    // frame-rate independent easing: dot is nearly instant, ring trails, glow drifts
    var dotEase = reduceMotion ? 1 : 1 - Math.exp(-dt / 25);
    var ringEase = reduceMotion ? 1 : 1 - Math.exp(-dt / 70);
    var glowEase = reduceMotion ? 1 : 1 - Math.exp(-dt / 170);

    dx += (x - dx) * dotEase;
    dy += (y - dy) * dotEase;
    rx += (x - rx) * ringEase;
    ry += (y - ry) * ringEase;
    gx += (x - gx) * glowEase;
    gy += (y - gy) * glowEase;

    dot.style.transform =
      'translate3d(' + dx.toFixed(2) + 'px,' + dy.toFixed(2) + 'px,0) translate(-50%,-50%)';
    ring.style.transform =
      'translate3d(' + rx.toFixed(2) + 'px,' + ry.toFixed(2) + 'px,0) translate(-50%,-50%)';
    glow.style.transform = 'translate3d(' + gx.toFixed(1) + 'px,' + gy.toFixed(1) + 'px,0) translate(-50%,-50%)';

    window.requestAnimationFrame(frame);
  }

  window.requestAnimationFrame(frame);
})();
