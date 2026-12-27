/*!
 * A45hw1n — Crimson FX
 * One small script for the home + post pages:
 *   1. hero particle network (canvas)
 *   2. self-typing hero terminal
 *   3. animated hero stat counters
 *   4. scroll-reveal + 3D tilt + pointer glow on post cards
 *   5. Ctrl+K / Cmd+K command palette (reads Chirpy's search.json)
 *   6. post-page badges + attack-path diagram (reads /assets/data/post-meta.json)
 *   7. neon reading-progress bar on post pages
 *   8. archive page filter console: live search + source/difficulty chips
 * Everything degrades gracefully: no JS -> the server-rendered HTML stays as is,
 * RESPECT_REDUCED_MOTION (top of the script) -> no typing, no tilt, no counters,
 * no reveal hiding. It is off by default so the decorations always move.
 * touch/coarse pointers -> no tilt.
 */
(function () {
  'use strict';

  if (window.__crimsonFx) return;
  window.__crimsonFx = true;

  /* The OS "reduce motion" setting used to freeze the particle grid, the
     glitch headline and the card tilt. Set this to true to honour it again. */
  var RESPECT_REDUCED_MOTION = false;

  var docEl = document.documentElement;
  var mqReduce = window.matchMedia('(prefers-reduced-motion: reduce)');
  var reduce = RESPECT_REDUCED_MOTION && mqReduce.matches;
  var finePointer = window.matchMedia('(hover: hover) and (pointer: fine)').matches;

  if (mqReduce.addEventListener) {
    mqReduce.addEventListener('change', function (e) {
      reduce = RESPECT_REDUCED_MOTION && e.matches;
    });
  }

  function $(sel, ctx) {
    return (ctx || document).querySelector(sel);
  }
  function $$(sel, ctx) {
    return Array.prototype.slice.call((ctx || document).querySelectorAll(sel));
  }
  function sleep(ms) {
    return new Promise(function (resolve) {
      window.setTimeout(resolve, ms);
    });
  }
  function meta(name) {
    var el = document.querySelector('meta[name="' + name + '"]');
    return el ? el.getAttribute('content') || '' : '';
  }
  function safe(fn) {
    try {
      fn();
    } catch (err) {
      /* one broken effect must never take the others down */
    }
  }

  var LAYOUT = meta('crimson-layout');
  var IS_POST = LAYOUT === 'post' && !!$('article .content');

  /* ------------------------------------------------------------------------
   * 1. Hero particle network
   * ---------------------------------------------------------------------- */

  function initHeroCanvas() {
    /* Fixed, viewport-sized particle network behind the whole page. The old
       in-hero <canvas class="hero-net"> is reused and moved to <body>; pages
       without one (posts, archives...) get a canvas created here. */
    var canvas = $('.hero-net') || document.createElement('canvas');
    if (!canvas.getContext) return;
    var ctx = canvas.getContext('2d');
    if (!ctx) return;

    canvas.classList.add('fx-page-net');
    canvas.setAttribute('aria-hidden', 'true');
    if (canvas.parentNode !== document.body) {
      document.body.insertBefore(canvas, document.body.firstChild);
    }

    var w = 0;
    var h = 0;
    var pts = [];
    var raf = 0;
    var pointer = { x: -9999, y: -9999, active: false };
    var LINK = 128;
    var LINK_POINTER = 175;
    var mqLight = window.matchMedia('(prefers-color-scheme: light)');

    function isLight() {
      var attr = docEl.getAttribute('data-bs-theme');
      if (attr === 'light') return true;
      if (attr === 'dark') return false;
      return mqLight.matches;
    }

    function newPoint() {
      var cyan = Math.random() < 0.26;
      return {
        x: Math.random() * w,
        y: Math.random() * h,
        vx: (Math.random() - 0.5) * 0.3,
        vy: (Math.random() - 0.5) * 0.3,
        r: cyan ? 1.9 : 1.45,
        cyan: cyan
      };
    }

    function seed() {
      var target = Math.round((w * h) / 16000);
      target = Math.max(26, Math.min(target, 132));
      if (w < 768) target = Math.min(target, 48);
      while (pts.length > target) pts.pop();
      while (pts.length < target) pts.push(newPoint());
    }

    function resize() {
      var dpr = Math.min(window.devicePixelRatio || 1, 2);
      w = window.innerWidth;
      h = window.innerHeight;
      if (w < 10 || h < 10) return;
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      seed();
      if (!raf) draw();
    }

    function draw() {
      if (!w || !h) return;
      ctx.clearRect(0, 0, w, h);

      var light = isLight();
      var doom = docEl.hasAttribute('data-doom');
      var i;
      var j;
      var p;
      var q;
      var dx;
      var dy;
      var d;
      var d2;
      var a;
      var mx = pointer.active;
      var px = pointer.x;
      var py = pointer.y;

      for (i = 0; i < pts.length; i++) {
        p = pts[i];
        if (!reduce) {
          p.x += p.vx;
          p.y += p.vy;
          if (mx) {
            dx = p.x - px;
            dy = p.y - py;
            d2 = dx * dx + dy * dy;
            if (d2 < 22500 && d2 > 0.01) {
              d = Math.sqrt(d2);
              p.x += (dx / d) * (1 - d / 150) * 0.85;
              p.y += (dy / d) * (1 - d / 150) * 0.85;
            }
          }
          if (p.x < -10) p.x = w + 10;
          else if (p.x > w + 10) p.x = -10;
          if (p.y < -10) p.y = h + 10;
          else if (p.y > h + 10) p.y = -10;
        }
      }

      // links between particles
      ctx.lineWidth = 1;
      for (i = 0; i < pts.length; i++) {
        p = pts[i];
        for (j = i + 1; j < pts.length; j++) {
          q = pts[j];
          dx = p.x - q.x;
          dy = p.y - q.y;
          if (dx > LINK || dx < -LINK || dy > LINK || dy < -LINK) continue;
          d = Math.sqrt(dx * dx + dy * dy);
          if (d >= LINK) continue;
          a = (1 - d / LINK) * (light ? 0.16 : 0.25);
          if (p.cyan || q.cyan) {
            ctx.strokeStyle = doom
              ? 'rgba(201, 255, 61, ' + (a * 1.05).toFixed(3) + ')'
              : 'rgba(0, 240, 255, ' + (a * 1.05).toFixed(3) + ')';
          } else {
            ctx.strokeStyle = doom
              ? 'rgba(45, 255, 133, ' + a.toFixed(3) + ')'
              : 'rgba(245, 40, 63, ' + a.toFixed(3) + ')';
          }
          ctx.beginPath();
          ctx.moveTo(p.x, p.y);
          ctx.lineTo(q.x, q.y);
          ctx.stroke();
        }
      }

      // links to the pointer
      if (mx) {
        for (i = 0; i < pts.length; i++) {
          p = pts[i];
          dx = p.x - px;
          dy = p.y - py;
          if (dx > LINK_POINTER || dx < -LINK_POINTER || dy > LINK_POINTER || dy < -LINK_POINTER) continue;
          d = Math.sqrt(dx * dx + dy * dy);
          if (d >= LINK_POINTER) continue;
          a = (1 - d / LINK_POINTER) * (light ? 0.32 : 0.46);
          ctx.strokeStyle = doom
            ? 'rgba(201, 255, 61, ' + a.toFixed(3) + ')'
            : 'rgba(0, 240, 255, ' + a.toFixed(3) + ')';
          ctx.beginPath();
          ctx.moveTo(p.x, p.y);
          ctx.lineTo(px, py);
          ctx.stroke();
        }
      }

      // dots
      for (i = 0; i < pts.length; i++) {
        p = pts[i];
        if (p.cyan) {
          ctx.fillStyle = doom
            ? 'rgba(201, 255, 61, 0.95)'
            : light
              ? 'rgba(0, 150, 170, 0.85)'
              : 'rgba(0, 240, 255, 0.9)';
        } else {
          ctx.fillStyle = doom
            ? 'rgba(109, 255, 168, 0.9)'
            : light
              ? 'rgba(194, 22, 44, 0.8)'
              : 'rgba(255, 92, 114, 0.9)';
        }
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    function loop() {
      raf = 0;
      draw();
      if (reduce || document.hidden) return;
      raf = window.requestAnimationFrame(loop);
    }

    function kick() {
      if (raf) return;
      if (reduce || document.hidden) {
        draw();
        return;
      }
      raf = window.requestAnimationFrame(loop);
    }

    function stop() {
      if (raf) {
        window.cancelAnimationFrame(raf);
        raf = 0;
      }
    }

    resize();
    draw();

    window.addEventListener('resize', function () {
      stop();
      resize();
      kick();
    }, { passive: true });

    window.addEventListener('pointermove', function (e) {
      if (e.pointerType && e.pointerType !== 'mouse') return;
      pointer.x = e.clientX;
      pointer.y = e.clientY;
      pointer.active = true;
    }, { passive: true });
    document.addEventListener('pointerleave', function () {
      pointer.active = false;
    });
    window.addEventListener('blur', function () {
      pointer.active = false;
    });

    document.addEventListener('visibilitychange', function () {
      if (document.hidden) stop();
      else kick();
    });

    // theme toggles repaint even while the animation is paused
    if (window.MutationObserver) {
      new MutationObserver(function () {
        if (!raf) draw();
      }).observe(docEl, { attributes: true, attributeFilter: ['data-bs-theme', 'data-doom'] });
    }
    if (mqLight.addEventListener) {
      mqLight.addEventListener('change', function () {
        if (!raf) draw();
      });
    }

    kick();
  }

  /* ------------------------------------------------------------------------
   * 2. Self-typing hero terminal
   * The static markup is the full, final terminal (works with JS disabled).
   * With JS we walk a detached copy of it and retype it node by node so the
   * coloured prompt / commands / output keep their styling.
   * ---------------------------------------------------------------------- */

  function initTerminal() {
    var pre = $('[data-typed]');
    if (!pre || reduce) return;

    var cursorEl = pre.querySelector('.cursor');
    var source = pre.cloneNode(true);
    var started = false;

    function speedFor(node) {
      var parent = node.parentNode;
      var cls = parent && parent.classList ? parent.classList : null;
      if (!cls) return 16;
      if (cls.contains('o')) return 9;
      if (cls.contains('p') || cls.contains('b')) return 13;
      if (cls.contains('cmd')) return 52;
      return 16;
    }

    async function typeNode(src, dst) {
      if (src.nodeType === 3) {
        var tn = document.createTextNode('');
        dst.appendChild(tn);
        var text = src.nodeValue || '';
        var speed = speedFor(src);
        for (var i = 0; i < text.length; i++) {
          tn.nodeValue += text.charAt(i);
          await sleep(speed + (text.charAt(i) === '\n' ? 150 : 0));
        }
        return;
      }
      if (src.nodeType !== 1) return;
      if (src.classList && src.classList.contains('cursor')) return;
      var el = src.cloneNode(false);
      dst.appendChild(el);
      var kids = Array.prototype.slice.call(src.childNodes);
      for (var k = 0; k < kids.length; k++) {
        await typeNode(kids[k], el);
      }
    }

    async function run() {
      if (started) return;
      started = true;
      pre.innerHTML = '';
      pre.classList.add('is-typing');
      var kids = Array.prototype.slice.call(source.childNodes);
      for (var k = 0; k < kids.length; k++) {
        await typeNode(kids[k], pre);
      }
      pre.classList.remove('is-typing');
      if (cursorEl) pre.appendChild(cursorEl);
      pre.classList.add('is-done');
    }

    function start() {
      if (reduce || started) return;
      window.setTimeout(run, 450);
    }

    if ('IntersectionObserver' in window) {
      var io = new IntersectionObserver(function (entries) {
        if (entries[0].isIntersecting) {
          io.disconnect();
          start();
        }
      }, { threshold: 0.25 });
      io.observe(pre);
    } else {
      start();
    }
  }

  /* ------------------------------------------------------------------------
   * 3. Animated stat counters
   * ---------------------------------------------------------------------- */

  function initCounters() {
    var nums = $$('.hero-stats .num[data-count]');
    if (!nums.length || reduce) return;

    function run(el) {
      var target = parseInt(el.getAttribute('data-count'), 10);
      if (isNaN(target)) return;
      var t0 = 0;
      var dur = 1250;
      el.textContent = '0';
      function step(now) {
        if (!t0) t0 = now;
        var p = Math.min(1, (now - t0) / dur);
        var eased = 1 - Math.pow(1 - p, 3);
        el.textContent = String(Math.round(target * eased));
        if (p < 1) window.requestAnimationFrame(step);
        else el.textContent = String(target);
      }
      window.requestAnimationFrame(step);
    }

    if (!('IntersectionObserver' in window)) {
      nums.forEach(run);
      return;
    }
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (!en.isIntersecting) return;
        io.unobserve(en.target);
        if (!reduce) run(en.target);
      });
    }, { threshold: 0.5 });
    nums.forEach(function (el) {
      io.observe(el);
    });
  }

  /* ------------------------------------------------------------------------
   * 4. Post cards: scroll reveal + 3D tilt + pointer glow
   * ---------------------------------------------------------------------- */

  function initReveal() {
    var cards = $$('#post-list .post-card[data-reveal]');
    if (!cards.length) return;
    if (reduce) return;

    if (!('IntersectionObserver' in window)) {
      // reveal is only a progressive enhancement; without IO leave cards visible
      return;
    }

    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (!en.isIntersecting) return;
        var el = en.target;
        var idx = cards.indexOf(el);
        el.style.transitionDelay = ((idx % 4) * 70) + 'ms';
        el.classList.add('is-revealed');
        io.unobserve(el);
        window.setTimeout(function () {
          el.style.transitionDelay = '';
        }, 1000);
      });
    }, { rootMargin: '0px 0px -7% 0px', threshold: 0.05 });

    // Hide + observe in the same task so cards never flash hidden.
    docEl.classList.add('fx-reveal');
    cards.forEach(function (el) {
      io.observe(el);
    });

    // Safety net: whatever is still hidden after a few seconds gets shown.
    window.setTimeout(function () {
      cards.forEach(function (el) {
        if (!el.classList.contains('is-revealed')) {
          el.classList.add('is-revealed');
          io.unobserve(el);
        }
      });
    }, 3500);

    if (mqReduce.addEventListener) {
      mqReduce.addEventListener('change', function (e) {
        if (!e.matches) return;
        docEl.classList.remove('fx-reveal');
        cards.forEach(function (el) {
          el.classList.add('is-revealed');
          io.unobserve(el);
        });
      });
    }
  }

  function initTilt() {
    if (!finePointer) return;
    var cards = $$('#post-list .post-card[data-tilt]');
    if (!cards.length) return;

    docEl.classList.add('fx-tilt');

    cards.forEach(function (card) {
      var raf = 0;
      var last = null;

      card.addEventListener('pointermove', function (e) {
        if (e.pointerType && e.pointerType !== 'mouse') return;
        if (reduce) return;
        last = e;
        if (raf) return;
        raf = window.requestAnimationFrame(function () {
          raf = 0;
          if (!last) return;
          var rect = card.getBoundingClientRect();
          if (!rect.width || !rect.height) return;
          var px = Math.min(1, Math.max(0, (last.clientX - rect.left) / rect.width));
          var py = Math.min(1, Math.max(0, (last.clientY - rect.top) / rect.height));
          card.style.setProperty('--mx', (px * 100).toFixed(1) + '%');
          card.style.setProperty('--my', (py * 100).toFixed(1) + '%');
          card.style.setProperty('--ry', ((px - 0.5) * 7).toFixed(2) + 'deg');
          card.style.setProperty('--rx', ((0.5 - py) * 6).toFixed(2) + 'deg');
        });
      }, { passive: true });

      function reset() {
        last = null;
        card.style.removeProperty('--rx');
        card.style.removeProperty('--ry');
        card.style.removeProperty('--mx');
        card.style.removeProperty('--my');
      }
      card.addEventListener('pointerleave', reset, { passive: true });
      card.addEventListener('pointercancel', reset, { passive: true });
    });
  }

  /* ------------------------------------------------------------------------
   * 5. Ctrl+K / Cmd+K command palette
   * ---------------------------------------------------------------------- */

  function initPalette() {
    var searchUrl = meta('crimson-search') || '/assets/js/data/search.json';
    var root = null;
    var input = null;
    var list = null;
    var empty = null;
    var countEl = null;
    var items = null; // null = not loaded yet
    var results = [];
    var active = 0;
    var loading = false;
    var failed = false;
    var isOpen = false;
    var lastFocus = null;
    var closeTimer = 0;

    var decoder = document.createElement('textarea');
    function decode(str) {
      decoder.innerHTML = String(str == null ? '' : str);
      return decoder.value;
    }
    function pad(n) {
      return (n < 10 ? '0' : '') + n;
    }

    function build() {
      root = document.createElement('div');
      root.className = 'cmdk';
      root.id = 'cmdk';
      root.hidden = true;
      root.innerHTML =
        '<div class="cmdk-backdrop" data-cmdk-close></div>' +
        '<div class="cmdk-panel" role="dialog" aria-modal="true" aria-label="Search writeups">' +
        '  <div class="cmdk-head">' +
        '    <span class="cmdk-prompt" aria-hidden="true">a45hw1n@root:~$</span>' +
        '    <input class="cmdk-input" type="text" placeholder="grep writeups - title, tag, technique..." autocomplete="off" autocapitalize="off" spellcheck="false" aria-label="Search writeups" aria-controls="cmdk-list" role="combobox" aria-expanded="true" aria-autocomplete="list">' +
        '    <kbd class="cmdk-kbd">esc</kbd>' +
        '  </div>' +
        '  <ul class="cmdk-list" id="cmdk-list" role="listbox" aria-label="Results"></ul>' +
        '  <div class="cmdk-empty" hidden></div>' +
        '  <div class="cmdk-foot">' +
        '    <span><kbd>&uarr;</kbd><kbd>&darr;</kbd> navigate</span>' +
        '    <span><kbd>&crarr;</kbd> open</span>' +
        '    <span><kbd>esc</kbd> close</span>' +
        '    <span class="cmdk-count"></span>' +
        '  </div>' +
        '</div>';
      document.body.appendChild(root);

      input = $('.cmdk-input', root);
      list = $('.cmdk-list', root);
      empty = $('.cmdk-empty', root);
      countEl = $('.cmdk-count', root);

      input.addEventListener('input', function () {
        render();
      });

      input.addEventListener('keydown', function (e) {
        if (e.key === 'ArrowDown') {
          e.preventDefault();
          move(1);
        } else if (e.key === 'ArrowUp') {
          e.preventDefault();
          move(-1);
        } else if (e.key === 'Enter') {
          e.preventDefault();
          go();
        } else if (e.key === 'Escape') {
          e.preventDefault();
          close();
        } else if (e.key === 'Tab') {
          // only the input and the result links are focusable; keep focus in the box
          e.preventDefault();
        }
      });

      root.addEventListener('click', function (e) {
        var t = e.target;
        if (!(t instanceof Element)) return;
        if (t.closest('[data-cmdk-close]')) {
          close();
          return;
        }
        var link = t.closest('a.cmdk-link');
        if (link) close(false);
      });
    }

    function load() {
      if (items || loading) return;
      loading = true;
      failed = false;
      if (isOpen) render();
      fetch(searchUrl, { credentials: 'same-origin' })
        .then(function (res) {
          if (!res.ok) throw new Error('bad status ' + res.status);
          return res.json();
        })
        .then(function (data) {
          if (!Array.isArray(data)) throw new Error('bad payload');
          items = data.map(function (raw, i) {
            var title = decode(raw.title || 'Untitled');
            var cats = decode(raw.categories || '');
            var tags = decode(raw.tags || '');
            var content = decode(raw.content || '').replace(/\s+/g, ' ').trim();
            return {
              i: i,
              title: title,
              url: raw.url || '#',
              cats: cats,
              tags: tags,
              content: content,
              titleL: title.toLowerCase(),
              catsL: cats.toLowerCase(),
              tagsL: tags.toLowerCase(),
              contentL: content.toLowerCase()
            };
          });
          loading = false;
          if (isOpen) render();
        })
        .catch(function () {
          loading = false;
          failed = true;
          if (isOpen) render();
        });
    }

    function search(query) {
      var q = query.trim().toLowerCase();
      if (!q) return items.slice(0, 9);
      var tokens = q.split(/\s+/).filter(Boolean);
      var out = [];
      for (var i = 0; i < items.length; i++) {
        var it = items[i];
        var score = 0;
        var ok = true;
        for (var t = 0; t < tokens.length; t++) {
          var tok = tokens[t];
          var inTitle = it.titleL.indexOf(tok) !== -1;
          var inCats = it.catsL.indexOf(tok) !== -1;
          var inTags = it.tagsL.indexOf(tok) !== -1;
          var inBody = it.contentL.indexOf(tok) !== -1;
          if (!inTitle && !inCats && !inTags && !inBody) {
            ok = false;
            break;
          }
          if (inTitle) score += it.titleL.indexOf(tok) === 0 ? 60 : 34;
          if (inCats) score += 18;
          if (inTags) score += 14;
          if (inBody) score += 3;
        }
        if (!ok) continue;
        if (tokens.length > 1 && it.titleL.indexOf(q) !== -1) score += 40;
        out.push({ item: it, score: score, idx: i });
      }
      out.sort(function (a, b) {
        return b.score - a.score || a.idx - b.idx;
      });
      return out.slice(0, 9).map(function (x) {
        return x.item;
      });
    }

    function makeSnippet(text, tokens) {
      if (!text) return '';
      var lower = text.toLowerCase();
      var pos = -1;
      for (var i = 0; i < tokens.length; i++) {
        if (tokens[i].length < 2) continue;
        var p = lower.indexOf(tokens[i]);
        if (p !== -1 && (pos === -1 || p < pos)) pos = p;
      }
      if (pos === -1) {
        return text.slice(0, 105) + (text.length > 105 ? ' ...' : '');
      }
      var start = Math.max(0, pos - 36);
      var end = Math.min(text.length, pos + 96);
      return (start > 0 ? '... ' : '') + text.slice(start, end) + (end < text.length ? ' ...' : '');
    }

    function appendHighlighted(parent, text, tokens) {
      if (!tokens || !tokens.length) {
        parent.appendChild(document.createTextNode(text));
        return;
      }
      var lower = text.toLowerCase();
      var ranges = [];
      tokens.forEach(function (tok) {
        if (tok.length < 2) return;
        var from = 0;
        var idx;
        while ((idx = lower.indexOf(tok, from)) !== -1 && ranges.length < 10) {
          ranges.push([idx, idx + tok.length]);
          from = idx + tok.length;
        }
      });
      if (!ranges.length) {
        parent.appendChild(document.createTextNode(text));
        return;
      }
      ranges.sort(function (a, b) {
        return a[0] - b[0];
      });
      var merged = [];
      ranges.forEach(function (r) {
        var prev = merged[merged.length - 1];
        if (prev && r[0] <= prev[1]) {
          if (r[1] > prev[1]) prev[1] = r[1];
        } else {
          merged.push([r[0], r[1]]);
        }
      });
      var pos = 0;
      merged.forEach(function (r) {
        if (r[0] > pos) parent.appendChild(document.createTextNode(text.slice(pos, r[0])));
        var mark = document.createElement('mark');
        mark.textContent = text.slice(r[0], r[1]);
        parent.appendChild(mark);
        pos = r[1];
      });
      if (pos < text.length) parent.appendChild(document.createTextNode(text.slice(pos)));
    }

    function setActive(next) {
      var nodes = $$('.cmdk-item', list);
      if (!nodes.length) {
        active = 0;
        return;
      }
      active = (next + nodes.length) % nodes.length;
      nodes.forEach(function (n, i) {
        var on = i === active;
        n.classList.toggle('is-active', on);
        n.setAttribute('aria-selected', on ? 'true' : 'false');
        if (on) {
          input.setAttribute('aria-activedescendant', n.id);
          if (n.scrollIntoView) n.scrollIntoView({ block: 'nearest' });
        }
      });
    }

    function move(delta) {
      if (!results.length) return;
      setActive(active + delta);
    }

    function go() {
      if (!results.length) return;
      var url = results[active] && results[active].url;
      if (url) window.location.assign(url);
    }

    function render() {
      if (!root) return;
      var query = input.value || '';
      var tokens = query.trim().toLowerCase().split(/\s+/).filter(Boolean);

      if (failed) {
        results = [];
        list.textContent = '';
        empty.hidden = false;
        empty.textContent = 'Could not load the writeup index. Try reloading the page.';
        countEl.textContent = '';
        return;
      }
      if (!items) {
        results = [];
        list.textContent = '';
        empty.hidden = false;
        empty.textContent = loading ? 'Loading writeups...' : 'Open the palette again to retry.';
        countEl.textContent = '';
        load();
        return;
      }

      results = search(query);
      list.textContent = '';

      if (!results.length) {
        empty.hidden = false;
        empty.textContent = query.trim()
          ? 'No writeups match "' + query.trim() + '"'
          : 'No writeups indexed yet.';
        countEl.textContent = '0 results';
        return;
      }

      empty.hidden = true;
      countEl.textContent = results.length + (results.length === 1 ? ' match' : ' matches');

      results.forEach(function (it, i) {
        var li = document.createElement('li');
        li.className = 'cmdk-item';
        li.id = 'cmdk-opt-' + i;
        li.setAttribute('role', 'option');
        li.setAttribute('aria-selected', 'false');

        var a = document.createElement('a');
        a.className = 'cmdk-link';
        a.href = it.url;
        a.tabIndex = -1;

        var idx = document.createElement('span');
        idx.className = 'cmdk-idx';
        idx.setAttribute('aria-hidden', 'true');
        idx.textContent = pad(i + 1);

        var main = document.createElement('span');
        main.className = 'cmdk-main';

        var title = document.createElement('span');
        title.className = 'cmdk-title';
        appendHighlighted(title, it.title, tokens);

        var subBits = [];
        if (it.cats) subBits.push(it.cats.replace(/\s*,\s*/g, ' / '));
        if (it.tags) subBits.push(it.tags.replace(/\s*,\s*/g, ' '));
        var sub = document.createElement('span');
        sub.className = 'cmdk-sub';
        sub.textContent = subBits.join('  ·  ');

        var snip = document.createElement('span');
        snip.className = 'cmdk-snippet';
        appendHighlighted(snip, makeSnippet(it.content, tokens), tokens);

        main.appendChild(title);
        if (subBits.length) main.appendChild(sub);
        main.appendChild(snip);

        var arrow = document.createElement('span');
        arrow.className = 'cmdk-go';
        arrow.setAttribute('aria-hidden', 'true');
        arrow.textContent = '↵';

        a.appendChild(idx);
        a.appendChild(main);
        a.appendChild(arrow);

        a.addEventListener('pointerenter', function () {
          setActive(i);
        });

        li.appendChild(a);
        list.appendChild(li);
      });

      active = -1;
      setActive(0);
    }

    function open() {
      if (isOpen) return;
      if (!root) build();
      if (closeTimer) {
        window.clearTimeout(closeTimer);
        closeTimer = 0;
      }
      isOpen = true;
      lastFocus = document.activeElement;
      root.hidden = false;
      docEl.classList.add('cmdk-open');
      // next frame so the CSS enter transition actually runs
      window.requestAnimationFrame(function () {
        root.classList.add('is-open');
      });
      input.value = '';
      input.focus();
      if (!items) failed = false;
      render();
      load();
    }

    function close(restoreFocus) {
      if (!isOpen) return;
      isOpen = false;
      root.classList.remove('is-open');
      docEl.classList.remove('cmdk-open');
      closeTimer = window.setTimeout(function () {
        closeTimer = 0;
        if (!isOpen) root.hidden = true;
      }, 220);
      if (restoreFocus !== false && lastFocus && lastFocus.focus) {
        try {
          lastFocus.focus();
        } catch (err) {
          /* ignore */
        }
      }
      lastFocus = null;
    }

    document.addEventListener('keydown', function (e) {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && (e.key === 'k' || e.key === 'K')) {
        e.preventDefault();
        if (isOpen) close();
        else open();
        return;
      }
      if (e.key === 'Escape' && isOpen) {
        e.preventDefault();
        close();
      }
    });
  }

  /* ------------------------------------------------------------------------
   * 6. Post page: badges + attack-path diagram
   * ---------------------------------------------------------------------- */

  function normPath(p) {
    p = String(p || '').toLowerCase().replace(/index\.html$/, '');
    if (p.charAt(p.length - 1) !== '/') p += '/';
    return p;
  }

  function makePill(cls, text, icon) {
    var s = document.createElement('span');
    s.className = 'meta-pill ' + cls;
    if (icon) {
      var i = document.createElement('i');
      i.className = (icon.indexOf('fa-') === 0 ? 'fas ' : 'fab fa-') + icon;
      i.setAttribute('aria-hidden', 'true');
      s.appendChild(i);
    }
    s.appendChild(document.createTextNode(text));
    return s;
  }

  function renderPostMeta(article, entry) {
    var header = article.querySelector('header');
    if (!header) return;
    var title = header.querySelector('h1');

    // ---- badges -----------------------------------------------------------
    var badges = document.createElement('div');
    badges.className = 'post-badges';
    if (entry.difficulty) badges.appendChild(makePill('diff diff-' + entry.difficulty, entry.difficulty));
    if (entry.os) {
      var list = Array.isArray(entry.os) ? entry.os : [entry.os];
      list.forEach(function (o) {
        badges.appendChild(makePill('os os-' + o, o, o === 'windows' || o === 'linux' ? o : null));
      });
    }
    if (entry.ai) badges.appendChild(makePill('ai', 'AI Generated', 'fa-robot'));
    if (badges.childNodes.length) {
      if (title && title.parentNode === header) title.insertAdjacentElement('afterend', badges);
      else header.appendChild(badges);
    }

    // ---- chain: stage count + attack path ---------------------------------
    // Locked posts defer both until their content gate is unlocked.
    var chain = Array.isArray(entry.chain) ? entry.chain.filter(Boolean) : entry.chain ? [entry.chain] : [];
    var gate = document.querySelector('[data-locked-content]');
    var locked = !!(gate && !gate.classList.contains('is-unlocked'));

    function addChain(steps) {
      steps = steps || chain;
      if (!steps.length) return;
      badges.appendChild(makePill('steps', steps.length + ' stages'));
      if (steps.length < 2) return;

      var nav = document.createElement('div');
      nav.className = 'attack-path';
      nav.setAttribute('aria-label', 'Attack path');

      var head = document.createElement('div');
      head.className = 'ap-head';
      var label = document.createElement('span');
      label.className = 'ap-label';
      label.textContent = '// attack path';
      label.setAttribute('aria-hidden', 'true');
      var count = document.createElement('span');
      count.className = 'ap-count';
      count.textContent = steps.length + ' stages';
      head.appendChild(label);
      head.appendChild(count);

      var ol = document.createElement('ol');
      ol.className = 'ap-chain';
      steps.forEach(function (step, i) {
        var li = document.createElement('li');
        li.className = 'ap-node';
        var idx = document.createElement('span');
        idx.className = 'ap-idx';
        idx.setAttribute('aria-hidden', 'true');
        idx.textContent = (i + 1 < 10 ? '0' : '') + (i + 1);
        var name = document.createElement('span');
        name.className = 'ap-name';
        name.textContent = step;
        li.appendChild(idx);
        li.appendChild(name);
        ol.appendChild(li);
      });

      nav.appendChild(head);
      nav.appendChild(ol);
      header.insertAdjacentElement('afterend', nav);
    }

    if (locked) {
      gate.addEventListener('darkness:unlocked', function (e) {
        addChain(e && e.detail && Array.isArray(e.detail.chain) ? e.detail.chain : chain);
      }, { once: true });
    } else {
      addChain();
    }
  }

  function initPostMeta() {
    if (!IS_POST) return;
    var url = meta('crimson-data');
    if (!url || !window.fetch) return;
    var article = $('article');
    if (!article) return;

    fetch(url, { credentials: 'same-origin' })
      .then(function (res) {
        return res.ok ? res.json() : null;
      })
      .then(function (data) {
        if (!data || typeof data !== 'object') return;
        var want = normPath(window.location.pathname);
        var entry = null;
        var keys = Object.keys(data);
        for (var i = 0; i < keys.length; i++) {
          if (normPath(keys[i]) === want) {
            entry = data[keys[i]];
            break;
          }
        }
        if (entry) renderPostMeta(article, entry);
      })
      .catch(function () {
        /* metadata is optional */
      });
  }

  /* ------------------------------------------------------------------------
   * 7. Reading-progress bar (post pages only)
   * ---------------------------------------------------------------------- */

  function initProgress() {
    if (!IS_POST) return;

    var bar = document.createElement('div');
    bar.id = 'reading-progress';
    bar.setAttribute('aria-hidden', 'true');
    var fill = document.createElement('span');
    fill.className = 'rp-fill';
    bar.appendChild(fill);
    document.body.appendChild(bar);

    var ticking = false;
    function update() {
      ticking = false;
      var el = document.documentElement;
      var max = el.scrollHeight - window.innerHeight;
      var p = max > 0 ? Math.min(1, Math.max(0, (window.pageYOffset || el.scrollTop || 0) / max)) : 0;
      fill.style.transform = 'scaleX(' + p.toFixed(4) + ')';
      bar.classList.toggle('is-active', p > 0.002);
    }
    function onScroll() {
      if (ticking) return;
      ticking = true;
      window.requestAnimationFrame(update);
    }
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', onScroll, { passive: true });
    update();
  }

  /* ---------------------------------------------------------------------- */

  /* ------------------------------------------------------------------------
   * 8. Archive page: Mission Archive filter console
   *    The layout renders every year section + card in Liquid, so the page is
   *    complete without JS. This only un-hides the console and filters the
   *    already-rendered cards by text (every token must match), source and
   *    difficulty; empty years collapse and the status line keeps the count.
   * ---------------------------------------------------------------------- */

  function initArchive() {
    var shell = $('#archives-shell');
    if (!shell) return;

    var consoleEl = $('[data-arc-console]', shell);
    var input = $('[data-arc-search]', shell);
    if (!input) return;

    var clearBtn = $('[data-arc-clear]', shell);
    var statusEl = $('[data-arc-status]', shell);
    var emptyEl = $('[data-arc-empty]', shell);
    var cards = $$('[data-arc-card]', shell);
    var years = $$('[data-arc-year]', shell);
    var chips = $$('[data-arc-filter]', shell);
    var resets = $$('[data-arc-reset]', shell);
    var yearLinks = $$('[data-arc-year-link]', shell);
    var total = cards.length;

    var state = { q: '', platform: 'all', difficulty: 'all' };

    // Pre-build one lowercase haystack per card: visible facts + the Liquid
    // data-search blob (title, tags, categories, chain, year...).
    var index = cards.map(function (card) {
      var text = [
        card.getAttribute('data-search') || '',
        card.getAttribute('data-platform') || '',
        card.getAttribute('data-difficulty') || '',
        card.getAttribute('data-os') || '',
        card.getAttribute('data-year') || ''
      ].join(' ');
      return { el: card, text: text.toLowerCase() };
    });

    function tokens() {
      return state.q.toLowerCase().split(/\s+/).filter(function (t) {
        return t.length > 0;
      });
    }

    function isActive() {
      return state.q !== '' || state.platform !== 'all' || state.difficulty !== 'all';
    }

    function syncChips() {
      chips.forEach(function (chip) {
        var group = chip.getAttribute('data-arc-filter');
        var on = state[group] === chip.getAttribute('data-value');
        chip.classList.toggle('is-active', on);
        chip.setAttribute('aria-pressed', on ? 'true' : 'false');
      });
    }

    function apply() {
      var toks = tokens();
      var shown = 0;
      var byYear = {};

      index.forEach(function (item) {
        var el = item.el;
        var ok = true;

        if (state.platform !== 'all' && el.getAttribute('data-platform') !== state.platform) ok = false;
        if (ok && state.difficulty !== 'all' && el.getAttribute('data-difficulty') !== state.difficulty) ok = false;
        if (ok && toks.length) {
          for (var i = 0; i < toks.length; i++) {
            if (item.text.indexOf(toks[i]) === -1) {
              ok = false;
              break;
            }
          }
        }

        el.classList.toggle('is-hidden', !ok);
        if (ok) {
          shown++;
          var y = el.getAttribute('data-year');
          byYear[y] = (byYear[y] || 0) + 1;
        }
      });

      years.forEach(function (sec) {
        var y = sec.getAttribute('data-arc-year');
        var n = byYear[y] || 0;
        sec.classList.toggle('is-hidden', n === 0);
        var counter = $('[data-arc-year-count]', sec);
        if (counter) counter.textContent = String(n);
      });

      if (emptyEl) emptyEl.hidden = shown !== 0;

      if (statusEl) {
        statusEl.innerHTML =
          'Showing <b>' + shown + '</b> of ' + total + ' writeups' +
          (isActive() ? ' <span class="arc-status-dim">&middot; filtered</span>' : '');
      }

      if (clearBtn) clearBtn.hidden = state.q === '';
      resets.forEach(function (btn) {
        // The console's own Reset button only appears while a filter is on;
        // the copy inside the empty state is governed by emptyEl.hidden.
        if (btn.closest && btn.closest('.arc-console-foot')) btn.hidden = !isActive();
      });
    }

    function resetAll() {
      state.q = '';
      state.platform = 'all';
      state.difficulty = 'all';
      input.value = '';
      syncChips();
      apply();
    }

    // Chips: clicking the active chip (other than "all") clears that filter.
    chips.forEach(function (chip) {
      chip.addEventListener('click', function () {
        var group = chip.getAttribute('data-arc-filter');
        var value = chip.getAttribute('data-value');
        if (state[group] === value && value !== 'all') value = 'all';
        state[group] = value;
        syncChips();
        apply();
      });
    });

    // Live search, lightly debounced so typing stays smooth.
    var debounceId = 0;
    input.addEventListener('input', function () {
      window.clearTimeout(debounceId);
      debounceId = window.setTimeout(function () {
        state.q = input.value.trim();
        apply();
      }, 70);
    });

    input.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') {
        if (input.value) {
          input.value = '';
          state.q = '';
          apply();
        } else {
          input.blur();
        }
        return;
      }
      if (e.key === 'Enter') {
        state.q = input.value.trim();
        apply();
        for (var i = 0; i < index.length; i++) {
          if (!index[i].el.classList.contains('is-hidden')) {
            e.preventDefault();
            window.location.href = index[i].el.getAttribute('href');
            return;
          }
        }
      }
    });

    if (clearBtn) {
      clearBtn.addEventListener('click', function () {
        input.value = '';
        state.q = '';
        apply();
        input.focus();
      });
    }

    resets.forEach(function (btn) {
      btn.addEventListener('click', resetAll);
    });

    // "/" jumps to the archive search from anywhere on the page.
    document.addEventListener('keydown', function (e) {
      if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return;
      var t = e.target;
      var tag = (t && t.tagName ? t.tagName : '').toLowerCase();
      if (tag === 'input' || tag === 'textarea' || tag === 'select' || (t && t.isContentEditable)) return;
      e.preventDefault();
      input.focus();
      input.select();
    });

    // Hero year pills: if filters hid that year, clear them before jumping.
    yearLinks.forEach(function (link) {
      link.addEventListener('click', function (e) {
        var y = link.getAttribute('data-arc-year-link');
        var sec = document.getElementById('arc-year-' + y);
        if (!sec) return;
        if (sec.classList.contains('is-hidden')) resetAll();
        e.preventDefault();
        if (sec.scrollIntoView) {
          sec.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' });
        }
        if (window.history && window.history.replaceState) {
          window.history.replaceState(null, '', '#arc-year-' + y);
        }
      });
    });

    if (consoleEl) consoleEl.removeAttribute('hidden');
    syncChips();
    apply();
  }

  function initSearchHint() {
    /* The theme renders <input id="search-input" placeholder="Search...">.
       Surface the Ctrl+K shortcut without touching the theme files. */
    var input = $('#search-input');
    if (!input) return;
    input.setAttribute('placeholder', 'Search Ctrl + K');
    input.setAttribute('aria-label', 'Search (Ctrl + K)');
  }

  safe(initReveal);
  safe(initTilt);
  safe(initHeroCanvas);
  safe(initTerminal);
  safe(initCounters);
  safe(initSearchHint);
  safe(initPalette);
  safe(initPostMeta);
  safe(initProgress);
  safe(initArchive);
})();
