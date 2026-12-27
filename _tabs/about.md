---
icon: fas fa-info-circle
order: 4
---
<style>
article:has(#about-shell) .dynamic-title { display: none; }

#about-shell {
  margin-top: 0.25rem;
  font-family: var(--font-sans);
}

#about-shell .ab-hero {
  position: relative;
  display: grid;
  grid-template-columns: minmax(0, 1.05fr) minmax(0, 0.95fr);
  gap: clamp(1.25rem, 3vw, 2.25rem);
  align-items: center;
  margin: 0 0 1rem;
  padding: clamp(1.35rem, 3vw, 2.35rem);
  border: 1px solid var(--main-border-color);
  border-radius: var(--radius-panel, 20px);
  background:
    linear-gradient(180deg, rgba(255, 255, 255, 0.035), rgba(255, 255, 255, 0)),
    var(--card-bg);
  box-shadow: var(--card-shadow);
  overflow: hidden;
  isolation: isolate;
}

#about-shell .ab-hero::before {
  content: '';
  position: absolute;
  inset: -45% -25% auto -35%;
  height: 135%;
  z-index: -1;
  background: radial-gradient(52% 62% at 28% 20%, rgba(245, 40, 63, 0.2), transparent 70%);
  pointer-events: none;
}

#about-shell .ab-hero::after {
  content: '';
  position: absolute;
  inset: 0;
  z-index: -1;
  background-image:
    linear-gradient(rgba(128, 128, 128, 0.09) 1px, transparent 1px),
    linear-gradient(90deg, rgba(128, 128, 128, 0.09) 1px, transparent 1px);
  background-size: 42px 42px;
  -webkit-mask-image: radial-gradient(70% 90% at 100% 0%, #000 0%, transparent 72%);
  mask-image: radial-gradient(70% 90% at 100% 0%, #000 0%, transparent 72%);
  pointer-events: none;
}

#about-shell .ab-eyebrow {
  display: inline-flex;
  align-items: center;
  gap: 0.5rem;
  margin: 0 0 1rem;
  padding: 0.3rem 0.7rem;
  border: 1px solid var(--main-border-color);
  border-radius: 99px;
  background: rgba(128, 128, 128, 0.06);
  color: var(--text-muted-color);
  font-family: var(--font-mono);
  font-size: 0.66rem;
  letter-spacing: 0.14em;
  text-transform: uppercase;
}

#about-shell .ab-eyebrow .dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: #35d07f;
  box-shadow: 0 0 0 3px rgba(53, 208, 127, 0.18);
}

#about-shell .ab-hero h1 {
  margin: 0 0 0.9rem;
  font-family: var(--font-display);
  font-size: clamp(1.7rem, 3.4vw, 2.5rem);
  font-weight: 700;
  line-height: 1.08;
  letter-spacing: -0.02em;
  color: var(--heading-color);
}

#about-shell .ab-hero h1 .grad {
  display: block;
  margin-top: 0.22rem;
  font-size: 0.6em;
  font-weight: 600;
  background: var(--grad-accent);
  -webkit-background-clip: text;
  background-clip: text;
  -webkit-text-fill-color: transparent;
  color: transparent;
}

#about-shell .ab-lead {
  max-width: 52ch;
  margin: 0 0 1.1rem;
  color: var(--text-color);
  font-size: 0.95rem;
  line-height: 1.7;
}

#about-shell .ab-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 0.45rem;
  margin: 0 0 1.25rem;
}

#about-shell .ab-chip {
  display: inline-flex;
  align-items: center;
  gap: 0.4rem;
  padding: 0.26rem 0.65rem;
  border: 1px solid var(--accent-line);
  border-radius: 99px;
  background: var(--accent-soft);
  color: var(--heading-color);
  font-family: var(--font-mono);
  font-size: 0.62rem;
  font-weight: 600;
  letter-spacing: 0.1em;
  text-transform: uppercase;
}

#about-shell .ab-chip i {
  color: var(--accent-bright);
  font-size: 0.68rem;
}

#about-shell .hero-actions {
  margin-bottom: 0;
}

#about-shell .ab-term {
  font-size: 0.76rem;
}

#about-shell .ab-stats {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 0.75rem;
  margin: 0 0 2.1rem;
}

#about-shell .ab-stat {
  position: relative;
  padding: 0.9rem 1rem 0.85rem 1.1rem;
  border: 1px solid var(--main-border-color);
  border-radius: 14px;
  background: var(--card-bg);
  box-shadow: var(--card-shadow);
  overflow: hidden;
}

#about-shell .ab-stat::before {
  content: '';
  position: absolute;
  left: 0;
  top: 0;
  bottom: 0;
  width: 3px;
  background: linear-gradient(180deg, var(--accent), #ff8a6a);
  opacity: 0.8;
}

#about-shell .ab-stat-num {
  display: block;
  font-family: var(--font-display);
  font-size: 1.55rem;
  font-weight: 700;
  line-height: 1;
  color: var(--heading-color);
}

#about-shell .ab-stat-lbl {
  display: block;
  margin-top: 0.28rem;
  font-family: var(--font-mono);
  font-size: 0.57rem;
  letter-spacing: 0.14em;
  text-transform: uppercase;
  color: var(--text-muted-color);
}

#about-shell .ab-section {
  margin: 0 0 2.1rem;
}

#about-shell .ab-section-head {
  margin: 0 0 0.9rem;
}

#about-shell .ab-section-head-tight {
  margin-bottom: 0.7rem;
}

#about-shell .ab-kicker {
  display: block;
  margin-bottom: 0.3rem;
  font-family: var(--font-mono);
  font-size: 0.6rem;
  font-weight: 600;
  letter-spacing: 0.18em;
  text-transform: uppercase;
  color: var(--accent-bright);
}

#about-shell .ab-section-head h2 {
  margin: 0;
  font-family: var(--font-display);
  font-size: 1.32rem;
  font-weight: 600;
  letter-spacing: -0.01em;
  color: var(--heading-color);
}

#about-shell .ab-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0.8rem;
}

#about-shell .ab-card {
  position: relative;
  padding: 1.05rem 1.1rem;
  border: 1px solid var(--main-border-color);
  border-radius: var(--radius-card, 16px);
  background: var(--card-bg);
  box-shadow: var(--card-shadow);
  overflow: hidden;
  transition:
    transform 0.24s var(--ease-out, ease),
    border-color 0.2s ease,
    box-shadow 0.24s ease;
}

#about-shell .ab-card::after {
  content: '';
  position: absolute;
  right: -55px;
  top: -65px;
  width: 150px;
  height: 150px;
  border-radius: 50%;
  background: radial-gradient(circle, var(--accent-soft) 0%, transparent 70%);
  opacity: 0.7;
  pointer-events: none;
}

#about-shell .ab-card:hover {
  transform: translateY(-3px);
  border-color: var(--accent-line);
  box-shadow:
    0 20px 40px -28px rgba(0, 0, 0, 0.6),
    0 0 0 1px var(--accent-line),
    0 0 30px -18px var(--accent);
}

#about-shell .ab-ico {
  display: inline-grid;
  place-items: center;
  width: 2.15rem;
  height: 2.15rem;
  margin-bottom: 0.8rem;
  border: 1px solid var(--accent-line);
  border-radius: 11px;
  background: var(--accent-soft);
  color: var(--accent-bright);
  font-size: 0.9rem;
}

#about-shell .ab-card h3 {
  margin: 0 0 0.35rem;
  font-family: var(--font-display);
  font-size: 1rem;
  font-weight: 600;
  color: var(--heading-color);
}

#about-shell .ab-card p {
  margin: 0;
  color: var(--text-muted-color);
  font-size: 0.83rem;
  line-height: 1.62;
}

#about-shell .ab-two-col {
  display: grid;
  grid-template-columns: minmax(0, 0.95fr) minmax(0, 1.05fr);
  gap: 1.1rem;
  align-items: start;
}

#about-shell .ab-cert-list {
  display: flex;
  flex-direction: column;
  gap: 0.65rem;
}

#about-shell a.ab-cert {
  display: flex;
  align-items: center;
  gap: 0.8rem;
  padding: 0.8rem 0.9rem;
  border: 1px solid var(--main-border-color);
  border-bottom: 1px solid var(--main-border-color) !important;
  border-radius: 14px;
  background: var(--card-bg);
  color: var(--text-color) !important;
  text-decoration: none !important;
  box-shadow: var(--card-shadow);
  transition:
    transform 0.2s var(--ease-out, ease),
    border-color 0.2s ease,
    box-shadow 0.2s ease;
}

#about-shell a.ab-cert:hover {
  transform: translateY(-2px);
  border-color: var(--accent-line) !important;
  color: var(--text-color) !important;
  box-shadow:
    0 16px 34px -26px rgba(0, 0, 0, 0.65),
    0 0 0 1px var(--accent-line);
}

#about-shell .ab-cert-ico {
  flex: 0 0 auto;
  display: inline-grid;
  place-items: center;
  width: 2.35rem;
  height: 2.35rem;
  border: 1px solid var(--accent-line);
  border-radius: 11px;
  background: var(--accent-soft);
  color: var(--accent-bright);
  font-size: 0.95rem;
}

#about-shell .ab-cert-body {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

#about-shell .ab-cert-code {
  font-family: var(--font-display);
  font-size: 0.98rem;
  font-weight: 700;
  letter-spacing: 0.08em;
  color: var(--heading-color);
}

#about-shell .ab-cert-name {
  font-size: 0.72rem;
  line-height: 1.4;
  color: var(--text-muted-color);
}

#about-shell .ab-cert-go {
  margin-left: auto;
  color: var(--text-muted-color);
  font-size: 0.66rem;
  transition:
    color 0.2s ease,
    transform 0.2s ease;
}

#about-shell a.ab-cert:hover .ab-cert-go {
  color: var(--accent-bright);
  transform: translate(2px, -2px);
}

#about-shell .ab-toolbox {
  display: flex;
  flex-direction: column;
  gap: 0.8rem;
  padding: 0.95rem 1rem;
  border: 1px solid var(--main-border-color);
  border-radius: var(--radius-card, 16px);
  background: var(--card-bg);
  box-shadow: var(--card-shadow);
}

#about-shell .ab-tool-group {
  display: flex;
  flex-direction: column;
  gap: 0.38rem;
}

#about-shell .ab-tool-label {
  font-family: var(--font-mono);
  font-size: 0.57rem;
  letter-spacing: 0.16em;
  text-transform: uppercase;
  color: var(--text-muted-color);
}

#about-shell .ab-pills {
  display: flex;
  flex-wrap: wrap;
  gap: 0.35rem;
}

#about-shell .ab-pill {
  display: inline-flex;
  align-items: center;
  padding: 0.24rem 0.56rem;
  border: 1px solid var(--main-border-color);
  border-radius: 99px;
  background: rgba(128, 128, 128, 0.05);
  color: var(--text-muted-highlight-color);
  font-family: var(--font-mono);
  font-size: 0.62rem;
  letter-spacing: 0.05em;
  transition:
    border-color 0.18s ease,
    background 0.18s ease,
    color 0.18s ease;
}

#about-shell .ab-pill:hover {
  border-color: var(--accent-line);
  background: var(--accent-soft);
  color: var(--heading-color);
}

#about-shell .ab-social-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 0.7rem;
}

#about-shell a.ab-social {
  display: flex;
  align-items: center;
  gap: 0.65rem;
  padding: 0.7rem 0.8rem;
  border: 1px solid var(--main-border-color);
  border-bottom: 1px solid var(--main-border-color) !important;
  border-radius: 14px;
  background: var(--card-bg);
  color: var(--text-color) !important;
  text-decoration: none !important;
  box-shadow: var(--card-shadow);
  transition:
    transform 0.2s var(--ease-out, ease),
    border-color 0.2s ease,
    box-shadow 0.2s ease;
}

#about-shell a.ab-social:hover {
  transform: translateY(-2px);
  border-color: var(--accent-line) !important;
  color: var(--text-color) !important;
  box-shadow:
    0 16px 34px -26px rgba(0, 0, 0, 0.65),
    0 0 0 1px var(--accent-line);
}

#about-shell .ab-social-ico {
  flex: 0 0 auto;
  display: inline-grid;
  place-items: center;
  width: 2rem;
  height: 2rem;
  border: 1px solid var(--accent-line);
  border-radius: 10px;
  background: var(--accent-soft);
  color: var(--accent-bright);
  font-size: 0.82rem;
}

#about-shell .ab-social-copy {
  display: flex;
  flex-direction: column;
  min-width: 0;
  line-height: 1.3;
}

#about-shell .ab-social-copy b {
  font-family: var(--font-display);
  font-size: 0.84rem;
  font-weight: 600;
  color: var(--heading-color);
}

#about-shell .ab-social-copy small {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-family: var(--font-mono);
  font-size: 0.6rem;
  color: var(--text-muted-color);
}

#about-shell .ab-social-go {
  margin-left: auto;
  color: var(--text-muted-color);
  font-size: 0.58rem;
  opacity: 0.6;
}

#about-shell .ab-resume {
  display: grid;
  grid-template-columns: minmax(0, 1.15fr) minmax(0, 0.85fr);
  gap: clamp(1rem, 2.6vw, 1.9rem);
  align-items: center;
  padding: clamp(1.15rem, 2.6vw, 1.85rem);
  border: 1px solid var(--main-border-color);
  border-radius: var(--radius-panel, 20px);
  background:
    linear-gradient(180deg, rgba(255, 255, 255, 0.035), rgba(255, 255, 255, 0)),
    var(--card-bg);
  box-shadow: var(--card-shadow);
}

#about-shell .ab-resume-tag {
  display: inline-flex;
  align-items: center;
  gap: 0.45rem;
  margin-bottom: 0.8rem;
  padding: 0.28rem 0.68rem;
  border: 1px solid var(--accent-line);
  border-radius: 99px;
  background: var(--accent-soft);
  color: var(--heading-color);
  font-family: var(--font-mono);
  font-size: 0.6rem;
  font-weight: 600;
  letter-spacing: 0.12em;
  text-transform: uppercase;
}

#about-shell .ab-resume-tag i {
  color: var(--accent-bright);
  font-size: 0.68rem;
}

#about-shell .ab-resume h3 {
  margin: 0 0 0.45rem;
  font-family: var(--font-display);
  font-size: clamp(1.15rem, 2.1vw, 1.42rem);
  font-weight: 600;
  letter-spacing: -0.01em;
  color: var(--heading-color);
}

#about-shell .ab-resume-lead {
  max-width: 54ch;
  margin: 0 0 0.95rem;
  color: var(--text-muted-color);
  font-size: 0.85rem;
  line-height: 1.65;
}

#about-shell .ab-resume-points {
  display: grid;
  gap: 0.42rem;
  margin: 0 0 1.15rem;
  padding: 0;
  list-style: none;
}

#about-shell .ab-resume-points li {
  display: flex;
  align-items: baseline;
  gap: 0.6rem;
  margin: 0;
  color: var(--text-muted-color);
  font-size: 0.8rem;
  line-height: 1.55;
}

#about-shell .ab-resume-points i {
  flex: 0 0 1.05rem;
  width: 1.05rem;
  text-align: center;
  color: var(--accent-bright);
  font-size: 0.72rem;
}

#about-shell .ab-resume-points b {
  margin-right: 0.3rem;
  color: var(--heading-color);
  font-weight: 600;
}

#about-shell a.ab-resume-thumb {
  position: relative;
  justify-self: center;
  display: block;
  width: min(100%, 17.5rem);
  border: 1px solid var(--main-border-color);
  border-bottom: 1px solid var(--main-border-color) !important;
  border-radius: 14px;
  background: var(--card-bg);
  color: #fff !important;
  text-decoration: none !important;
  box-shadow:
    0 22px 45px -24px rgba(0, 0, 0, 0.75),
    0 0 0 1px var(--accent-line);
  overflow: hidden;
  transition:
    transform 0.24s var(--ease-out, ease),
    border-color 0.2s ease,
    box-shadow 0.24s ease;
}

#about-shell a.ab-resume-thumb:hover {
  transform: translateY(-4px) rotate(-0.4deg);
  border-color: var(--accent-line) !important;
  color: #fff !important;
  box-shadow:
    0 28px 55px -26px rgba(0, 0, 0, 0.8),
    0 0 0 1px var(--accent-line),
    0 0 36px -18px var(--accent);
}

#about-shell .ab-resume-thumb img {
  display: block;
  width: 100%;
  height: auto;
  aspect-ratio: 816 / 1056;
}

#about-shell .ab-resume-open {
  position: absolute;
  right: 0.6rem;
  bottom: 0.6rem;
  display: inline-flex;
  align-items: center;
  gap: 0.38rem;
  padding: 0.34rem 0.62rem;
  border: 1px solid rgba(255, 255, 255, 0.18);
  border-radius: 99px;
  background: rgba(8, 9, 12, 0.84);
  color: #fff;
  font-family: var(--font-mono);
  font-size: 0.58rem;
  font-weight: 600;
  letter-spacing: 0.1em;
  text-transform: uppercase;
  box-shadow: 0 8px 22px -10px rgba(0, 0, 0, 0.9);
  transition: background 0.2s ease;
}

#about-shell a.ab-resume-thumb:hover .ab-resume-open {
  background: var(--accent);
}

#about-shell .ab-cta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  margin: 0 0 0.5rem;
  padding: 1.15rem 1.25rem;
  border: 1px solid var(--accent-line);
  border-radius: var(--radius-panel, 20px);
  background:
    linear-gradient(110deg, rgba(245, 40, 63, 0.12), rgba(255, 138, 106, 0.04) 55%, transparent),
    var(--card-bg);
}

#about-shell .ab-cta h3 {
  margin: 0 0 0.25rem;
  font-family: var(--font-display);
  font-size: 1rem;
  color: var(--heading-color);
}

#about-shell .ab-cta p {
  max-width: 48ch;
  margin: 0;
  color: var(--text-muted-color);
  font-size: 0.8rem;
  line-height: 1.55;
}

@media (max-width: 991.98px) {
  #about-shell .ab-hero {
    grid-template-columns: minmax(0, 1fr);
  }

  #about-shell .ab-term {
    order: 2;
  }

  #about-shell .ab-two-col {
    grid-template-columns: minmax(0, 1fr);
  }

  #about-shell .ab-resume {
    grid-template-columns: minmax(0, 1fr);
  }

  #about-shell a.ab-resume-thumb {
    width: min(100%, 15.5rem);
  }

  #about-shell .ab-social-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 575.98px) {
  #about-shell .ab-hero {
    padding: 1.15rem;
    border-radius: var(--radius-card, 16px);
  }

  #about-shell .ab-stats {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  #about-shell .ab-grid {
    grid-template-columns: minmax(0, 1fr);
  }

  #about-shell .ab-social-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}

@media (prefers-reduced-motion: reduce) {
  #about-shell * {
    transition: none !important;
  }
}
</style>

<div id="about-shell">
  <section class="ab-hero">
    <div class="ab-hero-copy">
      <p class="ab-eyebrow">
        <span class="dot"></span>
        About &middot; Operator Profile
      </p>
      <h1>
        Aashwin Sharma
        <span class="grad">Red Teamer &amp; Security Researcher</span>
      </h1>
      <p class="ab-lead">
        Hey there, I'm Aashwin &mdash; a passionate and curious individual deeply immersed in
        Cybersecurity, Tech Research, and Red Teaming. I break into boxes, document the full
        chain, and build the tooling along the way.
      </p>
      <div class="ab-chips">
        <span class="ab-chip"><i class="fas fa-user-shield"></i> CRTO</span>
        <span class="ab-chip"><i class="fas fa-certificate"></i> CRTP</span>
      </div>
      <div class="hero-actions">
        <a class="btn-accent" href="{{ '/assets/files/Aashwin_Sharma_Resume.pdf' | relative_url }}" target="_blank" rel="noopener">
          <i class="fas fa-file-pdf"></i> R&eacute;sum&eacute;
        </a>
        <a class="btn-ghost" href="mailto:{{ site.social.email }}">
          <i class="fas fa-envelope"></i> Get in touch
        </a>
        <a class="btn-ghost" href="https://github.com/{{ site.github.username }}" target="_blank" rel="noopener">
          <i class="fab fa-github"></i> GitHub
        </a>
        <a class="btn-ghost" href="{{ site.social.links[0] }}" target="_blank" rel="noopener">
          <i class="fab fa-linkedin-in"></i> LinkedIn
        </a>
      </div>
    </div>

    <div class="hero-term ab-term">
      <div class="term-bar"><span></span><span></span><span></span></div>
      <pre><span class="p">a45hw1n@root</span>:<span class="b">~</span>$ <span class="cmd">cat about.txt</span>
<span class="o">role   </span> Red Teamer / Security Researcher
<span class="o">certs  </span> CRTO &middot; CRTP
<span class="o">focus  </span> Active Directory &middot; C2 &middot; Malware Dev
<span class="p">a45hw1n@root</span>:<span class="b">~</span>$ <span class="cursor"></span></pre>
    </div>
  </section>

  <section class="ab-stats" aria-label="Site statistics">
    <div class="ab-stat">
      <span class="ab-stat-num">{{ site.posts | size }}</span>
      <span class="ab-stat-lbl">Writeups</span>
    </div>
    <div class="ab-stat">
      <span class="ab-stat-num">{{ site.categories | size }}</span>
      <span class="ab-stat-lbl">Categories</span>
    </div>
    <div class="ab-stat">
      <span class="ab-stat-num">{{ site.tags | size }}</span>
      <span class="ab-stat-lbl">Tags</span>
    </div>
    <div class="ab-stat">
      <span class="ab-stat-num">2</span>
      <span class="ab-stat-lbl">Certifications</span>
    </div>
  </section>

  <section class="ab-section" id="resume">
    <div class="ab-section-head">
      <span class="ab-kicker">// resume</span>
      <h2>R&eacute;sum&eacute;</h2>
    </div>
    <div class="ab-resume">
      <div class="ab-resume-copy">
        <span class="ab-resume-tag"><i class="fas fa-file-pdf"></i> PDF &middot; One page &middot; Dec 2026</span>
        <h3>Aashwin Sharma &mdash; Cybersecurity Engineer</h3>
        <p class="ab-resume-lead">
          One page covering my red team and Active Directory experience, certifications, projects
          and CTF results &mdash; the short version of everything on this site.
        </p>
        <ul class="ab-resume-points">
          <li>
            <i class="fas fa-briefcase"></i>
            <span><b>Experience</b>COE Security LLC (Cybersecurity Engineer) &middot; ShadowFox (Security Analyst Intern)</span>
          </li>
          <li>
            <i class="fas fa-certificate"></i>
            <span><b>Certifications</b>CRTO &middot; CRTP</span>
          </li>
          <li>
            <i class="fas fa-shield-halved"></i>
            <span><b>Projects</b>AD Detection-as-Code Lab &middot; Security Research Blog</span>
          </li>
          <li>
            <i class="fas fa-graduation-cap"></i>
            <span><b>Education</b>B.Tech CSE (Cybersecurity), SRM Institute of Science and Technology &middot; CGPA 8.20/10</span>
          </li>
        </ul>
        <div class="hero-actions">
          <a class="btn-accent" href="{{ '/assets/files/Aashwin_Sharma_Resume.pdf' | relative_url }}" target="_blank" rel="noopener">
            <i class="fas fa-file-pdf"></i> View r&eacute;sum&eacute;
          </a>
          <a class="btn-ghost" href="{{ '/assets/files/Aashwin_Sharma_Resume.pdf' | relative_url }}" download="Aashwin_Sharma_Resume.pdf">
            <i class="fas fa-download"></i> Download PDF
          </a>
        </div>
      </div>

      <a class="ab-resume-thumb" href="{{ '/assets/files/Aashwin_Sharma_Resume.pdf' | relative_url }}" target="_blank" rel="noopener" aria-label="Open Aashwin Sharma's r&eacute;sum&eacute; (PDF)">
        <img src="{{ '/assets/img/resume-preview.png' | relative_url }}" width="816" height="1056" alt="First page of Aashwin Sharma's r&eacute;sum&eacute;" loading="lazy">
        <span class="ab-resume-open"><i class="fas fa-arrow-up-right-from-square"></i> Open PDF</span>
      </a>
    </div>
  </section>

  <section class="ab-section">
    <div class="ab-section-head">
      <span class="ab-kicker">// focus</span>
      <h2>What I do</h2>
    </div>
    <div class="ab-grid">
      <article class="ab-card">
        <span class="ab-ico"><i class="fas fa-diagram-project"></i></span>
        <h3>Active Directory</h3>
        <p>Enumeration, ACL abuse, ADCS, Kerberos and domain escalation chains.</p>
      </article>
      <article class="ab-card">
        <span class="ab-ico"><i class="fas fa-crosshairs"></i></span>
        <h3>Red Team Operations</h3>
        <p>Initial access, C2 tradecraft, lateral movement and objective-based engagements.</p>
      </article>
      <article class="ab-card">
        <span class="ab-ico"><i class="fas fa-bug"></i></span>
        <h3>Malware Development</h3>
        <p>Windows internals, offensive tooling and custom implants.</p>
      </article>
      <article class="ab-card">
        <span class="ab-ico"><i class="fas fa-terminal"></i></span>
        <h3>Automation &amp; Scripting</h3>
        <p>Python, PowerShell and Bash tooling to automate recon and exploitation.</p>
      </article>
    </div>
  </section>

  <section class="ab-section">
    <div class="ab-two-col">
      <div>
        <div class="ab-section-head ab-section-head-tight">
          <span class="ab-kicker">// credentials</span>
          <h2>Certifications</h2>
        </div>
        <div class="ab-cert-list">
          <a class="ab-cert" href="https://www.credential.net/5bd9d78e-67f1-43be-a759-784f96330e1b#acc.tu9Cze4f" target="_blank" rel="noopener">
            <span class="ab-cert-ico"><i class="fas fa-user-shield"></i></span>
            <span class="ab-cert-body">
              <span class="ab-cert-code">CRTP</span>
              <span class="ab-cert-name">Certified Red Team Professional</span>
            </span>
            <i class="fas fa-arrow-up-right-from-square ab-cert-go"></i>
          </a>
          <a class="ab-cert" href="https://eu.credential.net/bc8e8a07-cc36-4cb8-9462-834d38ae29d7" target="_blank" rel="noopener">
            <span class="ab-cert-ico"><i class="fas fa-certificate"></i></span>
            <span class="ab-cert-body">
              <span class="ab-cert-code">CRTO</span>
              <span class="ab-cert-name">Certified Red Team Operator</span>
            </span>
            <i class="fas fa-arrow-up-right-from-square ab-cert-go"></i>
          </a>
        </div>
      </div>

      <div>
        <div class="ab-section-head ab-section-head-tight">
          <span class="ab-kicker">// arsenal</span>
          <h2>Toolkit</h2>
        </div>
        <div class="ab-toolbox">
          <div class="ab-tool-group">
            <span class="ab-tool-label">Red Team</span>
            <div class="ab-pills">
              <span class="ab-pill">Cobalt Strike</span>
              <span class="ab-pill">Sliver</span>
              <span class="ab-pill">Metasploit</span>
              <span class="ab-pill">Burp Suite</span>
              <span class="ab-pill">Nmap</span>
            </div>
          </div>
          <div class="ab-tool-group">
            <span class="ab-tool-label">Active Directory</span>
            <div class="ab-pills">
              <span class="ab-pill">BloodHound</span>
              <span class="ab-pill">Certipy</span>
              <span class="ab-pill">Impacket</span>
              <span class="ab-pill">Rubeus</span>
              <span class="ab-pill">NetExec</span>
            </div>
          </div>
          <div class="ab-tool-group">
            <span class="ab-tool-label">Code</span>
            <div class="ab-pills">
              <span class="ab-pill">C / C++</span>
              <span class="ab-pill">Nim</span>
              <span class="ab-pill">Python</span>
              <span class="ab-pill">PowerShell</span>
              <span class="ab-pill">Bash</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  </section>

  <section class="ab-section">
    <div class="ab-section-head">
      <span class="ab-kicker">// links</span>
      <h2>Find me online</h2>
    </div>
    <div class="ab-social-grid">
      <a class="ab-social" href="https://github.com/{{ site.github.username }}" target="_blank" rel="noopener">
        <span class="ab-social-ico"><i class="fab fa-github"></i></span>
        <span class="ab-social-copy"><b>GitHub</b><small>@{{ site.github.username }}</small></span>
        <i class="fas fa-arrow-up-right-from-square ab-social-go"></i>
      </a>
      <a class="ab-social" href="{{ site.social.links[0] }}" target="_blank" rel="noopener">
        <span class="ab-social-ico"><i class="fab fa-linkedin-in"></i></span>
        <span class="ab-social-copy"><b>LinkedIn</b><small>Aashwin Sharma</small></span>
        <i class="fas fa-arrow-up-right-from-square ab-social-go"></i>
      </a>
      <a class="ab-social" href="https://twitter.com/{{ site.twitter.username }}" target="_blank" rel="noopener">
        <span class="ab-social-ico"><i class="fab fa-x-twitter"></i></span>
        <span class="ab-social-copy"><b>X / Twitter</b><small>@{{ site.twitter.username }}</small></span>
        <i class="fas fa-arrow-up-right-from-square ab-social-go"></i>
      </a>
      <a class="ab-social" href="https://app.hackthebox.com/users/886877" target="_blank" rel="noopener">
        <span class="ab-social-ico"><i class="fas fa-cube"></i></span>
        <span class="ab-social-copy"><b>HackTheBox</b><small>A45hw1n</small></span>
        <i class="fas fa-arrow-up-right-from-square ab-social-go"></i>
      </a>
      <a class="ab-social" href="https://tryhackme.com/p/A45hw1n" target="_blank" rel="noopener">
        <span class="ab-social-ico"><i class="fas fa-flag"></i></span>
        <span class="ab-social-copy"><b>TryHackMe</b><small>A45hw1n</small></span>
        <i class="fas fa-arrow-up-right-from-square ab-social-go"></i>
      </a>
      <a class="ab-social" href="mailto:{{ site.social.email }}">
        <span class="ab-social-ico"><i class="fas fa-envelope"></i></span>
        <span class="ab-social-copy"><b>Email</b><small>{{ site.social.email }}</small></span>
        <i class="fas fa-arrow-up-right-from-square ab-social-go"></i>
      </a>
    </div>
  </section>

  <section class="ab-cta">
    <div>
      <h3>Want to see the chains behind the theory?</h3>
      <p>Every box I root gets written up &mdash; recon, footholds, privilege escalation and the lessons learned.</p>
    </div>
    <a class="btn-accent" href="{{ '/archives/' | relative_url }}">
      Browse writeups <i class="fas fa-arrow-right"></i>
    </a>
  </section>
</div>
