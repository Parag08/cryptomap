(() => {
const mediaStill = matchMedia('(prefers-reduced-motion: reduce)');
let userPaused = false;
const isStill = () => mediaStill.matches || userPaused;

// ---------- Pause / Play motion control (WCAG 2.2.2) ----------
const motionBtn = document.getElementById('motion-toggle');
if (motionBtn) {
  if (mediaStill.matches) {
    motionBtn.textContent = 'Play motion';
    userPaused = true;
  }
  motionBtn.addEventListener('click', () => {
    userPaused = !userPaused;
    motionBtn.textContent = userPaused ? 'Play motion' : 'Pause motion';
  });
}

// ---------- header scroll state ----------
const mast = document.getElementById('mast');
const updateMast = () => mast?.classList.toggle('scrolled', scrollY > 18);
addEventListener('scroll', updateMast, { passive: true });
updateMast();

// ---------- interactive report tabs (WAI-ARIA + hidden=until-found + keyboard nav) ----------
const tabs = [...document.querySelectorAll('.rtab')];
const panels = [...document.querySelectorAll('.rpanel')];

function selectReportTab(tab, moveFocus) {
  const key = tab.dataset.tab;
  tabs.forEach(t => {
    const on = t === tab;
    t.setAttribute('aria-selected', on ? 'true' : 'false');
    t.tabIndex = on ? 0 : -1;
  });
  panels.forEach(p => {
    const on = p.id === 'panel-' + key;
    if (on) {
      p.removeAttribute('hidden');
      p.tabIndex = 0;
    } else {
      p.setAttribute('hidden', 'until-found');
      p.removeAttribute('tabindex');
    }
  });
  if (moveFocus) tab.focus();
  tab.scrollIntoView({ block: 'nearest', inline: 'nearest' });
}

tabs.forEach((tab, i) => {
  tab.addEventListener('click', () => selectReportTab(tab, false));
  tab.addEventListener('keydown', e => {
    let next = -1;
    if (e.key === 'ArrowRight') next = (i + 1) % tabs.length;
    else if (e.key === 'ArrowLeft') next = (i - 1 + tabs.length) % tabs.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = tabs.length - 1;
    if (next >= 0) {
      e.preventDefault();
      selectReportTab(tabs[next], true);
    }
  });
});

// Sync tab selection when browser find-in-page matches inside a hidden=until-found panel
panels.forEach(p => {
  p.addEventListener('beforematch', () => {
    const key = p.id.replace('panel-', '');
    const tab = tabs.find(t => t.dataset.tab === key);
    if (tab) selectReportTab(tab, false);
  });
});

// ---------- CLI target switcher & copy button ----------
const CLI_TARGETS = {
  domain: {
    display: 'cryptomap scan domain example.com --i-own-this \\\n  --format cbom --out cbom.cdx.json',
    copy: 'cryptomap scan domain example.com --i-own-this --format cbom --out cbom.cdx.json',
  },
  aws: {
    display: 'cryptomap scan aws \\\n  --role-arn arn:aws:iam::123456789012:role/CryptomapReadOnly --format cbom',
    copy: 'cryptomap scan aws --role-arn arn:aws:iam::123456789012:role/CryptomapReadOnly --format cbom',
  },
  repo: {
    display: 'cryptomap scan repo https://github.com/org/payments \\\n  --format cbom --fail-on high',
    copy: 'cryptomap scan repo https://github.com/org/payments --format cbom --fail-on high',
  },
};
const cliTabs = [...document.querySelectorAll('.ctab')];
const cliCode = document.getElementById('cli-code');
const copyBtn = document.getElementById('copy-cli');
function selectCliTab(btn, moveFocus) {
  const spec = CLI_TARGETS[btn.dataset.cli];
  if (!spec) return;
  cliTabs.forEach(b => {
    const on = b === btn;
    b.setAttribute('aria-selected', on ? 'true' : 'false');
    b.tabIndex = on ? 0 : -1;
  });
  if (cliCode) cliCode.textContent = spec.display;
  if (copyBtn) {
    copyBtn.dataset.copy = spec.copy;
    copyBtn.textContent = 'Copy command';
  }
  if (moveFocus) btn.focus();
}

cliTabs.forEach((btn, i) => {
  btn.addEventListener('click', () => selectCliTab(btn, false));
  btn.addEventListener('keydown', e => {
    let next = -1;
    if (e.key === 'ArrowRight') next = (i + 1) % cliTabs.length;
    else if (e.key === 'ArrowLeft') next = (i - 1 + cliTabs.length) % cliTabs.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = cliTabs.length - 1;
    if (next >= 0) {
      e.preventDefault();
      selectCliTab(cliTabs[next], true);
    }
  });
});

if (copyBtn) {
  copyBtn.addEventListener('click', async () => {
    const text = copyBtn.dataset.copy || '';
    try {
      await navigator.clipboard.writeText(text);
      copyBtn.textContent = 'Copied';
      setTimeout(() => { copyBtn.textContent = 'Copy command'; }, 1800);
    } catch (_) {
      copyBtn.textContent = 'Select & copy';
      setTimeout(() => { copyBtn.textContent = 'Copy command'; }, 1800);
    }
  });
}

// ---------- animated report counters & Before/After remediation toggle ----------
function animateNum(el, from, to, ms) {
  if (!el) return;
  if (isStill()) { el.textContent = String(to); return; }
  const start = performance.now();
  const step = now => {
    const u = Math.min(1, (now - start) / ms);
    const eased = 1 - Math.pow(1 - u, 3);
    el.textContent = String(Math.round(from + (to - from) * eased));
    if (u < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

const reportShell = document.getElementById('report-shell');
const simToggle = document.getElementById('sim-toggle');
const scoreVal = document.getElementById('score-val');
const scoreNote = document.getElementById('score-note');
const mAssets = document.getElementById('m-assets');
const mCrit = document.getElementById('m-crit');
const mCritHint = document.getElementById('m-crit-hint');
const mWins = document.getElementById('m-wins');
const mWinsHint = document.getElementById('m-wins-hint');
const legV = document.getElementById('leg-v');
const legW = document.getElementById('leg-w');
const legH = document.getElementById('leg-h');
const legS = document.getElementById('leg-s');

let simulated = false;
let reportAnimated = false;
let focusAsset = -1;

document.querySelectorAll('.ftable tbody tr[data-asset]').forEach(row => {
  const n = Number(row.dataset.asset);
  row.addEventListener('pointerenter', () => { focusAsset = n; });
  row.addEventListener('pointerleave', () => { focusAsset = -1; });
});

if (simToggle && reportShell) {
  simToggle.addEventListener('click', () => {
    simulated = !simulated;
    simToggle.setAttribute('aria-pressed', simulated ? 'true' : 'false');
    simToggle.textContent = simulated ? 'Showing Wave 1 fixed' : 'Simulate Wave 1 fix';
    reportShell.classList.toggle('remediated', simulated);
    animateNum(scoreVal, simulated ? 42 : 84, simulated ? 84 : 42, 650);
    animateNum(mCrit, simulated ? 19 : 3, simulated ? 3 : 19, 550);
    animateNum(mWins, simulated ? 6 : 0, simulated ? 0 : 6, 450);
    if (scoreNote) {
      scoreNote.innerHTML = simulated
        ? 'Wave 1 hybrid TLS &amp; KMS rotation applied: <strong>+42 pts</strong>'
        : 'Achievable with current standards: <strong>84 / 100</strong>';
    }
    if (mCritHint) mCritHint.textContent = simulated ? 'Blocked on vendor HSMs' : 'Harvest-now exposed';
    if (mWinsHint) mWinsHint.textContent = simulated ? 'All quick wins applied' : 'Config-only upgrades';
    if (legV) legV.textContent = simulated ? 'Vulnerable 12%' : 'Vulnerable 58%';
    if (legW) legW.textContent = simulated ? 'Weakened 4%' : 'Weakened 12%';
    if (legH) legH.textContent = simulated ? 'Hybrid 56%' : 'Hybrid 14%';
    if (legS) legS.textContent = simulated ? 'Safe 28%' : 'Safe 16%';
  });
}

// ---------- section tracking & four-step sequence ----------
const pages = [...document.querySelectorAll('.pg')];
const dots = [...document.querySelectorAll('.dots a')];
const seq = document.querySelector('.seq');
const steps = seq ? [...seq.querySelectorAll('.step')] : [];

function stepTo(k) {
  if (!seq) return;
  seq.style.setProperty('--k', k);
  steps.forEach((e, i) => e.classList.toggle('lit', i < k));
}

let page = 0;
let tChange = -1e9;
let sweep = -99;

function setPage(p) {
  if (p === page) return;
  page = p;
  tChange = performance.now();
  pages.forEach((e, i) => e.classList.toggle('on', i === p));
  dots.forEach((e, i) => e.classList.toggle('on', i === p));
  if (p === 2 && !reportAnimated) {
    reportAnimated = true;
    animateNum(scoreVal, 0, simulated ? 84 : 42, 800);
    animateNum(mAssets, 0, 284, 750);
    animateNum(mCrit, 0, simulated ? 3 : 19, 650);
    animateNum(mWins, 0, simulated ? 0 : 6, 550);
  }
}

dots[0]?.classList.add('on');
stepTo(isStill() ? 4 : 0);

function detectPage() {
  const mid = scrollY + innerHeight * 0.45;
  let active = 0;
  for (let i = 0; i < pages.length; i++) {
    if (pages[i].offsetTop <= mid) active = i;
  }
  setPage(active);
}
addEventListener('scroll', detectPage, { passive: true });
addEventListener('resize', detectPage, { passive: true });
detectPage();

// ---------- 3D cryptographic risk terrain ----------
const A = [
  { id: 'payments.northwind.example:443', found: 'X25519 key exchange', st: 'vulnerable', ex: 1, yrs: 25, risk: 91 },
  { id: 'vpn.northwind.example:443', found: 'ECDHE P-256, TLS 1.2', st: 'vulnerable', ex: 0.93, yrs: 15, risk: 84 },
  { id: 'kms/alias/ledger-signing', found: 'RSA-2048 signing key', st: 'vulnerable', ex: 0.35, yrs: 20, risk: 72 },
  { id: 'core-ledger/crypto/sign.go:88', found: 'rsa.SignPKCS1v15', st: 'vulnerable', ex: 0.22, yrs: 21, risk: 66 },
  { id: 'bastion.northwind.example:22', found: 'curve25519-sha256 only', st: 'vulnerable', ex: 0.88, yrs: 5, risk: 63 },
  { id: '*.northwind.example', found: 'ECDSA P-256 certificate', st: 'vulnerable', ex: 1, yrs: 1, risk: 48 },
  { id: 's3://nw-archive-2019', found: 'SSE-S3, AES-256', st: 'safe', ex: 0.3, yrs: 25, risk: 14 },
  { id: 'api.northwind.example:443', found: 'X25519MLKEM768 key exchange', st: 'hybrid', ex: 0.72, yrs: 10, risk: 16 },
  { id: 'mobile-app/net/pin.kt:41', found: 'AES-128-GCM', st: 'weakened', ex: 0.6, yrs: 8, risk: 38 },
  { id: 'mail.northwind.example:25', found: 'STARTTLS, ECDHE P-256', st: 'vulnerable', ex: 0.9, yrs: 8, risk: 58 },
  { id: 'hsm-gw.vendor.example', found: 'Proprietary TLS stack', st: 'unknown', ex: 0.5, yrs: 12, risk: 44 },
  { id: 'rds/core-ledger', found: 'TLS 1.2, RSA key transport', st: 'vulnerable', ex: 0.12, yrs: 17, risk: 55 },
];
const NAME = { vulnerable: 'Vulnerable', weakened: 'Weakened', safe: 'Safe', hybrid: 'Hybrid', unknown: 'Unknown' };
const css = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();

const canvas = document.getElementById('relief');
let renderer;
try {
  renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true });
} catch (_) {
  pages.forEach(e => e.classList.add('on'));
  stepTo(4);
  return;
}

const CELL = 0.2, CUBE = 0.17, NX = 132, NZ = 96, W = NX * CELL, D = NZ * CELL, HS = 0.034, SX = 9, SZ = 6.4;
const px = a => (a.ex - 0.5) * SX;
const pz = a => (0.5 - a.yrs / 26) * SZ;
let seed = 7;
const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
const HILLS = [];
for (let i = 0; i < 70; i++) {
  const x = (rnd() - 0.5) * W * 0.95, z = (rnd() - 0.5) * D * 0.95;
  if (Math.abs(x) < SX * 0.62 && Math.abs(z) < SZ * 0.62) continue;
  HILLS.push([x, z, 14 + rnd() * 42, 1.5 + rnd() * 4]);
}
const hAsset = (x, z) => {
  let h = 0, s = 0;
  for (const a of A) {
    const d2 = (x - px(a)) ** 2 + (z - pz(a)) ** 2;
    h = Math.max(h, a.risk * Math.exp(-d2 / 1.5));
    s += a.risk * 0.22 * Math.exp(-d2 / 5);
  }
  return [h, s];
};
const hHill = (x, z) => {
  let s = 0;
  for (const [hx, hz, r, w] of HILLS) {
    const d2 = (x - hx) ** 2 + (z - hz) ** 2;
    s += r * Math.exp(-d2 / w);
  }
  return s;
};

renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
renderer.setClearColor(0, 0);
const scene = new THREE.Scene();
const cam = new THREE.PerspectiveCamera(32, 1, 0.1, 200);
scene.add(new THREE.AmbientLight(0xffffff, 1.05));
const sun = new THREE.DirectionalLight(0xffffff, 1.35);
sun.position.set(-6, 10, 5);
scene.add(sun);

const N = NX * NZ;
const box = new THREE.BoxGeometry(CUBE, 1, CUBE);
box.translate(0, 0.5, 0);
const mesh = new THREE.InstancedMesh(box, new THREE.MeshLambertMaterial(), N);
scene.add(mesh);

const F = () => new Float32Array(N);
const X = F(), Z = F(), HA = F(), HF = F(), E = F(), rip = F(), lift = F(), hNow = F(), cr = F(), cg = F(), cb = F(), ownK = F();
const own = new Int16Array(N).fill(-1), mark = new Int8Array(N).fill(-1), seen = new Int8Array(N);

const deep = new THREE.Color(css('--deep'));
const lo = new THREE.Color('#eceef2');
const hi = new THREE.Color('#c2c9d6');
const hot = new THREE.Color(css('--vulnerable'));
const glow = new THREE.Color(css('--accent'));
const ST = Object.keys(NAME);
const SC = ST.map(s => new THREE.Color(css('--' + s)));
const SAFE = SC[2];

const q = r => Math.max(0.03, Math.round((r * HS) / CUBE) * CUBE);
for (let j = 0, i = 0; j < NZ; j++) {
  for (let k = 0; k < NX; k++, i++) {
    const x = (k - NX / 2 + 0.5) * CELL;
    const z = (j - NZ / 2 + 0.5) * CELL;
    const [h, s] = hAsset(x, z);
    X[i] = x;
    Z[i] = z;
    HA[i] = q(Math.max(h, 36 * (1 - Math.exp(-s / 30))));
    HF[i] = q(Math.max(h, 36 * (1 - Math.exp(-(s + hHill(x, z)) / 30))));
    E[i] = Math.min(1, Math.max(0, (Math.hypot(x / (W / 2), z / (D / 2)) - 0.5) / 0.5));
    rip[i] = Math.hypot(x - 2.5, z) * 70 + rnd() * 220;
  }
}

const idx = (x, z) => Math.round(z / CELL + NZ / 2 - 0.5) * NX + Math.round(x / CELL + NX / 2 - 0.5);
A.forEach((a, n) => {
  const c = idx(px(a), pz(a));
  for (let dj = -1; dj <= 1; dj++) {
    for (let dk = -1; dk <= 1; dk++) {
      const p = c + dj * NX + dk;
      own[p] = n;
      ownK[p] = (dj || dk) ? 0.45 : 1;
    }
  }
});

HILLS.forEach(([x, z, r]) => {
  if (r < 26 || Math.abs(x) > W / 2 - 0.6 || Math.abs(z) > D / 2 - 0.6 || x * Math.cos(-0.6) - z * Math.sin(-0.6) < -2) return;
  const c = idx(x, z);
  const s = rnd() < 0.7 ? 0 : 1 + Math.floor(rnd() * 4);
  for (let dj = -1; dj <= 0; dj++) {
    for (let dk = -1; dk <= 0; dk++) {
      mark[c + dj * NX + dk] = s;
    }
  }
});

const AZ = [-0.48, -0.16, -0.62, -0.45, -0.82, -0.36];
const RAD = [17.2, 15.6, 19.5, 16.8, 20.5, 18.0];

// ---------- pointer raycast ----------
const ray = new THREE.Raycaster();
const m = new THREE.Vector2();
let over = false, cx = 0, cz = 0, mx = 0;
const tip = document.getElementById('tip');
const hCur = (x, z) => {
  if (Math.abs(x) >= W / 2 - CELL || Math.abs(z) >= D / 2 - CELL) return 0;
  return hNow[idx(x, z)];
};

addEventListener('pointermove', e => {
  mx = e.clientX / innerWidth - 0.5;
  m.set((e.clientX / innerWidth) * 2 - 1, -(e.clientY / innerHeight) * 2 + 1);
  ray.setFromCamera(m, cam);
  over = false;
  const o = ray.ray.origin, d = ray.ray.direction;
  if (d.y < 0) {
    const tEnd = o.y / -d.y;
    for (let s = Math.max(0, (o.y - 3.6) / -d.y); s <= tEnd + 0.1; s += 0.1) {
      const x = o.x + d.x * s, z = o.z + d.z * s;
      if (o.y + d.y * s <= hCur(x, z)) {
        cx = x;
        cz = z;
        over = Math.abs(x) < W / 2 && Math.abs(z) < D / 2;
        break;
      }
    }
  }
  over = over && !e.target.closest('a,button,pre,h1,h2,p,.card,.report-shell,.phase-panel,.cta-panel,.trust-item,.mast');
  let best = -1, bd = 0.75;
  if (over && page !== 4) {
    A.forEach((a, n) => {
      const dd = Math.hypot(cx - px(a), cz - pz(a));
      if (dd < bd) { bd = dd; best = n; }
    });
  }
  if (best >= 0 && tip) {
    const a = A[best];
    tip.innerHTML = `<b>${a.id}</b><i class="st-${a.st}"></i>${NAME[a.st]} · Risk ${a.risk} — ${a.found}`;
    tip.style.display = 'block';
    tip.style.left = Math.min(e.clientX + 16, innerWidth - 310) + 'px';
    tip.style.top = (e.clientY + 16) + 'px';
  } else if (tip) {
    tip.style.display = 'none';
  }
}, { passive: true });

document.addEventListener('pointerleave', () => {
  over = false;
  if (tip) tip.style.display = 'none';
});

// ---------- animation loop ----------
const M = new THREE.Matrix4();
const col = new THREE.Color();
let azNow = AZ[0], rNow = RAD[0], t0 = null, tPrev = 0, sweepPrev = -99;

function camera() {
  const w = canvas.clientWidth, h = canvas.clientHeight, pr = renderer.getPixelRatio();
  if (canvas.width !== Math.round(w * pr) || canvas.height !== Math.round(h * pr)) {
    renderer.setSize(w, h, false);
  }
  const narrow = w / h < 1.1;
  cam.aspect = w / h;
  cam.fov = narrow ? 46 : 32;
  cam.updateProjectionMatrix();
  const Rr = rNow * (narrow ? 1.37 : 1);
  cam.position.set(Math.sin(azNow) * Rr, Rr * 0.5, Math.cos(azNow) * Rr);
  cam.lookAt(0, 0, 0);
  if (narrow) cam.setViewOffset(w, h, 0, -h * 0.34, w, h);
  else cam.setViewOffset(w, h, -w * 0.21, -h * 0.04, w, h);

  let op = 0.92;
  if (page === 1) op = narrow ? 0.28 : 0.52;
  else if (page === 2) op = narrow ? 0.2 : (simulated || focusAsset >= 0 ? 0.54 : 0.36);
  else if (page === 3 || page === 4) op = narrow ? 0.22 : 0.42;
  else if (page === 5) op = narrow ? 0.28 : 0.58;
  canvas.style.opacity = op;
}

function loop(t) {
  requestAnimationFrame(loop);
  if (document.hidden) return;
  t0 ??= t;
  const paused = isStill();
  if (!paused) {
    stepTo(page === 1 ? Math.min(4, 1 + Math.floor((t - tChange - 400) / 1350)) : (page > 1 ? 4 : 0));
  } else if (page >= 1) {
    stepTo(4);
  }
  const dt = Math.min(t - (tPrev || t), 100);
  tPrev = t;
  const ease = r => (paused ? 1 : 1 - Math.exp(-dt * r));
  const sinceLoad = t - t0;
  const since = t - tChange;
  const k = ease(0.006), kc = ease(0.008), kcam = ease(0.003), kup = ease(0.015), kdn = ease(0.0045);

  azNow += (AZ[page] + (paused ? 0 : mx * 0.16) - azNow) * kcam;
  rNow += (RAD[page] - rNow) * kcam;

  sweepPrev = sweep;
  if (page === 1 && !paused) {
    const ph = (since % 6000) / 4200;
    sweep = -9 + ph * 20;
    if (sweep < sweepPrev) {
      seen.fill(0);
      sweepPrev = sweep;
    }
  } else {
    sweep = 99;
  }

  for (let i = 0; i < N; i++) {
    const wait = page === 0 && tChange < 0 ? rip[i] : rip[i] * 0.55;
    const started = paused || (tChange < 0 ? sinceLoad : since) > wait;
    const p = started ? page : -1;
    let want = 0;
    if (over) {
      const d2 = (X[i] - cx) ** 2 + (Z[i] - cz) ** 2;
      if (d2 < 9) want = Math.exp(-d2 / 1.1);
    } else if (focusAsset >= 0 && page === 2) {
      const fa = A[focusAsset];
      const d2 = (X[i] - px(fa)) ** 2 + (Z[i] - pz(fa)) ** 2;
      if (d2 < 9) want = Math.exp(-d2 / 0.9) * 1.15;
    }
    lift[i] += (want - lift[i]) * (want > lift[i] ? kup : kdn);

    if (p >= 0) {
      const fixed = p === 4 || (p === 2 && simulated);
      let T = (p === 1 || p === 3) ? HA[i] : HF[i];
      if (fixed) T = Math.max(0.03, Math.round((T * 0.34) / CUBE) * CUBE);
      let band = 0;
      if (p === 1 && !paused) {
        if (X[i] < sweep) {
          if (!seen[i] || X[i] > sweep - 0.5) band = 1;
          seen[i] = 1;
        } else {
          T = 0.03;
        }
      }
      hNow[i] += (T - hNow[i]) * (band ? kup : k);
      const r = hNow[i] / HS;
      col.copy(lo).lerp(hi, Math.min(1, r / 72));
      const hidden = p === 1 && !paused && !seen[i];
      if (!fixed && r > 60) col.lerp(hot, Math.min(1, (r - 60) / 60));
      if (own[i] >= 0) col.lerp(fixed ? SAFE : SC[ST.indexOf(A[own[i]].st)], ownK[i]);
      else if (mark[i] >= 0 && (p === 3 || p === 4)) col.lerp(fixed ? SAFE : SC[mark[i]], 0.85);
      if (hidden) col.copy(lo);
      if (band) { cr[i] = glow.r; cg[i] = glow.g; cb[i] = glow.b; }
      col.lerp(glow, lift[i] * 0.6).lerp(deep, E[i] * E[i] * (3 - 2 * E[i]));
      cr[i] += (col.r - cr[i]) * kc;
      cg[i] += (col.g - cg[i]) * kc;
      cb[i] += (col.b - cb[i]) * kc;
    }
    M.makeScale(1, Math.max(hNow[i] + lift[i] * 0.9, 0.02), 1);
    M.setPosition(X[i], 0, Z[i]);
    mesh.setMatrixAt(i, M);
    mesh.setColorAt(i, col.setRGB(cr[i], cg[i], cb[i]));
  }
  mesh.instanceMatrix.needsUpdate = true;
  mesh.instanceColor.needsUpdate = true;
  camera();
  renderer.render(scene, cam);
}

for (let i = 0; i < N; i++) {
  cr[i] = deep.r;
  cg[i] = deep.g;
  cb[i] = deep.b;
}
requestAnimationFrame(loop);
})();
