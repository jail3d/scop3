/* pelud1n — plasma·mosh background, vendored for Scop3 (offline, local).
   Renders into <canvas id="plbg">. Interactive: plasma heat blooms + datamosh slices follow the
   pointer (idle >1.4s -> a virtual cursor keeps it alive). Pauses the rAF when the tab is hidden
   and skips entirely under prefers-reduced-motion. Exposes window.PLBG (render/resize/start/stop). */
(function () {
  const cv = document.getElementById('plbg');
  if (!cv) return;
  if (window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  const x = cv.getContext('2d');
  const P = 12000;
  const BONE = '#ECE7DB', BONE2 = '#B7B1A1', BLACK = '#0A0A0B', BLOOD = '#B5202C', BLOODH = '#D8333F', TOX = '#7E8A55';
  const B = [[0, 8, 2, 10], [12, 4, 14, 6], [3, 11, 1, 9], [15, 7, 13, 5]].map(r => r.map(v => (v + 0.5) / 16));
  let W, H, DPR = Math.min(window.devicePixelRatio || 1, 2), cell, cols, rows, off, ox;
  const ptr = { x: 0, y: 0, px: 0, py: 0, speed: 0, last: -1e9 };

  function resize(w, h) {
    W = w || innerWidth; H = h || innerHeight;
    cv.width = W * DPR; cv.height = H * DPR; cv.style.width = W + 'px'; cv.style.height = H + 'px';
    x.setTransform(DPR, 0, 0, DPR, 0, 0);
    cell = Math.max(5, Math.round(W / 280)); cols = Math.ceil(W / cell); rows = Math.ceil(H / cell);
    off = document.createElement('canvas'); off.width = W; off.height = H; ox = off.getContext('2d');
    if (ptr.last < -1e8) { ptr.x = W / 2; ptr.y = H / 2; }
  }
  addEventListener('pointermove', e => {
    ptr.px = ptr.x; ptr.py = ptr.y; ptr.x = e.clientX; ptr.y = e.clientY; ptr.last = performance.now();
  }, { passive: true });

  function cursor(ts) {
    const idle = ts - ptr.last > 1400;
    let cx, cy;
    if (idle) { cx = W * (0.5 + 0.34 * Math.sin(ts / 3700)); cy = H * (0.5 + 0.30 * Math.sin(ts / 2900 + 1)); }
    else { cx = ptr.x; cy = ptr.y; }
    const spdRaw = idle ? (28 + 18 * Math.abs(Math.cos(ts / 1500))) : Math.hypot(ptr.x - ptr.px, ptr.y - ptr.py);
    ptr.speed += (Math.min(spdRaw, 60) - ptr.speed) * 0.25;
    ptr.px = cx; ptr.py = cy;
    return { cx, cy, idle };
  }

  function render(ts) {
    const tau = 2 * Math.PI * ((ts % P) / P);
    const { cx, cy } = cursor(ts);
    const ccx = cx / cell, ccy = cy / cell, R = Math.max(cols, rows) * 0.16, R2 = R * R;
    // 1) plasma -> off
    ox.fillStyle = BLACK; ox.fillRect(0, 0, W, H);
    const fx = 0.13, fy = 0.15;
    for (let j = 0; j < rows; j++) {
      for (let i = 0; i < cols; i++) {
        const dx = i - cols / 2, dy = j - rows / 2, d = Math.sqrt(dx * dx + dy * dy);
        let v = Math.sin(i * fx + tau) + Math.sin(j * fy - tau) + Math.sin((i + j) * 0.08 + 2 * tau) + Math.sin(d * 0.16 - 2 * tau) + Math.sin((i * 0.06 - j * 0.05) + 3 * tau);
        v = (v + 5) / 10;
        const hx = i - ccx, hy = j - ccy, hd = hx * hx + hy * hy;
        const heat = Math.exp(-hd / R2) * 0.34;
        v += heat;
        const th = B[j & 3][i & 3];
        let col = BLACK;
        if (v > 0.90) { col = (v + th * 0.3 > 1.06) ? BLOODH : BLOOD; }
        else if (v > 0.74) { col = (v - 0.74) * 3.8 > th ? BLOOD : BLACK; }
        else if (v > 0.52) { col = (v - 0.52) * 2.6 > th ? (th > 0.80 ? TOX : BONE2) : BLACK; }
        if (col !== BLACK) { ox.fillStyle = col; ox.fillRect(i * cell, j * cell, cell, cell); }
      }
    }
    // 2) datamosh blit: slices displaced; intensity rises near cursor row & with speed
    x.fillStyle = BLACK; x.fillRect(0, 0, W, H);
    const slice = Math.max(6, Math.round(H / 120));
    const spd = ptr.speed, moshAmp = Math.min(1, spd / 34);
    for (let y = 0; y < H; y += slice) {
      const near = Math.exp(-Math.pow((y + slice / 2 - cy) / (H * 0.14), 2));
      const g = (0.5 + 0.5 * Math.sin(y * 0.05 + ts * 0.004));
      let dx = Math.round(Math.sin(y * 0.06 + ts * 0.003) * 2 + near * moshAmp * 90 * (g - 0.5) * 2);
      const split = near > 0.35 && (moshAmp > 0.12);
      if (split) {
        x.globalCompositeOperation = 'lighter';
        x.globalAlpha = 0.5 * near; x.drawImage(off, 0, y, W, slice, dx - 10 * moshAmp - 6, y, W, slice);
        x.globalAlpha = 0.4 * near; x.drawImage(off, 0, y, W, slice, dx + 10 * moshAmp + 6, y, W, slice);
        x.globalCompositeOperation = 'source-over'; x.globalAlpha = 1;
      }
      x.drawImage(off, 0, y, W, slice, dx, y, W, slice);
      if (near > 0.6 && ((y * 13 + ((ts * 0.05) | 0)) % 97) < 6 * moshAmp) { x.globalAlpha = 0.55; x.drawImage(off, 0, y, W, 2, dx, y, W, slice * 3); x.globalAlpha = 1; }
    }
    if (moshAmp > 0.1) { x.fillStyle = 'rgba(181,32,44,' + (0.10 * moshAmp).toFixed(3) + ')'; x.fillRect(0, cy - slice * 2, W, slice * 4); }
    // subtle cursor reticle
    x.strokeStyle = 'rgba(216,51,63,0.5)'; x.lineWidth = 1;
    x.beginPath(); x.moveTo(cx - 12, cy); x.lineTo(cx - 4, cy); x.moveTo(cx + 4, cy); x.lineTo(cx + 12, cy);
    x.moveTo(cx, cy - 12); x.lineTo(cx, cy - 4); x.moveTo(cx, cy + 4); x.lineTo(cx, cy + 12); x.stroke();
    // scanlines + vignette
    x.fillStyle = 'rgba(0,0,0,0.16)'; for (let yy = 0; yy < H; yy += 3) x.fillRect(0, yy, W, 1);
    const vg = x.createRadialGradient(cx, cy, Math.min(W, H) * 0.14, W / 2, H / 2, Math.max(W, H) * 0.66);
    vg.addColorStop(0, 'rgba(5,5,6,0)'); vg.addColorStop(1, 'rgba(5,5,6,0.6)'); x.fillStyle = vg; x.fillRect(0, 0, W, H);
  }

  resize(); addEventListener('resize', () => resize());

  let raf = null;
  function loop(ts) { render(ts); raf = requestAnimationFrame(loop); }
  function start() { if (raf == null) raf = requestAnimationFrame(loop); }
  function stop() { if (raf != null) { cancelAnimationFrame(raf); raf = null; } }
  document.addEventListener('visibilitychange', () => { if (document.hidden) stop(); else start(); });

  window.PLBG = {
    render, resize, start, stop, period: P,
    get w() { return W; }, get h() { return H; },
    setCursor(px, py) { ptr.x = px; ptr.y = py; ptr.last = performance.now(); },
  };
  start();
})();
