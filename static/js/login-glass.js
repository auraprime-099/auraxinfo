(() => {
  'use strict';
  const password = document.getElementById('passwordInput');
  const toggle = document.getElementById('togglePasswordBtn');
  toggle.addEventListener('click', () => {
    const reveal = password.type === 'password';
    password.type = reveal ? 'text' : 'password';
    document.getElementById('eyeIcon').style.display = reveal ? 'none' : 'block';
    document.getElementById('eyeOffIcon').style.display = reveal ? 'block' : 'none';
    toggle.title = reveal ? 'Hide password' : 'Show password';
    toggle.setAttribute('aria-label', toggle.title);
  });

  const video = document.querySelector('.bg-video');
  const motion = document.querySelector('.motion');
  const reduced = matchMedia('(prefers-reduced-motion: reduce)');
  const solid = matchMedia('(prefers-reduced-transparency: reduce), (prefers-contrast: more), (forced-colors: active)');
  function updateMotion() {
    motion.hidden = video.readyState < 2 || !!video.error;
    motion.setAttribute('aria-label', video.paused ? 'Play background video' : 'Pause background video');
    motion.querySelector('path').setAttribute('d', video.paused ? 'M6 4v16l13-8Z' : 'M8 5v14M16 5v14');
  }
  function respectMotion() {
    if (reduced.matches || solid.matches) {
      video.autoplay = false;
      video.pause();
    }
    updateMotion();
  }
  ['play','pause','loadeddata','error'].forEach(event => video.addEventListener(event, updateMotion));
  motion.onclick = () => video.paused ? video.play().catch(updateMotion) : video.pause();
  respectMotion();
  reduced.addEventListener('change', respectMotion);
  solid.addEventListener('change', respectMotion);

  // Generate only the lens geometry, never draw the remote video to canvas.
  const card = document.querySelector('.login-card');
  const map = document.getElementById('lens-map');
  const root = document.documentElement.classList;
  if (!window.ResizeObserver || !window.SVGFEDisplacementMapElement ||
      !window.SVGFEImageElement || !CSS.supports('filter','url(#login-lens)')) return;
  let lastSize = '', frame = 0;
  function drawMap(w,h,radius) {
    const canvas = document.createElement('canvas');
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext('2d');
    const image = ctx.createImageData(w,h);
    const pixels = image.data;
    const rim = Math.min(36, radius);
    // Signed distance and outward normal of a rounded rectangle. Sample
    // inward at the bevel, reverse slightly at the shoulder, then flatten.
    for (let y=0; y<h; y++) {
      const v = y + .5 - h/2, dy = Math.abs(v) - h/2 + radius;
      for (let x=0; x<w; x++) {
        const u = x + .5 - w/2, dx = Math.abs(u) - w/2 + radius;
        const ax = Math.max(dx,0), ay = Math.max(dy,0);
        const len = Math.sqrt(ax*ax + ay*ay);
        const depth = radius - len - Math.min(Math.max(dx,dy),0);
        if (depth <= 0 || depth >= rim) continue;
        const nx = Math.sign(u) * (len ? ax/len : +(dx>dy));
        const ny = Math.sign(v) * (len ? ay/len : +(dy>=dx));
        const t = Math.min(1,depth/rim);
        const bend = rim * (.72 - 2.5*t) * (1-t)**2;
        const i = 4*(y*w+x);
        pixels[i] = 127.5 - nx*bend*255/56;
        pixels[i+1] = 127.5 - ny*bend*255/56;
        pixels[i+3] = 255*Math.min(1, depth, rim-depth);
      }
    }
    ctx.putImageData(image,0,0);
    return canvas.toDataURL();
  }
  function syncLens() {
    frame = 0;
    if (solid.matches) { root.remove('refracting'); return; }
    const rect = card.getBoundingClientRect();
    const w = Math.round(rect.width), h = Math.round(rect.height);
    const radius = parseFloat(getComputedStyle(card).borderTopLeftRadius);
    if (!w || !h || w*h>1200000 || !radius) { root.remove('refracting'); return; }
    map.setAttribute('x',Math.round(rect.left));
    map.setAttribute('y',Math.round(rect.top));
    const size = [w,h,radius].join('/');
    if (lastSize === size) { root.add('refracting'); return; }
    try {
      const src = drawMap(w,h,radius);
      map.setAttribute('width',w);
      map.setAttribute('height',h);
      map.setAttribute('href',src);
      lastSize = size;
      root.add('refracting');
    } catch { root.remove('refracting'); }
  }
  function schedule() {
    if (!frame) frame = requestAnimationFrame(syncLens);
  }
  map.addEventListener('error', () => { lastSize=''; root.remove('refracting'); });
  const observer = new ResizeObserver(schedule);
  observer.observe(card);
  observer.observe(card.parentElement);
  window.addEventListener('resize',schedule);
  window.addEventListener('scroll',schedule,{passive:true});
  solid.addEventListener('change',schedule);
  schedule();
})();
