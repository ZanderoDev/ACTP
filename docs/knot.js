// Orthographic projection of a tubular trefoil, drawn back to front.
(() => {
  const canvas = document.querySelector('#knot');
  const ctx = canvas.getContext('2d');
  const button = document.querySelector('#motion');
  const { sin, cos, PI } = Math;
  const rows = 190, cols = 24;
  const points = [], faces = [];
  for (let i = 0; i < rows; i++) {
    const t = 2 * PI * i / rows;
    const x = sin(t) + 2*sin(2*t), y = cos(t) - 2*cos(2*t), z = -sin(3*t);
    const dx = cos(t) + 4*cos(2*t), dy = -sin(t) + 4*sin(2*t), dz = -3*cos(3*t);
    const d = Math.hypot(dx, dy), length = Math.hypot(d, dz);
    // Two perpendicular unit vectors normal to the curve's tangent.
    for (let j = 0; j < cols; j++) {
      const angle = 2 * PI * j / cols;
      const u = .61*cos(angle), v = .61*sin(angle);
      points.push([x-u*dy/d-v*dx*dz/(d*length), y+u*dx/d-v*dy*dz/(d*length), z+v*d/length]);
      const next = (i+1)%rows * cols, k = (j+1)%cols;
      faces.push([i*cols+j, next+j, next+k, i*cols+k]);
    }
  }
  let yaw = -.24, pitch = .3, phase = 0;
  function draw() {
    const w = canvas.width, h = canvas.height;
    const scale = Math.min(w/7.4,h/7.45);
    const a = yaw + .45*sin(phase), b = pitch + .22*sin(phase*2);
    const projected = points.map(([x,y,z]) => {
      const depth = z*cos(a)-x*sin(a);
      return [w/2+scale*(x*cos(a)+z*sin(a)), h/2+scale*(y*cos(b)-depth*sin(b)), depth*cos(b)+y*sin(b)];
    });
    ctx.clearRect(0,0,w,h);
    for (const f of faces) f[4] = projected[f[0]][2]+projected[f[2]][2];
    faces.sort((l,r) => l[4]-r[4]);
    ctx.lineWidth = Math.max(.8,scale*.012);
    ctx.lineJoin = 'round';
    ctx.strokeStyle = '#be3510';
    for (const [i,j,k,l,depth] of faces) {
      const p = projected[i], q = projected[j], r = projected[k], s = projected[l];
      if ((q[0]-p[0])*(s[1]-p[1]) > (q[1]-p[1])*(s[0]-p[0])) continue;
      ctx.fillStyle = 'hsl(15 100% '+Math.min(96,75+depth*6)+'%)';
      ctx.beginPath();
      ctx.moveTo(p[0],p[1]);
      ctx.lineTo(q[0],q[1]);
      ctx.lineTo(r[0],r[1]);
      ctx.lineTo(s[0],s[1]);
      ctx.closePath();
      ctx.fill();
      ctx.stroke();
    }
  }
  let running = !matchMedia('(prefers-reduced-motion: reduce)').matches;
  let visible = false, frame, last;
  function tick(now) {
    if (now-last >= 40) {
      phase += Math.min(100,now-last)*.00046;
      last = now;
      draw();
    }
    frame = requestAnimationFrame(tick);
  }
  function update() {
    button.textContent = running ? 'Ⅱ Pause' : '▷ Play';
    cancelAnimationFrame(frame);
    last = performance.now();
    if (running && visible) frame = requestAnimationFrame(tick);
  }
  new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    update();
  }).observe(canvas);
  new ResizeObserver(() => {
    const ratio = Math.min(devicePixelRatio,2);
    canvas.width = Math.round(canvas.clientWidth*ratio);
    canvas.height = Math.round(canvas.clientHeight*ratio);
    draw();
  }).observe(canvas);
  button.onclick = () => { running = !running; update(); };
  function rotate(dx,dy) {
    running = false;
    update();
    yaw += dx;
    pitch += dy;
    draw();
  }
  canvas.onpointerdown = e => canvas.setPointerCapture(e.pointerId);
  canvas.onpointermove = e => {
    if (canvas.hasPointerCapture(e.pointerId)) rotate(e.movementX*.01,e.movementY*.01);
  };
  canvas.onkeydown = e => {
    const delta = {ArrowLeft:[-.12,0],ArrowRight:[.12,0],ArrowUp:[0,-.12],ArrowDown:[0,.12]}[e.key];
    if (delta) { e.preventDefault(); rotate(...delta); }
  };
})();
