///|
fn knot(canvas : Node, button : Node) -> Unit {
  let pen = ctx(canvas)
  let points = []
  let faces = []
  let rows = 190
  let cols = 24
  let tau = 6.283185307179586
  for i in 0..<rows {
    let t = tau * i.to_double() / rows.to_double()
    let x = @math.sin(t) + 2 * @math.sin(2 * t)
    let y = @math.cos(t) - 2 * @math.cos(2 * t)
    let z = -@math.sin(3 * t)
    let dx = @math.cos(t) + 4 * @math.cos(2 * t)
    let dy = -@math.sin(t) + 4 * @math.sin(2 * t)
    let dz = -3.0 * @math.cos(3 * t)
    let d = (dx * dx + dy * dy).sqrt()
    let length = (d * d + dz * dz).sqrt()
    for j in 0..<cols {
      let angle = tau * j.to_double() / cols.to_double()
      let u = 0.61 * @math.cos(angle)
      let v = 0.61 * @math.sin(angle)
      points.push(
        (
          x - u * dy / d - v * dx * dz / (d * length),
          y + u * dx / d - v * dy * dz / (d * length),
          z + v * d / length,
        ),
      )
      let next = (i + 1) % rows * cols
      let k = (j + 1) % cols
      faces.push((i * cols + j, next + j, next + k, i * cols + k))
    }
  }
  let mut yaw = -0.24
  let mut pitch = 0.3
  let mut phase = 0.0
  fn draw() -> Unit {
    let w = number(canvas, "width")
    let h = number(canvas, "height")
    let scale = (w / 7.4).min(h / 7.45)
    let a = yaw + 0.45 * @math.sin(phase)
    let b = pitch + 0.22 * @math.sin(phase * 2)
    let pts = points.map(p => {
      let (x, y, z) = p
      let depth = z * @math.cos(a) - x * @math.sin(a)
      (
        w / 2 + scale * (x * @math.cos(a) + z * @math.sin(a)),
        h / 2 + scale * (y * @math.cos(b) - depth * @math.sin(b)),
        depth * @math.cos(b) + y * @math.sin(b),
      )
    })
    clear(pen, w, h)
    faces.sort_by((f, g) => {
      (pts[f.0].2 + pts[f.2].2).compare(pts[g.0].2 + pts[g.2].2)
    })
    set(pen, "lineWidth", (scale * 0.012).max(0.8).to_string())
    set(pen, "lineJoin", "round")
    set(pen, "strokeStyle", "#be3510")
    for (i, j, k, l) in faces {
      let p = pts[i]
      let q = pts[j]
      let r = pts[k]
      let s = pts[l]
      if (q.0 - p.0) * (s.1 - p.1) > (q.1 - p.1) * (s.0 - p.0) {
        continue
      }
      set(
        pen,
        "fillStyle",
        "hsl(15 100% " + (75.0 + (p.2 + r.2) * 6).min(96).to_string() + "%)",
      )
      action(pen, "beginPath")
      draw_to(pen, "moveTo", p.0, p.1)
      draw_to(pen, "lineTo", q.0, q.1)
      draw_to(pen, "lineTo", r.0, r.1)
      draw_to(pen, "lineTo", s.0, s.1)
      action(pen, "closePath")
      action(pen, "fill")
      action(pen, "stroke")
    }
  }
  let mut running = !reduced()
  let mut visible = false
  let mut waiting = false
  let mut last = 0.0
  fn update() -> Unit {
    set(button, "textContent", if running { "Ⅱ Pause" } else { "▷ Play" })
    if running && visible && !waiting {
      waiting = true
      frame(now => {
        waiting = false
        if running && visible && now - last >= 40 {
          phase += (now - last).min(100) * 0.00046
          last = now
          draw()
        }
        update()
      })
    }
  }
  visibility(canvas, v => {
    visible = v
    update()
  })
  resize(canvas, () => {
    let ratio = pixel_ratio().min(2)
    for key in ["Width", "Height"] {
      set(
        canvas,
        key.to_lower(),
        (number(canvas, "client" + key) * ratio).to_int().to_string(),
      )
    }
    draw()
  })
  listen(button, "click", _ => {
    running = !running
    update()
  })
  fn rotate(x : Double, y : Double) -> Unit {
    running = false
    update()
    yaw += x
    pitch += y
    draw()
  }
  listen(canvas, "pointerdown", e => capture(canvas, e))
  listen(canvas, "pointermove", e => {
    if captured(canvas, e) {
      rotate(number(e, "movementX") * 0.01, number(e, "movementY") * 0.01)
    }
  })
  listen(canvas, "keydown", e => {
    let delta = match get(e, "key") {
      "ArrowLeft" => (-0.12, 0.0)
      "ArrowRight" => (0.12, 0.0)
      "ArrowUp" => (0.0, -0.12)
      "ArrowDown" => (0.0, 0.12)
      _ => (0.0, 0.0)
    }
    if delta != (0.0, 0.0) {
      action(e, "preventDefault")
      rotate(delta.0, delta.1)
    }
  })
}
