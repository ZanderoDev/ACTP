///|
fn main {
  each("#menu-toggle", btn => {
    each("#nav-links", nav => {
      fn expand(opened : Bool) -> Unit {
        set_attr(btn, "aria-expanded", opened.to_string())
        toggle(nav, "open", opened)
      }
      listen(btn, "click", _ => expand(attr(btn, "aria-expanded") != "true"))
      each("#nav-links a", a => listen(a, "click", _ => expand(false)))
    })
  })
  let tabs = []
  each("[role=tab]", n => tabs.push(n))
  fn activate(i : Int32) -> Unit {
    for j, t in tabs {
      set_attr(t, "aria-selected", (i == j).to_string())
      set_attr(t, "tabindex", if i == j { "0" } else { "-1" })
      each("#" + attr(t, "aria-controls"), n => hide(n, i != j))
    }
  }
  for idx, tab in tabs {
    listen(tab, "click", _ => activate(idx))
    listen(tab, "keydown", e => {
      let offset = match get(e, "key") {
        "ArrowRight" => 1
        "ArrowLeft" => -1
        _ => 0
      }
      if offset != 0 {
        action(e, "preventDefault")
        let next = (idx + tabs.length() + offset) % tabs.length()
        activate(next)
        action(tabs[next], "focus")
      }
    })
  }
  each("#sec-filter", input => {
    listen(input, "input", _ => {
      let q = get(input, "value").trim().to_owned().to_lower()
      each("#sec-tbody tr", row => {
        hide(row, !get(row, "textContent").to_lower().contains(q))
      })
    })
  })
  each(".copy-btn", btn => {
    let label = get(btn, "textContent")
    let mut seq = 0
    listen(btn, "click", _ => {
      each("#" + attr(btn, "data-copy-target"), el => {
        seq += 1
        let current = seq
        copy(get(el, "textContent"), ok => {
          if !ok {
            select_node(el)
          }
          set(btn, "textContent", if ok { "Copied" } else { "Selected" })
          each("#copy-status", n => {
            set(
              n,
              "textContent",
              if ok {
                "Copied to clipboard."
              } else {
                "Text selected. Use your device’s copy command."
              },
            )
          })
          later(1800, () => if seq == current { set(btn, "textContent", label) })
        })
      })
    })
  })
  each("#knot", canvas => each("#motion", button => knot(canvas, button)))
}
