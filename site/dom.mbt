// Browser API bindings. All navigation, filtering and drawing logic lives in MoonBit.
///|
#external
priv type Node

///|
extern "js" fn each(s : String, f : (Node) -> Unit) -> Unit =
  #| (s,f)=>document.querySelectorAll(s).forEach(n=>f(n))

///|
extern "js" fn listen(n : Node, e : String, f : (Node) -> Unit) -> Unit =
  #| (n,e,f)=>n.addEventListener(e,f)

///|
extern "js" fn attr(n : Node, k : String) -> String =
  #| (n,k)=>n.getAttribute(k)??""

///|
extern "js" fn set_attr(n : Node, k : String, v : String) -> Unit =
  #| (n,k,v)=>n.setAttribute(k,v)

///|
extern "js" fn get(n : Node, k : String) -> String =
  #| (n,k)=>String(n[k])

///|
extern "js" fn set(n : Node, k : String, v : String) -> Unit =
  #| (n,k,v)=>{n[k]=v}

///|
extern "js" fn number(n : Node, k : String) -> Double =
  #| (n,k)=>Number(n[k])

///|
extern "js" fn hide(n : Node, b : Bool) -> Unit =
  #| (n,b)=>{n.hidden=b}

///|
extern "js" fn toggle(n : Node, k : String, b : Bool) -> Unit =
  #| (n,k,b)=>n.classList.toggle(k,b)

///|
extern "js" fn action(n : Node, k : String) -> Unit =
  #| (n,k)=>n[k]()

///|
extern "js" fn later(ms : Int32, f : () -> Unit) -> Unit =
  #| (ms,f)=>setTimeout(f,ms)

///|
extern "js" fn copy(s : String, f : (Bool) -> Unit) -> Unit =
  #| (s,f)=>Promise.resolve().then(()=>navigator.clipboard.writeText(s)).then(()=>f(true),()=>f(false))

///|
extern "js" fn select_node(n : Node) -> Unit =
  #| n=>window.getSelection().selectAllChildren(n)

///|
extern "js" fn ctx(n : Node) -> Node =
  #| n=>n.getContext("2d")

///|
extern "js" fn draw_to(n : Node, k : String, x : Double, y : Double) -> Unit =
  #| (n,k,x,y)=>n[k](x,y)

///|
extern "js" fn clear(n : Node, w : Double, h : Double) -> Unit =
  #| (n,w,h)=>n.clearRect(0,0,w,h)

///|
extern "js" fn reduced() -> Bool =
  #| ()=>matchMedia("(prefers-reduced-motion: reduce)").matches

///|
extern "js" fn frame(f : (Double) -> Unit) -> Unit =
  #| f=>requestAnimationFrame(f)

///|
extern "js" fn resize(n : Node, f : () -> Unit) -> Unit =
  #| (n,f)=>new ResizeObserver(()=>f()).observe(n)

///|
extern "js" fn visibility(n : Node, f : (Bool) -> Unit) -> Unit =
  #| (n,f)=>new IntersectionObserver(([e])=>f(e.isIntersecting)).observe(n)

///|
extern "js" fn pixel_ratio() -> Double =
  #| ()=>devicePixelRatio

///|
extern "js" fn capture(n : Node, e : Node) -> Unit =
  #| (n,e)=>n.setPointerCapture(e.pointerId)

///|
extern "js" fn captured(n : Node, e : Node) -> Bool =
  #| (n,e)=>n.hasPointerCapture(e.pointerId)
