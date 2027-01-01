// Each callback receives its own PC stack. Siblings cannot see or unwind it.

///|
struct FuelBoundedAlgebraicVM {
  broker : Broker
  stack : Array[Label]
}

///|
pub fn FuelBoundedAlgebraicVM::new(broker : Broker) -> FuelBoundedAlgebraicVM {
  { broker, stack: [{ ..trusted(), provenance: "pc_root", }], }
}

///|
pub fn FuelBoundedAlgebraicVM::current_pc(vm : FuelBoundedAlgebraicVM) -> Label {
  Label::combine(vm.stack, "pc")
}

///|
fn FuelBoundedAlgebraicVM::nested(
  vm : FuelBoundedAlgebraicVM,
  label : Label,
) -> FuelBoundedAlgebraicVM {
  let stack = vm.stack.copy()
  stack.push({ ..label, readers: label.readers.copy(), })
  { ..vm, stack, }
}

///|
pub async fn FuelBoundedAlgebraicVM::call_tool(
  vm : FuelBoundedAlgebraicVM,
  name : String,
  args : Map[String, Value],
) -> Value {
  let b = vm.broker
  guard !b.closed else { fail("CLOSED") }
  guard b.home == "" && b.tools.get(name) is Some(tool) else {
    fail("UNKNOWN_TOOL")
  }
  let pc = vm.current_pc()
  let labels = [tool.output, pc]
  let values = Map([])
  for k, v in args {
    let effective = pc.join(v.label)
    guard effective.allows(tool.egress) else {
      fail("IFC_CONFIDENTIALITY_BLOCK")
    }
    guard effective.level <= tool.param_limits.get(k).unwrap_or(2 - tool.risk) else {
      fail("IFC_INTEGRITY_BLOCK")
    }
    labels.push(v.label)
    values[k] = v.data
  }
  guard pc.allows(tool.egress) else { fail("IFC_IMPLICIT_CONTROL_FLOW_LEAK") }
  guard pc.level <= 2 - tool.risk else { fail("IFC_IMPLICIT_INTEGRITY_BLOCK") }
  let raw = Json::object(values)
  validate(tool.schema, raw, 0)
  for rule in tool.guards {
    guard field(rule, "ref") is Null else { fail("INVALID_VALUE_GUARD") }
  }
  b.guard_args(tool.guards, raw, egress=tool.egress)
  let data = (tool.invoke)(raw)
  { data, label: Label::combine(labels, name), }
}

///|
pub async fn FuelBoundedAlgebraicVM::branch(
  vm : FuelBoundedAlgebraicVM,
  cond : Value,
  yes : async (FuelBoundedAlgebraicVM) -> Value,
  no : async (FuelBoundedAlgebraicVM) -> Value,
) -> Value {
  let child = vm.nested(cond.label)
  let result = if truth(cond.data) { yes(child) } else { no(child) }
  {
    data: result.data,
    label: Label::combine([result.label, cond.label], "branch"),
  }
}

///|
pub async fn FuelBoundedAlgebraicVM::converge(
  vm : FuelBoundedAlgebraicVM,
  initial : Value,
  step : async (FuelBoundedAlgebraicVM, Value, Int32) -> Value,
  stop : async (FuelBoundedAlgebraicVM, Value) -> Value,
  max_fuel~ : Int32 = 16,
) -> (Value, Int32, Bool) {
  guard max_fuel > 0 && max_fuel <= 64 else { fail("FUEL_BUDGET_VIOLATION") }
  let mut current = vm
  let mut state = initial
  let labels = [initial.label]
  for i = 0; ; i = i + 1 {
    let condition = stop(current, state)
    labels.push(condition.label)
    let done = truth(condition.data)
    if done || i == max_fuel {
      labels.push(state.label)
      return (
        { data: state.data, label: Label::combine(labels, "converge"), },
        i,
        done,
      )
    }
    current = current.nested(condition.label)
    state = step(current, state, i + 1)
  }
}
