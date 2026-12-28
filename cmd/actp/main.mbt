///|
fn init {
  @signal.set_global_cancellation_signals([SIGINT, SIGTERM])
}

///|
async fn main {
  @protocol.cli(@env.args()[1:].to_owned())
}
