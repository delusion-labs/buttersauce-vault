use bsv_core::ssh_tunnel::relay_stdio;

use crate::error::Result;

pub async fn run_ssh_relay(socket: &str, host: &str, port: u16) -> Result<i32> {
    relay_stdio(socket, host, port)
        .await
        .map_err(|error| crate::error::BsvError::msg(error.to_string()))
}
