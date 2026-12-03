//! Log messages of devices: console, log buffer and syslog servers.

use super::*;

impl Topology {
    /// A device logged a message (see [`Action::Log`]).
    pub(crate) fn device_log(&mut self, device: DeviceId, text: String) {
        let Some(dev) = self.devices.get(&device) else { return };
        if dev.node.logs_to_console() {
            self.console_write(device, format!("\n{text}\n"));
        }
        self.log_to_hosts(device, &text);
    }

    /// Console text of a device. Log messages in it (`%LINK-5-CHANGED`,
    /// `%OSPF-5-ADJCHG`, ...) also go to the log buffer and the syslog
    /// servers, and are left off the console with `no logging console`.
    pub(crate) fn device_output(&mut self, device: DeviceId, text: String) {
        let Some(dev) = self.devices.get(&device) else { return };
        if dev.node.ios_shell().is_none() || !text.contains('%') {
            self.console_write(device, text);
            return;
        }
        let logs = crate::syslog::log_lines(&text);
        if logs.is_empty() {
            self.console_write(device, text);
            return;
        }
        let shown = if dev.node.logs_to_console() { text } else { crate::syslog::without_log_lines(&text) };
        if !shown.is_empty() {
            self.console_write(device, shown);
        }
        for line in logs {
            self.log_to_hosts(device, &line);
        }
    }

    /// Records a message and sends it to the device's syslog servers.
    pub(crate) fn log_to_hosts(&mut self, device: DeviceId, text: &str) {
        let now = self.rt.now_ms;
        let Some(dev) = self.devices.get_mut(&device) else { return };
        let actions = dev.node.syslog(text, now);
        self.apply(device, actions);
    }
}
