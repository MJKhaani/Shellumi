//! Native serial port validation, enumeration, and shared transport.
use crate::{ProtocolError, SerialConfig};

/// A physical-device receipt scoped to the selected local port. An absent
/// receipt is not evidence that the same device returned after unplugging.
#[derive(Clone, PartialEq, Eq)]
pub struct SerialDeviceIdentity {
    port: String,
    hardware: SerialIdentityKind,
}

#[derive(Clone, PartialEq, Eq)]
enum SerialIdentityKind {
    #[cfg(target_os = "linux")]
    StableLinuxAlias,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    Usb {
        vendor: u16,
        product: u16,
        serial: String,
    },
}

#[derive(Debug)]
pub enum SerialOpenError {
    Configuration(ProtocolError),
    WrongPlatform,
    Missing,
    AccessDenied,
    Busy,
    Unavailable,
    InvalidSettings,
    Io,
}

impl std::fmt::Display for SerialOpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Configuration(error) => std::fmt::Display::fmt(error, f),
            Self::WrongPlatform => f.write_str("This serial device is not a port on this operating system. Select a local port."),
            Self::Missing => f.write_str("Serial device not found. Plug it in and refresh the port list."),
            Self::AccessDenied => f.write_str("Access to the serial device was denied. Check port permissions or close any other console using it."),
            Self::Busy => f.write_str("The serial port is in use. Close the other console and retry."),
            Self::Unavailable => f.write_str("The serial device is unavailable or in use. Check the adapter and close other consoles."),
            Self::InvalidSettings => f.write_str("The serial driver rejected the settings. Check the baud rate, framing and flow control."),
            Self::Io => f.write_str("Could not open the serial device. Check the adapter, driver and permissions."),
        }
    }
}

impl std::error::Error for SerialOpenError {}

fn com_port_number(port: &str) -> Option<u32> {
    let (prefix, suffix) = port.split_at_checked(3)?;
    if !prefix.eq_ignore_ascii_case("COM") || !suffix.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    suffix.parse::<u32>().ok().filter(|n| *n != 0)
}

fn unix_serial_device_name(name: &str) -> bool {
    name.starts_with("cu.")
        || name.starts_with("rfcomm")
        || name.strip_prefix("tty").is_some_and(|suffix| {
            suffix != "printk"
                && suffix
                    .as_bytes()
                    .first()
                    .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'.')
        })
}

pub(crate) fn same_port_name(first: &str, second: &str) -> bool {
    match (com_port_number(first), com_port_number(second)) {
        (Some(a), Some(b)) => a == b,
        _ => first == second,
    }
}

fn stable_linux_alias(port: &str) -> bool {
    port.strip_prefix("/dev/serial/by-id/")
        .is_some_and(|name| !name.is_empty() && !name.contains('/'))
}

pub(crate) fn validate_port_name(port: &str) -> Result<(), ProtocolError> {
    if port.is_empty() {
        return Err(ProtocolError::EmptyPortPath);
    }
    if port.len() > 1024
        || port != port.trim()
        || port.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ProtocolError::InvalidSerialPortPath);
    }
    if com_port_number(port).is_some() {
        return Ok(());
    }
    let valid_unix = port.strip_prefix("/dev/").is_some_and(|name| {
        (!name.contains('/') && unix_serial_device_name(name))
            || ((stable_linux_alias(port)
                || name
                    .strip_prefix("serial/by-path/")
                    .is_some_and(|alias| !alias.contains('/')))
                && name.split('/').all(|part| !matches!(part, "" | "." | "..")))
    });
    if valid_unix {
        Ok(())
    } else {
        Err(ProtocolError::InvalidSerialPortPath)
    }
}

/// Real enumerated port names. Discovery never opens a device or changes modem
/// control signals; a visible port may still be busy or inaccessible.
pub fn discover_serial_ports() -> Vec<String> {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let mut ports = match serialport::available_ports() {
            Ok(ports) => ports
                .into_iter()
                .map(|port| port.port_name)
                .filter(|port| validate_port_name(port).is_ok())
                .collect::<Vec<_>>(),
            Err(error) => {
                tracing::debug!(kind = ?error.kind(), "Serial port enumeration failed");
                Vec::new()
            }
        };
        #[cfg(target_os = "linux")]
        if let Ok(aliases) = std::fs::read_dir("/dev/serial/by-id") {
            ports.extend(
                aliases
                    .filter_map(Result::ok)
                    .filter_map(|entry| entry.path().into_os_string().into_string().ok())
                    .filter(|path| {
                        validate_port_name(path).is_ok() && checked_local_port(path).is_ok()
                    }),
            );
        }
        ports.sort_unstable();
        ports.dedup();
        ports
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    Vec::new()
}

/// Return a strong local receipt, refusing USB ports without a serial number
/// and other port types with insufficient device metadata.
pub fn serial_device_identity(config: &SerialConfig) -> Option<SerialDeviceIdentity> {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        config.validate().ok()?;
        let local = checked_local_port(&config.port).ok()?;
        #[cfg(target_os = "linux")]
        if stable_linux_alias(&config.port) {
            return Some(SerialDeviceIdentity {
                port: config.port.clone(),
                hardware: SerialIdentityKind::StableLinuxAlias,
            });
        }
        let ports = serialport::available_ports()
            .inspect_err(|error| {
                tracing::debug!(kind = ?error.kind(), "Could not read serial device identity");
            })
            .ok()?;
        let info = ports
            .into_iter()
            .find(|port| same_port_name(&port.port_name, &local))?;
        let serialport::SerialPortType::UsbPort(usb) = info.port_type else {
            return None;
        };
        let serial = usb.serial_number.filter(|value| !value.trim().is_empty())?;
        Some(SerialDeviceIdentity {
            port: local,
            hardware: SerialIdentityKind::Usb {
                vendor: usb.vid,
                product: usb.pid,
                serial,
            },
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = config;
        None
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub type NativeSerialPort = Box<dyn serialport::SerialPort>;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub const SERIAL_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(40);

#[cfg(target_os = "windows")]
fn checked_local_port(port: &str) -> Result<String, SerialOpenError> {
    com_port_number(port)
        .map(|number| format!("COM{number}"))
        .ok_or(SerialOpenError::WrongPlatform)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn checked_local_port(port: &str) -> Result<String, SerialOpenError> {
    use std::os::unix::fs::FileTypeExt;
    if !port.starts_with("/dev/") {
        return Err(SerialOpenError::WrongPlatform);
    }
    let path = std::fs::canonicalize(port).map_err(|error| map_io_kind(error.kind()))?;
    let canonical = path
        .to_str()
        .filter(|path| {
            path.strip_prefix("/dev/")
                .is_some_and(|name| !name.contains('/') && unix_serial_device_name(name))
        })
        .ok_or(SerialOpenError::Configuration(
            ProtocolError::InvalidSerialPortPath,
        ))?;
    if !path
        .metadata()
        .map_err(|error| map_io_kind(error.kind()))?
        .file_type()
        .is_char_device()
    {
        return Err(SerialOpenError::Configuration(
            ProtocolError::InvalidSerialPortPath,
        ));
    }
    Ok(canonical.to_owned())
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn map_io_kind(kind: std::io::ErrorKind) -> SerialOpenError {
    use std::io::ErrorKind;
    match kind {
        ErrorKind::NotFound => SerialOpenError::Missing,
        ErrorKind::PermissionDenied => SerialOpenError::AccessDenied,
        ErrorKind::ResourceBusy => SerialOpenError::Busy,
        ErrorKind::InvalidInput | ErrorKind::InvalidData => SerialOpenError::InvalidSettings,
        _ => SerialOpenError::Io,
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn serial_builder(
    config: &SerialConfig,
    local: &str,
) -> Result<serialport::SerialPortBuilder, SerialOpenError> {
    use crate::{SerialDataBits, SerialFlowControl, SerialParity, SerialStopBits};
    use serialport::{DataBits, FlowControl, Parity, StopBits};

    Ok(serialport::new(local, config.baud_rate)
        .data_bits(match config.data_bits {
            SerialDataBits::Five => DataBits::Five,
            SerialDataBits::Six => DataBits::Six,
            SerialDataBits::Seven => DataBits::Seven,
            SerialDataBits::Eight => DataBits::Eight,
        })
        .parity(match config.parity {
            SerialParity::None => Parity::None,
            SerialParity::Even => Parity::Even,
            SerialParity::Odd => Parity::Odd,
            SerialParity::Mark | SerialParity::Space => {
                return Err(SerialOpenError::Configuration(
                    ProtocolError::UnsupportedFeature {
                        protocol: crate::ConnectionProtocol::Serial,
                        feature: "mark or space parity",
                    },
                ));
            }
        })
        .stop_bits(match config.stop_bits {
            SerialStopBits::One => StopBits::One,
            SerialStopBits::Two => StopBits::Two,
        })
        .flow_control(match config.flow_control {
            SerialFlowControl::None => FlowControl::None,
            SerialFlowControl::Software => FlowControl::Software,
            SerialFlowControl::Hardware => FlowControl::Hardware,
        })
        .timeout(SERIAL_IO_TIMEOUT))
    // Keep serialport's pinned default: no explicit DTR/RTS toggles beyond
    // requested flow control. The OS or adapter can still change DTR on open.
}

/// Open the selected device directly; no shell, process, password or network.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub fn open_serial_port(config: &SerialConfig) -> Result<NativeSerialPort, SerialOpenError> {
    use serialport::ErrorKind;
    config.validate().map_err(SerialOpenError::Configuration)?;
    let local = checked_local_port(&config.port)?;
    serial_builder(config, &local)?.open().map_err(|error| {
        let category = match error.kind() {
            ErrorKind::NoDevice => SerialOpenError::Unavailable,
            ErrorKind::InvalidInput => SerialOpenError::InvalidSettings,
            ErrorKind::Io(kind) => map_io_kind(kind),
            _ => SerialOpenError::Io,
        };
        tracing::debug!(kind = ?error.kind(), "Native serial port open failed");
        category
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_port_names_are_portable_but_not_shell_or_arbitrary_paths() {
        for name in [
            "COM3",
            "com27",
            "/dev/cu.usbserial-A1",
            "/dev/ttyUSB0",
            "/dev/serial/by-id/usb-router",
            "/dev/serial/by-path/controller-port-0",
        ] {
            assert!(validate_port_name(name).is_ok(), "{name}");
        }
        for name in [
            "",
            "-wipe",
            "COM0",
            "COM3:",
            "COM3\\other",
            "/etc/passwd",
            "/dev/null",
            "/dev/tty",
            "/dev/tty1",
            "/dev/serial/by-id/..",
            "/dev/serial/by-id/../../ttyUSB0",
            "/dev/ttyUSB0\n",
        ] {
            assert!(validate_port_name(name).is_err(), "{name}");
        }
    }

    #[test]
    fn saved_serial_profiles_reject_invalid_settings_and_port_drift() {
        let config = SerialConfig::new("COM7", 9_600).unwrap();
        let serialized = serde_json::to_string(&config).unwrap();
        assert_eq!(
            SerialConfig::from_saved_config(Some(&serialized), "com7"),
            Ok(config)
        );
        assert_eq!(
            SerialConfig::from_saved_config(Some(&serialized), "COM8"),
            Err(ProtocolError::SerialPortMismatch)
        );
        assert_eq!(
            SerialConfig::from_saved_config(Some("{}"), "COM7"),
            Err(ProtocolError::InvalidSavedSerialConfig)
        );
        assert_eq!(
            SerialConfig::from_saved_config(None, "COM7")
                .unwrap()
                .baud_rate,
            115_200
        );
        assert_eq!(
            SerialConfig::new("COM7", 4_000_001),
            Err(ProtocolError::InvalidBaudRate(4_000_001))
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn reads_and_writes_over_native_virtual_serial_pair() {
        use serialport::SerialPort;
        use std::io::{Read, Write};

        // Anonymous virtual terminal pair only; never opens a physical adapter.
        let (mut peer, mut device) = serialport::TTYPort::pair().unwrap();
        peer.set_timeout(SERIAL_IO_TIMEOUT).unwrap();
        device.set_timeout(SERIAL_IO_TIMEOUT).unwrap();
        // macOS pseudo-terminals do not support the serial baud-setting ioctl.
        // Keep the data-path assertions on both platforms.
        #[cfg(target_os = "linux")]
        {
            device.set_baud_rate(9_600).unwrap();
            assert_eq!(device.baud_rate().unwrap(), 9_600);
        }
        device.write_all(b"serial test").unwrap();
        let mut received = [0; 11];
        peer.read_exact(&mut received).unwrap();
        assert_eq!(&received, b"serial test");
        drop(device);
        drop(peer);
        assert!(serialport::TTYPort::pair().is_ok());
    }
}
