//! Interactive, native serial console and validated CLI serial profiles.

use crossterm::{
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    terminal,
};
use shellumi_core::{
    open_serial_port, SerialConfig, SerialDataBits, SerialFlowControl, SerialParity, SerialStopBits,
};
use std::{
    collections::HashSet,
    io::{self, IsTerminal, Read, Write},
    time::Duration,
};

const SERIAL_FLAGS: [&str; 5] = [
    "--baud",
    "--data-bits",
    "--parity",
    "--stop-bits",
    "--flow-control",
];

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

pub(crate) fn load_profile(json: Option<&str>, device: &str) -> io::Result<SerialConfig> {
    SerialConfig::from_saved_config(json, device).map_err(|error| {
        tracing::debug!("Serial profile validation failed");
        invalid(error.to_string())
    })
}

pub(crate) fn config_for_terminal(device: &str, args: &[String]) -> io::Result<SerialConfig> {
    apply_flags(load_profile(None, device)?, args, false)
}

pub(crate) fn config_for_host(
    device: &str,
    args: &[String],
    json: Option<&str>,
    previous: Option<(&str, Option<&str>)>,
) -> io::Result<String> {
    let mut config = match (json, previous) {
        (Some(json), _) => load_profile(Some(json), device)?,
        (None, Some((old_device, old_config))) => {
            let mut config = load_profile(old_config, old_device)?;
            config.port = device.to_owned();
            config
        }
        (None, None) => load_profile(None, device)?,
    };
    // Persist only a validated, canonical typed record, never unchecked JSON.
    config = apply_flags(config, args, true)?;
    serde_json::to_string(&config).map_err(io::Error::other)
}

fn apply_flags(
    mut config: SerialConfig,
    args: &[String],
    host_profile: bool,
) -> io::Result<SerialConfig> {
    let mut seen = HashSet::new();
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        let flag = flag.as_str();
        let host_option = host_profile
            && matches!(
                flag,
                "--group" | "--tags" | "--protocol" | "--protocol-config"
            );
        if !SERIAL_FLAGS.contains(&flag) && !host_option {
            return Err(invalid("Unsupported option for a serial connection."));
        }
        if !seen.insert(flag) {
            return Err(invalid(format!("{flag} may only be specified once.")));
        }
        let value = args
            .next()
            .filter(|value| !value.is_empty() && !value.starts_with("--"))
            .ok_or_else(|| invalid(format!("{flag} requires a value.")))?;
        match flag {
            "--baud" => {
                config.baud_rate = value
                    .parse()
                    .map_err(|_| invalid("Baud rate must be a positive integer."))?;
            }
            "--data-bits" => {
                config.data_bits = SerialDataBits::parse(value)
                    .ok_or_else(|| invalid("Data bits must be 5, 6, 7, or 8."))?;
            }
            "--parity" => {
                config.parity = SerialParity::parse(value)
                    .ok_or_else(|| invalid("Parity must be none, even, or odd."))?;
            }
            "--stop-bits" => {
                config.stop_bits = SerialStopBits::parse(value)
                    .ok_or_else(|| invalid("Stop bits must be 1 or 2."))?;
            }
            "--flow-control" => {
                config.flow_control = SerialFlowControl::parse(value)
                    .ok_or_else(|| invalid("Flow control must be none, software, or hardware."))?;
            }
            _ => {}
        }
    }
    config
        .validate()
        .map_err(|error| invalid(error.to_string()))?;
    Ok(config)
}

struct RawConsole;

impl RawConsole {
    fn enter() -> io::Result<Self> {
        terminal::enable_raw_mode()?;
        Ok(Self)
    }
}

impl Drop for RawConsole {
    fn drop(&mut self) {
        if let Err(error) = terminal::disable_raw_mode() {
            tracing::warn!(kind = ?error.kind(), "Could not restore the serial console terminal mode");
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ConsoleInput {
    Ignore,
    Send(Vec<u8>),
    Disconnect,
}

fn encode_key(key: KeyEvent) -> ConsoleInput {
    if !matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
        return ConsoleInput::Ignore;
    }
    let control = key.modifiers.contains(KeyModifiers::CONTROL);
    let shift = key.modifiers.contains(KeyModifiers::SHIFT);
    if key.code == KeyCode::Char('\u{1d}') || (control && matches!(key.code, KeyCode::Char(']'))) {
        return ConsoleInput::Disconnect;
    }
    let bytes = match key.code {
        KeyCode::Char(ch) if control => match ch.to_ascii_uppercase() {
            ' ' | '@' => vec![0],
            'A'..='Z' | '['..='_' => vec![(ch.to_ascii_uppercase() as u8) & 0x1f],
            '?' => vec![0x7f],
            _ => return ConsoleInput::Ignore,
        },
        KeyCode::Char(ch) => ch.encode_utf8(&mut [0; 4]).as_bytes().to_vec(),
        KeyCode::Enter => vec![b'\r'],
        KeyCode::Esc => vec![0x1b],
        KeyCode::Backspace => vec![0x7f],
        KeyCode::Tab if shift => b"\x1b[Z".to_vec(),
        KeyCode::Tab => vec![b'\t'],
        KeyCode::BackTab => b"\x1b[Z".to_vec(),
        KeyCode::Up => b"\x1b[A".to_vec(),
        KeyCode::Down => b"\x1b[B".to_vec(),
        KeyCode::Right => b"\x1b[C".to_vec(),
        KeyCode::Left => b"\x1b[D".to_vec(),
        KeyCode::Home => b"\x1b[H".to_vec(),
        KeyCode::End => b"\x1b[F".to_vec(),
        KeyCode::Insert => b"\x1b[2~".to_vec(),
        KeyCode::Delete => b"\x1b[3~".to_vec(),
        KeyCode::PageUp => b"\x1b[5~".to_vec(),
        KeyCode::PageDown => b"\x1b[6~".to_vec(),
        KeyCode::F(1) => b"\x1bOP".to_vec(),
        KeyCode::F(2) => b"\x1bOQ".to_vec(),
        KeyCode::F(3) => b"\x1bOR".to_vec(),
        KeyCode::F(4) => b"\x1bOS".to_vec(),
        KeyCode::F(5) => b"\x1b[15~".to_vec(),
        KeyCode::F(6) => b"\x1b[17~".to_vec(),
        KeyCode::F(7) => b"\x1b[18~".to_vec(),
        KeyCode::F(8) => b"\x1b[19~".to_vec(),
        KeyCode::F(9) => b"\x1b[20~".to_vec(),
        KeyCode::F(10) => b"\x1b[21~".to_vec(),
        KeyCode::F(11) => b"\x1b[23~".to_vec(),
        KeyCode::F(12) => b"\x1b[24~".to_vec(),
        _ => return ConsoleInput::Ignore,
    };
    let mut encoded = Vec::with_capacity(bytes.len() + 1);
    if key.modifiers.contains(KeyModifiers::ALT) {
        encoded.push(0x1b);
    }
    encoded.extend(bytes);
    ConsoleInput::Send(encoded)
}

pub(crate) fn run(config: &SerialConfig) -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(invalid(
            "Serial requires an interactive terminal on stdin and stdout.",
        ));
    }
    let raw = RawConsole::enter()?;
    let mut port = open_serial_port(config).map_err(|error| io::Error::other(error.to_string()))?;
    tracing::debug!("Opened native serial CLI console");
    eprint!(
        "Connected: {}\r\nPress Ctrl+] to disconnect.\r\n",
        config.summary()
    );
    let result = pump_serial(&mut port, &mut io::stdout().lock());
    drop(port);
    drop(raw);
    match &result {
        Ok(()) => eprintln!("\nSerial disconnected."),
        Err(error) => {
            tracing::warn!(kind = ?error.kind(), "Serial CLI console stopped with an I/O error")
        }
    }
    result
}

fn pump_serial(port: &mut (impl Read + Write), output: &mut impl Write) -> io::Result<()> {
    let mut buffer = [0; 4096];
    loop {
        // Bound keyboard work so large pastes cannot starve the device reader.
        for _ in 0..32 {
            if !event::poll(Duration::ZERO)? {
                break;
            }
            if let Event::Key(key) = event::read()? {
                match encode_key(key) {
                    ConsoleInput::Disconnect => return Ok(()),
                    ConsoleInput::Send(bytes) => port.write_all(&bytes).map_err(|error| {
                        io::Error::new(error.kind(), format!("Serial write failed: {error}"))
                    })?,
                    ConsoleInput::Ignore => {}
                }
            }
        }
        match port.read(&mut buffer) {
            Ok(0) => std::thread::sleep(Duration::from_millis(10)),
            Ok(n) => {
                output.write_all(&buffer[..n])?;
                output.flush()?;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!("Serial read failed: {error}"),
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_console_keeps_control_c_as_device_input_and_reserves_control_bracket() {
        let ctrl = KeyModifiers::CONTROL;
        assert_eq!(
            encode_key(KeyEvent::new(KeyCode::Char('c'), ctrl)),
            ConsoleInput::Send(vec![3]),
        );
        assert_eq!(
            encode_key(KeyEvent::new(KeyCode::Char(']'), ctrl)),
            ConsoleInput::Disconnect,
        );
        assert_eq!(
            encode_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            ConsoleInput::Send(vec![b'\r']),
        );
        assert_eq!(
            encode_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
            ConsoleInput::Send(vec![0x1b]),
        );
    }
}
