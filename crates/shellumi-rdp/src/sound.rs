//! Shellumi RDP sound redirection handler and native audio player integration (`MS-RDPEA`).
//!
//! Provides live audio streaming from the remote Windows session to the local host
//! using IronRDP for negotiation and CPAL for native playback.
//! Handles volume scaling, muting, and real-time audio telemetry reporting.

use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use cpal::traits::{DeviceTrait as _, HostTrait as _, StreamTrait as _};
use ironrdp_rdpsnd::client::RdpsndClientHandler;
use ironrdp_rdpsnd::pdu::{AudioFormat, AudioFormatFlags, PitchPdu, VolumePdu, WaveFormat};
use shellumi_remote_desktop::SessionEvent;
use tracing::{debug, trace, warn};

/// Throttle interval between successive audio status telemetry events to avoid saturating UI channels.
const AUDIO_STATUS_THROTTLE: Duration = Duration::from_millis(500);

/// Thread-safe control and metrics state for active RDP audio redirection.
#[derive(Clone, Debug)]
pub struct ShellumiRdpsndControl {
    is_muted: Arc<AtomicBool>,
    volume: Arc<AtomicU16>,
    audio_active: Arc<AtomicBool>,
    bytes_received: Arc<AtomicU64>,
    packets_received: Arc<AtomicU64>,
    format_name: Arc<Mutex<String>>,
    sample_rate: Arc<AtomicU32>,
    channels: Arc<AtomicU16>,
}

impl Default for ShellumiRdpsndControl {
    fn default() -> Self {
        Self::new(false, 100)
    }
}

impl ShellumiRdpsndControl {
    /// Create a new `ShellumiRdpsndControl` with initial mute and volume (0..=100) state.
    pub fn new(muted: bool, volume: u16) -> Self {
        Self {
            is_muted: Arc::new(AtomicBool::new(muted)),
            volume: Arc::new(AtomicU16::new(volume.min(100))),
            audio_active: Arc::new(AtomicBool::new(false)),
            bytes_received: Arc::new(AtomicU64::new(0)),
            packets_received: Arc::new(AtomicU64::new(0)),
            format_name: Arc::new(Mutex::new("Unnegotiated".to_string())),
            sample_rate: Arc::new(AtomicU32::new(0)),
            channels: Arc::new(AtomicU16::new(0)),
        }
    }

    /// Update the active negotiated audio format metadata.
    pub fn set_negotiated_format(
        &self,
        format: impl Into<String>,
        sample_rate: u32,
        channels: u16,
    ) {
        if let Ok(mut g) = self.format_name.lock() {
            *g = format.into();
        }
        self.sample_rate.store(sample_rate, Ordering::Relaxed);
        self.channels.store(channels, Ordering::Relaxed);
    }

    /// Build a `SessionEvent::AudioStatus` snapshot using the actual negotiated format.
    pub fn current_status_snapshot(&self) -> SessionEvent {
        let fmt = self
            .format_name
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "Unknown".to_string());
        self.status_snapshot(
            &fmt,
            self.sample_rate.load(Ordering::Relaxed),
            self.channels.load(Ordering::Relaxed),
        )
    }

    /// Check if audio output is currently muted.
    pub fn is_muted(&self) -> bool {
        self.is_muted.load(Ordering::Relaxed)
    }

    /// Set mute status.
    pub fn set_muted(&self, muted: bool) {
        self.is_muted.store(muted, Ordering::Relaxed);
    }

    /// Get current volume level (0..=100 percentage).
    pub fn volume(&self) -> u16 {
        self.volume.load(Ordering::Relaxed)
    }

    /// Set volume level (0..=100 percentage).
    pub fn set_volume(&self, vol: u16) {
        self.volume.store(vol.min(100), Ordering::Relaxed);
    }

    /// Check if the native output device has begun accepting samples.
    pub fn is_active(&self) -> bool {
        self.audio_active.load(Ordering::Relaxed)
    }

    /// Set active audio streaming state.
    pub fn set_active(&self, active: bool) {
        self.audio_active.store(active, Ordering::Relaxed);
    }

    /// Cumulative audio bytes received over the `RDPSND` virtual channel.
    pub fn bytes_received(&self) -> u64 {
        self.bytes_received.load(Ordering::Relaxed)
    }

    /// Cumulative audio packets (Wave PDUs) received over the `RDPSND` virtual channel.
    pub fn packets_received(&self) -> u64 {
        self.packets_received.load(Ordering::Relaxed)
    }

    /// Record a newly received audio wave packet.
    pub fn record_wave(&self, byte_count: usize) {
        self.packets_received.fetch_add(1, Ordering::Relaxed);
        self.bytes_received
            .fetch_add(byte_count as u64, Ordering::Relaxed);
    }

    /// Build a `SessionEvent::AudioStatus` snapshot.
    pub fn status_snapshot(&self, format: &str, sample_rate: u32, channels: u16) -> SessionEvent {
        SessionEvent::AudioStatus {
            active: self.is_active(),
            muted: self.is_muted(),
            volume: self.volume(),
            format: format.to_string(),
            sample_rate,
            channels,
            bytes_received: self.bytes_received(),
        }
    }
}

/// Scale 16-bit signed PCM audio samples by a percentage (0..=100).
pub fn scale_pcm_16bit(data: &[u8], volume_percent: u16) -> Vec<u8> {
    if volume_percent == 0 {
        return vec![0u8; data.len()];
    }
    if volume_percent >= 100 {
        return data.to_vec();
    }

    let mut out = Vec::with_capacity(data.len());
    let (chunks, remainder) = data.as_chunks::<2>();

    for chunk in chunks {
        let sample = i16::from_le_bytes(*chunk);
        let scaled = ((sample as i32 * volume_percent as i32) / 100) as i16;
        out.extend_from_slice(&scaled.to_le_bytes());
    }

    out.extend_from_slice(remainder);
    out
}

const fn pcm_format(sample_rate: u32, channels: u16) -> AudioFormat {
    let frame_bytes = channels * 2;
    AudioFormat {
        format: WaveFormat::PCM,
        n_channels: channels,
        n_samples_per_sec: sample_rate,
        n_avg_bytes_per_sec: sample_rate * frame_bytes as u32,
        n_block_align: frame_bytes,
        bits_per_sample: 16,
        data: None,
    }
}

static PCM_FORMATS: [AudioFormat; 6] = [
    pcm_format(44_100, 2),
    pcm_format(48_000, 2),
    pcm_format(22_050, 2),
    pcm_format(44_100, 1),
    pcm_format(48_000, 1),
    pcm_format(22_050, 1),
];
const PCM_PACKET_CAP: usize = 64 * 1024;
const PCM_QUEUE_CAP: usize = 4;

/// PCM queue reader for the real-time callback. Never wait for a network packet;
/// a short buffer underrun is silence, not a blocked audio thread.
struct PlaybackBuffer {
    receiver: mpsc::Receiver<Vec<u8>>,
    packet: Vec<u8>,
    offset: usize,
}

impl PlaybackBuffer {
    fn fill(&mut self, output: &mut [i16], muted: bool, volume: u16) {
        for sample in output.iter_mut() {
            if self.offset == self.packet.len() {
                let Ok(packet) = self.receiver.try_recv() else {
                    break;
                };
                self.packet = packet;
                self.offset = 0;
            }
            let bytes = [self.packet[self.offset], self.packet[self.offset + 1]];
            self.offset += 2;
            if !muted {
                let value = i16::from_le_bytes(bytes);
                *sample = (i32::from(value) * i32::from(volume) / 100) as i16;
            }
        }
    }
}

/// Owns one native CPAL stream off the session/event thread.
struct NativePlayback {
    samples: mpsc::SyncSender<Vec<u8>>,
    stop: mpsc::Sender<()>,
    worker: thread::JoinHandle<()>,
}

impl NativePlayback {
    fn spawn(
        format: &'static AudioFormat,
        control: ShellumiRdpsndControl,
        events: async_channel::Sender<SessionEvent>,
    ) -> std::io::Result<Self> {
        let (samples, receiver) = mpsc::sync_channel(PCM_QUEUE_CAP);
        let (stop, stopped) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("shellumi-rdp-playback".into())
            .spawn(
                move || match open_and_start_output(format, receiver, &control, &events) {
                    Ok(stream) => {
                        let _ = stopped.recv();
                        drop(stream);
                    }
                    Err(error) => {
                        warn!(%error, "RDP audio could not start on the default output device")
                    }
                },
            )?;
        Ok(Self {
            samples,
            stop,
            worker,
        })
    }

    fn close(self) {
        drop(self.stop);
        if self.worker.join().is_err() {
            warn!("RDP audio playback worker stopped unexpectedly");
        }
    }
}

fn open_and_start_output(
    format: &AudioFormat,
    receiver: mpsc::Receiver<Vec<u8>>,
    control: &ShellumiRdpsndControl,
    events: &async_channel::Sender<SessionEvent>,
) -> Result<cpal::Stream, String> {
    let mut buffer = PlaybackBuffer {
        receiver,
        packet: Vec::new(),
        offset: 0,
    };
    let device = cpal::default_host()
        .default_output_device()
        .ok_or("No default audio output device")?;
    let config = cpal::StreamConfig {
        channels: format.n_channels,
        sample_rate: format.n_samples_per_sec,
        buffer_size: cpal::BufferSize::Default,
    };
    let volume_control = control.clone();
    let playback_events = events.clone();
    let error_control = control.clone();
    let error_events = events.clone();
    let failed = Arc::new(AtomicBool::new(false));
    let output_failed = Arc::clone(&failed);
    let mut reported_start = false;
    let stream = device
        .build_output_stream(
            &config,
            move |output: &mut [i16], _| {
                output.fill(0);
                buffer.fill(output, volume_control.is_muted(), volume_control.volume());
                // WASAPI play() queues Start asynchronously. A real output
                // callback is the local evidence that the stream is running.
                if !reported_start && !output.is_empty() {
                    reported_start = true;
                    observe_output_callback(&volume_control, &output_failed);
                    let _ = playback_events.try_send(volume_control.current_status_snapshot());
                }
            },
            move |error| {
                if !failed.swap(true, Ordering::SeqCst) {
                    warn!(%error, "RDP native audio stream failed");
                    error_control.set_active(false);
                    let _ = error_events.try_send(error_control.current_status_snapshot());
                }
            },
            None,
        )
        .map_err(|error| error.to_string())?;
    // Building a CPAL stream is not sufficient: Windows starts it paused.
    stream.play().map_err(|error| error.to_string())?;
    debug!("Requested RDP audio playback on the local default output device");
    Ok(stream)
}

fn observe_output_callback(control: &ShellumiRdpsndControl, failed: &AtomicBool) {
    if !failed.load(Ordering::SeqCst) {
        control.set_active(true);
        // A device error racing this callback must not leave the UI active.
        if failed.load(Ordering::SeqCst) {
            control.set_active(false);
        }
    }
}

/// RDP sound client handler and actual playback telemetry.
pub struct ShellumiRdpsndHandler {
    playback: Option<NativePlayback>,
    tried_playback: bool,
    current_format: Option<usize>,
    control: ShellumiRdpsndControl,
    worker_tx: async_channel::Sender<SessionEvent>,
    last_status_sent: Instant,
}

impl std::fmt::Debug for ShellumiRdpsndHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShellumiRdpsndHandler")
            .field("control", &self.control)
            .finish()
    }
}

impl ShellumiRdpsndHandler {
    pub fn new(
        control: ShellumiRdpsndControl,
        worker_tx: async_channel::Sender<SessionEvent>,
    ) -> Self {
        Self {
            playback: None,
            tried_playback: false,
            current_format: None,
            control,
            worker_tx,
            last_status_sent: Instant::now() - AUDIO_STATUS_THROTTLE,
        }
    }

    fn publish_status(&self) {
        let _ = self
            .worker_tx
            .try_send(self.control.current_status_snapshot());
    }

    fn close_output(&mut self) {
        if let Some(playback) = self.playback.take() {
            playback.close();
        }
        self.tried_playback = false;
        self.current_format = None;
        self.control.set_active(false);
    }
}

impl Drop for ShellumiRdpsndHandler {
    fn drop(&mut self) {
        self.close_output();
    }
}

impl RdpsndClientHandler for ShellumiRdpsndHandler {
    fn get_flags(&self) -> AudioFormatFlags {
        AudioFormatFlags::empty()
    }

    fn get_formats(&self) -> &[AudioFormat] {
        &PCM_FORMATS
    }

    fn wave(&mut self, format_no: usize, _ts: u32, data: Cow<'_, [u8]>) {
        let Some(format) = PCM_FORMATS.get(format_no) else {
            trace!(format_no, "Ignoring unexpected PCM format index");
            return;
        };
        if data.is_empty()
            || data.len() > PCM_PACKET_CAP
            || !data.len().is_multiple_of(usize::from(format.n_block_align))
        {
            trace!(
                format_no,
                packet_bytes = data.len(),
                "Ignoring invalid RDP PCM packet"
            );
            return;
        }
        if self.current_format != Some(format_no) {
            self.close_output();
            self.current_format = Some(format_no);
            self.control
                .set_negotiated_format("PCM", format.n_samples_per_sec, format.n_channels);
            self.last_status_sent = Instant::now() - AUDIO_STATUS_THROTTLE;
        }
        self.control.record_wave(data.len());
        // A muted session need not open an output device; unmuting lets the next wave start it.
        if !self.tried_playback && !self.control.is_muted() {
            self.tried_playback = true;
            match NativePlayback::spawn(format, self.control.clone(), self.worker_tx.clone()) {
                Ok(playback) => self.playback = Some(playback),
                Err(error) => warn!(%error, "Could not start RDP audio playback worker"),
            }
        }
        if let Some(playback) = &self.playback {
            // Keep the RDP worker responsive if the local device is slow or fails.
            let _ = playback.samples.try_send(data.into_owned());
        }
        if self.last_status_sent.elapsed() >= AUDIO_STATUS_THROTTLE {
            self.last_status_sent = Instant::now();
            self.publish_status();
        }
    }

    fn set_volume(&mut self, volume: VolumePdu) {
        debug!("Remote server set RDPSND volume");
        let max_val = volume.volume_left.max(volume.volume_right);
        let pct = ((u32::from(max_val) * 100) / 0xFFFF) as u16;
        self.control.set_volume(pct);
        self.publish_status();
    }

    fn set_pitch(&mut self, _pitch: PitchPdu) {
        trace!("Ignoring RDP pitch change for fixed-rate PCM output");
    }

    fn close(&mut self) {
        debug!("Closing RDP native audio output");
        self.close_output();
        self.publish_status();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn playback_status_stays_inactive_until_a_native_output_callback() {
        let control = ShellumiRdpsndControl::default();
        let failed = AtomicBool::new(false);
        assert!(!control.is_active());
        observe_output_callback(&control, &failed);
        assert!(control.is_active());

        control.set_active(false);
        failed.store(true, Ordering::SeqCst);
        observe_output_callback(&control, &failed);
        assert!(!control.is_active());
    }

    #[test]
    fn playback_reads_little_endian_samples_and_keeps_underruns_silent() {
        let (tx, receiver) = mpsc::channel();
        tx.send([1000_i16.to_le_bytes(), (-400_i16).to_le_bytes()].concat())
            .unwrap();
        let mut reader = PlaybackBuffer {
            receiver,
            packet: Vec::new(),
            offset: 0,
        };
        let mut first = [0; 1];
        reader.fill(&mut first, false, 50);
        assert_eq!(first, [500]);
        let mut next = [0; 3];
        reader.fill(&mut next, false, 50);
        assert_eq!(next, [-200, 0, 0]);
        tx.send([1000_i16.to_le_bytes(), (-400_i16).to_le_bytes()].concat())
            .unwrap();
        let mut muted = [0; 2];
        reader.fill(&mut muted, true, 100);
        assert_eq!(muted, [0, 0]);
    }

    #[test]
    fn test_scale_pcm_16bit_volume_scaling() {
        let sample1: i16 = 10000;
        let sample2: i16 = -20000;
        let mut data = Vec::new();
        data.extend_from_slice(&sample1.to_le_bytes());
        data.extend_from_slice(&sample2.to_le_bytes());

        // 100% volume
        let scaled_100 = scale_pcm_16bit(&data, 100);
        assert_eq!(scaled_100, data);

        // 50% volume
        let scaled_50 = scale_pcm_16bit(&data, 50);
        let res1 = i16::from_le_bytes([scaled_50[0], scaled_50[1]]);
        let res2 = i16::from_le_bytes([scaled_50[2], scaled_50[3]]);
        assert_eq!(res1, 5000);
        assert_eq!(res2, -10000);

        // 0% volume
        let scaled_0 = scale_pcm_16bit(&data, 0);
        assert_eq!(scaled_0, vec![0, 0, 0, 0]);
    }

    #[test]
    fn test_control_state_and_snapshot() {
        let control = ShellumiRdpsndControl::new(false, 80);
        assert!(!control.is_muted());
        assert_eq!(control.volume(), 80);
        assert!(!control.is_active());

        control.set_muted(true);
        assert!(control.is_muted());

        control.set_volume(60);
        assert_eq!(control.volume(), 60);

        control.record_wave(512);
        assert_eq!(control.packets_received(), 1);
        assert_eq!(control.bytes_received(), 512);

        control.set_active(true);
        let snapshot = control.status_snapshot("PCM", 44100, 2);
        match snapshot {
            SessionEvent::AudioStatus {
                active,
                muted,
                volume,
                format,
                sample_rate,
                channels,
                bytes_received,
            } => {
                assert!(active);
                assert!(muted);
                assert_eq!(volume, 60);
                assert_eq!(format, "PCM");
                assert_eq!(sample_rate, 44100);
                assert_eq!(channels, 2);
                assert_eq!(bytes_received, 512);
            }
            _ => panic!("Expected SessionEvent::AudioStatus"),
        }
    }
}
