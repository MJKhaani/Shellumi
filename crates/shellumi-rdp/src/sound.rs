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
use ironrdp_core::{ensure_size, impl_as_any, Encode, EncodeResult, WriteCursor};
use ironrdp_dvc::{DvcClientProcessor, DvcEncode, DvcMessage, DvcProcessor};
use ironrdp_pdu::{encode_err, pdu_other_err, PduResult};
use ironrdp_rdpsnd::client::{Rdpsnd, RdpsndClientHandler};
use ironrdp_rdpsnd::pdu::{
    AudioFormat, AudioFormatFlags, PitchPdu, Version, VolumePdu, WaveFormat,
};
use ironrdp_svc::SvcProcessor;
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

/// PCM consumer and streaming linear sample-rate conversion. Frame reads never
/// wait for the network. On underrun, clear interpolation history and let the
/// output callback supply silence until another packet arrives.
struct PlaybackBuffer {
    receiver: mpsc::Receiver<Vec<u8>>,
    packet: Vec<u8>,
    offset: usize,
    source_channels: u16,
    source_rate: u32,
    output_rate: u32,
    phase: u64,
    current: Option<[f32; 2]>,
    next: Option<[f32; 2]>,
}

impl PlaybackBuffer {
    fn new(receiver: mpsc::Receiver<Vec<u8>>, source: &AudioFormat, output_rate: u32) -> Self {
        Self {
            receiver,
            packet: Vec::new(),
            offset: 0,
            source_channels: source.n_channels,
            source_rate: source.n_samples_per_sec,
            output_rate,
            phase: 0,
            current: None,
            next: None,
        }
    }

    fn read_frame(&mut self) -> Option<[f32; 2]> {
        if self.offset == self.packet.len() {
            self.packet = self.receiver.try_recv().ok()?;
            self.offset = 0;
        }
        let frame_bytes = usize::from(self.source_channels) * 2;
        let bytes = self.packet.get(self.offset..self.offset + frame_bytes)?;
        self.offset += frame_bytes;
        let left = f32::from(i16::from_le_bytes([bytes[0], bytes[1]])) / 32_768.0;
        let right = if self.source_channels == 2 {
            f32::from(i16::from_le_bytes([bytes[2], bytes[3]])) / 32_768.0
        } else {
            left
        };
        Some([left, right])
    }

    fn next_output_frame(&mut self) -> Option<[f32; 2]> {
        let output_rate = u64::from(self.output_rate);
        if self.current.is_none() {
            self.current = self.read_frame();
            self.phase = 0;
        }
        while self.phase >= output_rate {
            self.current = self.next.take().or_else(|| self.read_frame());
            if self.current.is_none() {
                self.phase = 0;
                return None;
            }
            self.phase -= output_rate;
        }
        let [left, right] = self.current?;
        let mut frame = [left, right];
        if self.phase > 0 {
            if self.next.is_none() {
                self.next = self.read_frame();
            }
            if let Some(next) = self.next {
                let mix = self.phase as f32 / self.output_rate as f32;
                frame[0] += (next[0] - left) * mix;
                frame[1] += (next[1] - right) * mix;
            }
        }
        self.phase += u64::from(self.source_rate);
        Some(frame)
    }

    fn fill<T: cpal::Sample + cpal::FromSample<f32>>(
        &mut self,
        output: &mut [T],
        channels: usize,
        muted: bool,
        volume: u16,
    ) -> bool {
        output.fill(T::EQUILIBRIUM);
        let mut consumed = false;
        let gain = if muted {
            0.0
        } else {
            f32::from(volume) / 100.0
        };
        for samples in output.chunks_exact_mut(channels) {
            let Some([left, right]) = self.next_output_frame() else {
                break;
            };
            consumed = true;
            if samples.len() == 1 {
                samples[0] = T::from_sample((left + right) * 0.5 * gain);
            } else {
                samples[0] = T::from_sample(left * gain);
                samples[1] = T::from_sample(right * gain);
                // Additional speaker channels remain silent.
            }
        }
        consumed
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
    let device = cpal::default_host()
        .default_output_device()
        .ok_or("No default audio output device")?;
    let supported = device.default_output_config().map_err(|error| {
        format!("Could not query the default audio output configuration: {error}")
    })?;
    let config = supported.config();
    if config.channels == 0 || !(8_000..=768_000).contains(&config.sample_rate) {
        return Err(
            "Default audio device exposes an unsupported channel count or sample rate".into(),
        );
    }
    let buffer = PlaybackBuffer::new(receiver, format, config.sample_rate);
    let sample_format = supported.sample_format();
    debug!(
        ?sample_format,
        channels = config.channels,
        sample_rate = config.sample_rate,
        remote_channels = format.n_channels,
        remote_sample_rate = format.n_samples_per_sec,
        "Opening RDP audio using the local default device mix format"
    );
    macro_rules! open {
        ($sample:ty) => {
            build_native_output::<$sample>(&device, &config, buffer, control, events)
        };
    }
    use cpal::SampleFormat;
    let stream = match sample_format {
        SampleFormat::F32 => open!(f32),
        SampleFormat::F64 => open!(f64),
        SampleFormat::I8 => open!(i8),
        SampleFormat::I16 => open!(i16),
        SampleFormat::I24 => open!(cpal::I24),
        SampleFormat::I32 => open!(i32),
        SampleFormat::I64 => open!(i64),
        SampleFormat::U8 => open!(u8),
        SampleFormat::U16 => open!(u16),
        SampleFormat::U24 => open!(cpal::U24),
        SampleFormat::U32 => open!(u32),
        SampleFormat::U64 => open!(u64),
        _ => {
            return Err(format!(
                "Unsupported default audio sample format: {sample_format}"
            ))
        }
    }
    .map_err(|error| format!("Could not open the default audio output stream: {error}"))?;
    // Building a CPAL stream is not sufficient: Windows starts it paused.
    stream
        .play()
        .map_err(|error| format!("Could not start the audio output stream: {error}"))?;
    debug!("Requested RDP audio playback on the local default output device");
    Ok(stream)
}

fn build_native_output<T: cpal::SizedSample + cpal::FromSample<f32>>(
    device: &cpal::Device,
    config: &cpal::StreamConfig,
    mut buffer: PlaybackBuffer,
    control: &ShellumiRdpsndControl,
    events: &async_channel::Sender<SessionEvent>,
) -> Result<cpal::Stream, cpal::BuildStreamError> {
    let channels = usize::from(config.channels);
    let volume_control = control.clone();
    let playback_events = events.clone();
    let error_control = control.clone();
    let error_events = events.clone();
    let failed = Arc::new(AtomicBool::new(false));
    let output_failed = Arc::clone(&failed);
    let mut reported_start = false;
    let mut reported_callback = false;
    device.build_output_stream(
        config,
        move |output: &mut [T], _| {
            let consumed = buffer.fill(
                output,
                channels,
                volume_control.is_muted(),
                volume_control.volume(),
            );
            if !reported_callback {
                reported_callback = true;
                trace!(
                    output_samples = output.len(),
                    consumed,
                    "RDP audio first native output callback"
                );
            }
            // WASAPI play() queues Start asynchronously. Require the output
            // callback to consume a remote frame before reporting playback.
            if !reported_start && consumed {
                reported_start = true;
                trace!(
                    muted = volume_control.is_muted(),
                    volume = volume_control.volume(),
                    "RDP audio native output consumed first decoded PCM frame"
                );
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

/// Both transports may be opened, but only the first delivering valid audio owns the sink.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PlaybackTransport {
    Static,
    Dynamic,
}

pub(crate) type PlaybackOwner = Arc<Mutex<Option<PlaybackTransport>>>;

impl PlaybackTransport {
    fn claim(self, owner: &PlaybackOwner) -> bool {
        let mut current = owner.lock().unwrap_or_else(|error| error.into_inner());
        *current.get_or_insert(self) == self
    }

    fn release(self, owner: &PlaybackOwner) {
        let mut current = owner.lock().unwrap_or_else(|error| error.into_inner());
        if *current == Some(self) {
            *current = None;
        }
    }
}

pub(crate) struct DynamicPlayback {
    control: ShellumiRdpsndControl,
    worker_tx: async_channel::Sender<SessionEvent>,
    owner: PlaybackOwner,
    processor: Option<Rdpsnd>,
}

impl DynamicPlayback {
    pub(crate) fn new(
        control: ShellumiRdpsndControl,
        worker_tx: async_channel::Sender<SessionEvent>,
        owner: PlaybackOwner,
    ) -> Self {
        Self {
            control,
            worker_tx,
            owner,
            processor: None,
        }
    }
}

impl_as_any!(DynamicPlayback);

impl DvcProcessor for DynamicPlayback {
    fn channel_name(&self) -> &str {
        "AUDIO_PLAYBACK_DVC"
    }

    fn start(&mut self, _channel_id: u32) -> PduResult<Vec<DvcMessage>> {
        drop(self.processor.take());
        let mut processor = Rdpsnd::new(Box::new(ShellumiRdpsndHandler::for_transport(
            self.control.clone(),
            self.worker_tx.clone(),
            self.owner.clone(),
            PlaybackTransport::Dynamic,
        )));
        // The server speaks first. SVC and reliable DVC use the same audio PDUs.
        processor.start()?;
        self.processor = Some(processor);
        Ok(Vec::new())
    }

    fn process(&mut self, _channel_id: u32, payload: &[u8]) -> PduResult<Vec<DvcMessage>> {
        let processor = self
            .processor
            .as_mut()
            .ok_or_else(|| pdu_other_err!("DynamicPlayback", "audio channel has not started"))?;
        processor
            .process(payload)?
            .into_iter()
            .map(|message| {
                let data = message
                    .encode_unframed_pdu()
                    .map_err(|error| encode_err!(error))?;
                Ok(Box::new(AudioReply(data)) as DvcMessage)
            })
            .collect()
    }

    fn close(&mut self, _channel_id: u32) {
        drop(self.processor.take());
        trace!("RDP audio dynamic channel closed");
    }
}

impl DvcClientProcessor for DynamicPlayback {}

struct AudioReply(Vec<u8>);

impl Encode for AudioReply {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_size!(in: dst, size: self.size());
        dst.write_slice(&self.0);
        Ok(())
    }

    fn name(&self) -> &'static str {
        "RDPSND dynamic audio reply"
    }

    fn size(&self) -> usize {
        self.0.len()
    }
}

impl DvcEncode for AudioReply {}

/// RDP sound client handler and actual playback telemetry.
pub struct ShellumiRdpsndHandler {
    playback: Option<NativePlayback>,
    tried_playback: bool,
    current_format: Option<usize>,
    control: ShellumiRdpsndControl,
    worker_tx: async_channel::Sender<SessionEvent>,
    last_status_sent: Instant,
    queue_full: u64,
    queue_disconnected: u64,
    reported_muted: bool,
    transport: PlaybackTransport,
    owner: PlaybackOwner,
    owns_output: bool,
    saw_protocol_data: bool,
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
        Self::for_transport(
            control,
            worker_tx,
            PlaybackOwner::default(),
            PlaybackTransport::Static,
        )
    }

    pub(crate) fn for_transport(
        control: ShellumiRdpsndControl,
        worker_tx: async_channel::Sender<SessionEvent>,
        owner: PlaybackOwner,
        transport: PlaybackTransport,
    ) -> Self {
        Self {
            playback: None,
            tried_playback: false,
            current_format: None,
            control,
            worker_tx,
            last_status_sent: Instant::now() - AUDIO_STATUS_THROTTLE,
            queue_full: 0,
            queue_disconnected: 0,
            reported_muted: false,
            transport,
            owner,
            owns_output: false,
            saw_protocol_data: false,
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
        self.reported_muted = false;
        self.current_format = None;
        if self.owns_output {
            self.control.set_active(false);
        }
    }

    fn release_output(&mut self) {
        if self.owns_output {
            self.close_output();
            self.transport.release(&self.owner);
            self.owns_output = false;
            self.publish_status();
        }
    }
}

impl Drop for ShellumiRdpsndHandler {
    fn drop(&mut self) {
        self.release_output();
    }
}

impl RdpsndClientHandler for ShellumiRdpsndHandler {
    fn get_flags(&self) -> AudioFormatFlags {
        AudioFormatFlags::empty()
    }

    fn channel_started(&mut self) {
        debug!(transport = ?self.transport, "RDP audio channel opened");
    }

    fn protocol_data(&mut self, bytes: usize) {
        if !self.saw_protocol_data {
            self.saw_protocol_data = true;
            debug!(transport = ?self.transport, bytes, "RDP audio received first channel message");
        }
    }

    fn formats_negotiated(&mut self, version: Version, offered: usize, matched: usize) {
        if matched == 0 {
            warn!(transport = ?self.transport, version = ?version, offered, "RDP audio found no compatible formats");
        } else {
            debug!(transport = ?self.transport, version = ?version, offered, matched, "RDP audio formats negotiated");
        }
    }

    fn get_formats(&self) -> &[AudioFormat] {
        trace!(
            format_count = PCM_FORMATS.len(),
            "RDP audio advertising supported PCM formats"
        );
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
        if !self.owns_output {
            if !self.transport.claim(&self.owner) {
                return;
            }
            self.owns_output = true;
        }
        if self.current_format != Some(format_no) {
            self.close_output();
            self.current_format = Some(format_no);
            trace!(
                transport = ?self.transport,
                format_no,
                sample_rate = format.n_samples_per_sec,
                channels = format.n_channels,
                bits_per_sample = format.bits_per_sample,
                "RDP audio received first valid PCM packet for selected format"
            );
            self.control
                .set_negotiated_format("PCM", format.n_samples_per_sec, format.n_channels);
            self.last_status_sent = Instant::now() - AUDIO_STATUS_THROTTLE;
        }
        self.control.record_wave(data.len());
        // A muted session need not open an output device; unmuting lets the next wave start it.
        if !self.tried_playback && !self.control.is_muted() {
            self.tried_playback = true;
            trace!("RDP audio starting native playback worker");
            match NativePlayback::spawn(format, self.control.clone(), self.worker_tx.clone()) {
                Ok(playback) => self.playback = Some(playback),
                Err(error) => warn!(%error, "Could not start RDP audio playback worker"),
            }
        }
        if !self.tried_playback && !self.reported_muted && self.control.is_muted() {
            self.reported_muted = true;
            trace!("RDP audio received PCM but is waiting for local unmute");
        }
        if let Some(playback) = &self.playback {
            // Keep the RDP worker responsive if the local device is slow or fails.
            match playback.samples.try_send(data.into_owned()) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full(_)) => {
                    self.queue_full = self.queue_full.saturating_add(1)
                }
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    self.queue_disconnected = self.queue_disconnected.saturating_add(1)
                }
            }
        }
        if self.last_status_sent.elapsed() >= AUDIO_STATUS_THROTTLE {
            self.last_status_sent = Instant::now();
            if self.queue_full != 0 || self.queue_disconnected != 0 {
                let full = std::mem::take(&mut self.queue_full);
                let disconnected = std::mem::take(&mut self.queue_disconnected);
                trace!(
                    full,
                    disconnected,
                    "RDP audio dropped packets at native output queue"
                );
            }
            self.publish_status();
        }
    }

    fn set_volume(&mut self, volume: VolumePdu) {
        if !self.owns_output {
            return;
        }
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
        debug!(transport = ?self.transport, "Closing RDP native audio output");
        self.release_output();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reliable_dynamic_audio_negotiates_and_receives_pcm_without_duplicate_playback() {
        use ironrdp_core::{encode_vec, Decode, ReadCursor};
        use ironrdp_rdpsnd::pdu::{
            ClientAudioOutputPdu, ServerAudioFormatPdu, ServerAudioOutputPdu, TrainingPdu, Wave2Pdu,
        };

        let control = ShellumiRdpsndControl::default();
        // Test the wire path and accounting without a native device.
        control.set_muted(true);
        let (tx, _rx) = async_channel::bounded(8);
        let owner = PlaybackOwner::default();
        let mut dynamic = DynamicPlayback::new(control.clone(), tx.clone(), owner.clone());
        assert_eq!(dynamic.channel_name(), "AUDIO_PLAYBACK_DVC");
        assert!(dynamic.start(9).unwrap().is_empty());

        let formats = encode_vec(&ServerAudioOutputPdu::AudioFormat(ServerAudioFormatPdu {
            version: Version::V8,
            formats: vec![PCM_FORMATS[0].clone()],
        }))
        .unwrap();
        let replies = dynamic.process(9, &formats).unwrap();
        assert_eq!(replies.len(), 2);
        let reply = encode_vec(replies[0].as_ref()).unwrap();
        let ClientAudioOutputPdu::AudioFormat(accepted) =
            ClientAudioOutputPdu::decode(&mut ReadCursor::new(&reply)).unwrap()
        else {
            panic!("expected the unframed audio format reply");
        };
        assert_eq!(accepted.formats, vec![PCM_FORMATS[0].clone()]);
        assert_eq!(accepted.dgram_port, 0);

        let training = encode_vec(&ServerAudioOutputPdu::Training(TrainingPdu {
            timestamp: 2,
            data: Vec::new(),
        }))
        .unwrap();
        assert_eq!(dynamic.process(9, &training).unwrap().len(), 1);

        let samples = vec![0; usize::from(PCM_FORMATS[0].n_block_align)];
        let wave = encode_vec(&ServerAudioOutputPdu::Wave2(Wave2Pdu {
            timestamp: 3,
            format_no: 0,
            block_no: 1,
            audio_timestamp: 3,
            data: Cow::Borrowed(&samples),
        }))
        .unwrap();
        assert_eq!(dynamic.process(9, &wave).unwrap().len(), 1);
        assert_eq!(control.packets_received(), 1);
        assert!(!control.is_active());

        let mut fallback = ShellumiRdpsndHandler::for_transport(
            control.clone(),
            tx,
            owner,
            PlaybackTransport::Static,
        );
        fallback.wave(0, 3, Cow::Borrowed(&samples));
        assert_eq!(control.packets_received(), 1);
        dynamic.close(9);
        fallback.wave(0, 4, Cow::Borrowed(&samples));
        assert_eq!(control.packets_received(), 2);
        assert!(dynamic.start(10).unwrap().is_empty());
        assert_eq!(dynamic.process(10, &formats).unwrap().len(), 2);
    }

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
    fn playback_converts_remote_mono_to_local_stereo_float_at_a_different_rate() {
        let (tx, receiver) = mpsc::channel();
        tx.send([0_i16.to_le_bytes(), 16_384_i16.to_le_bytes()].concat())
            .unwrap();
        tx.send([0_i16.to_le_bytes(), (-16_384_i16).to_le_bytes()].concat())
            .unwrap();
        let mut reader = PlaybackBuffer::new(receiver, &pcm_format(22_050, 1), 44_100);
        let mut first = [f32::NAN; 4];
        assert!(reader.fill(&mut first, 2, false, 100));
        assert_eq!(first, [0.0, 0.0, 0.25, 0.25]);
        let mut next = [f32::NAN; 10];
        assert!(reader.fill(&mut next, 2, false, 50));
        assert_eq!(
            next,
            [0.25, 0.25, 0.125, 0.125, 0.0, 0.0, -0.125, -0.125, -0.25, -0.25]
        );
    }

    #[test]
    fn playback_downmixes_stereo_and_uses_device_silence_for_mute_and_underruns() {
        let (tx, receiver) = mpsc::channel();
        tx.send([16_384_i16.to_le_bytes(), 0_i16.to_le_bytes()].concat())
            .unwrap();
        let mut reader = PlaybackBuffer::new(receiver, &pcm_format(48_000, 2), 48_000);
        let mut output = [u16::MAX; 3];
        assert!(reader.fill(&mut output, 1, false, 100));
        assert_eq!(output, [40_960, 32_768, 32_768]);

        tx.send([0_i16.to_le_bytes(), 16_384_i16.to_le_bytes()].concat())
            .unwrap();
        assert!(reader.fill(&mut output, 1, true, 100));
        assert_eq!(output, [32_768; 3]);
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
