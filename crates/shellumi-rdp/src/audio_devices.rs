//! An empty RDPDR handshake for audio-only sessions. This channel cannot share devices.

use ironrdp_core::{impl_as_any, ReadCursor};
use ironrdp_pdu::{decode_err, gcc::ChannelName, PduResult};
use ironrdp_rdpdr::pdu::{efs::ClientDeviceListAnnounce, PacketId, RdpdrPdu, SharedHeader};
use ironrdp_rdpdr::{NoopRdpdrBackend, Rdpdr};
use ironrdp_svc::{SvcClientProcessor, SvcMessage, SvcProcessor};

#[derive(Debug)]
pub(crate) struct AudioDeviceCompanion {
    inner: Rdpdr,
    confirmed: bool,
    logged_on: bool,
}

impl AudioDeviceCompanion {
    pub(crate) fn new() -> Self {
        Self {
            inner: Rdpdr::new(Box::new(NoopRdpdrBackend), "Shellumi".into()),
            confirmed: false,
            logged_on: false,
        }
    }
}

impl_as_any!(AudioDeviceCompanion);

impl SvcProcessor for AudioDeviceCompanion {
    fn channel_name(&self) -> ChannelName {
        Rdpdr::NAME
    }

    fn process(&mut self, payload: &[u8]) -> PduResult<Vec<SvcMessage>> {
        let packet = SharedHeader::decode(&mut ReadCursor::new(payload))
            .map_err(|error| decode_err!(error))?
            .packet_id;
        match packet {
            PacketId::CoreServerAnnounce => {
                self.confirmed = false;
                self.logged_on = false;
                tracing::debug!("RDP audio device companion received server announce");
                self.inner.process(payload)
            }
            PacketId::CoreServerCapability => self.inner.process(payload),
            PacketId::CoreClientidConfirm | PacketId::CoreUserLoggedon => {
                let mut replies = self.inner.process(payload)?;
                let sent = if packet == PacketId::CoreClientidConfirm {
                    &mut self.confirmed
                } else {
                    &mut self.logged_on
                };
                if !*sent {
                    *sent = true;
                    // Complete protocol initialization without announcing a single device.
                    replies.push(SvcMessage::from(RdpdrPdu::ClientDeviceListAnnounce(
                        ClientDeviceListAnnounce {
                            device_list: Vec::new(),
                        },
                    )));
                    tracing::debug!(?packet, "RDP audio device companion announced zero devices");
                }
                Ok(replies)
            }
            // This channel never forwards device traffic to the operating system.
            _ => Ok(Vec::new()),
        }
    }
}

impl SvcClientProcessor for AudioDeviceCompanion {}

#[cfg(test)]
mod tests {
    use super::*;
    use ironrdp_core::encode_vec;
    use ironrdp_rdpdr::pdu::efs::{VersionAndIdPdu, VersionAndIdPduKind};

    #[test]
    fn audio_companion_completes_handshake_without_redirecting_devices() {
        let mut channel = AudioDeviceCompanion::new();
        assert_eq!(channel.channel_name(), Rdpdr::NAME);
        let version_pdu = |kind| {
            encode_vec(&RdpdrPdu::VersionAndIdPdu(VersionAndIdPdu {
                version_major: 1,
                version_minor: 12,
                client_id: 1,
                kind,
            }))
            .unwrap()
        };
        assert_eq!(
            channel
                .process(&version_pdu(VersionAndIdPduKind::ServerAnnounceRequest))
                .unwrap()
                .len(),
            2
        );
        let confirm = version_pdu(VersionAndIdPduKind::ServerClientIdConfirm);
        let logon = encode_vec(&RdpdrPdu::UserLoggedon).unwrap();
        for input in [&confirm, &logon] {
            let replies = channel.process(input).unwrap();
            assert_eq!(replies.len(), 1);
            let data = replies[0].encode_unframed_pdu().unwrap();
            let mut cursor = ReadCursor::new(&data);
            let header = SharedHeader::decode(&mut cursor).unwrap();
            assert_eq!(header.packet_id, PacketId::CoreDevicelistAnnounce);
            assert_eq!(cursor.remaining(), &[0; 4]);
            assert!(channel.process(input).unwrap().is_empty());
        }
    }
}
