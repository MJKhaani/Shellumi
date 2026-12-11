# Shellumi patch to IronRDP RDPSND 0.9.0

Source: crates.io `ironrdp-rdpsnd` 0.9.0, IronRDP revision
`11a0810cfbbabd8b8023875a05e3041216d4b01b`, crate `crates/ironrdp-rdpsnd`.
Original licenses are included. The local patch is restricted to `src/client.rs`.

Preserve the mapping from the negotiated client reply list to the audio handler's
complete list. [MS-RDPEA §3.1.1.2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpea/7df64d93-7594-4035-978d-229f2b15f1bc)
defines the wave format number as an index into the client reply, not the
server or handler list. Discard unnegotiated indices; report negotiation metadata
without logging remote sample bytes. The Shellumi wire regression is in
`crates/shellumi-rdp/tests/sound_tests.rs`. Remove this patch once a compatible
upstream release handles negotiated indices correctly.
