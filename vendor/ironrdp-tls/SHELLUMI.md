# Shellumi vendoring note

Source: ironrdp-tls 0.2.2, Devolutions/IronRDP, MIT OR Apache-2.0. This patch
adds a one-upgrade, task-scoped WebPKI peer verification hook used by shared
RDP. Other callers keep the upstream behavior. The hook never falls back to
the legacy verifier after verification failure and does not enable key logging
or resumption in the verified scope. Track upstream APIs that can accept a
verified TLS client config and remove this patch when they are supported.
