//! Transport selection and connection options.

use std::sync::Arc;
use std::time::Duration;

use crate::edge::RemoteConfiguration;

/// The transport used for a tunnel connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// QUIC only.
    #[cfg(quic_any)]
    Quic,
    /// HTTP/2 only.
    #[cfg(feature = "h2-edge")]
    H2,
    /// Start with QUIC and fall back to HTTP/2 after repeated QUIC failures.
    #[cfg(all(quic_any, feature = "h2-edge"))]
    Auto,
}

/// cloudflared's HTTP/2 server (Go `x/net/http2`) advertises 1 MiB windows.
const DEFAULT_H2_WINDOW: u32 = 1 << 20;

/// Options controlling how a tunnel connects to the edge.
#[derive(Clone)]
pub struct EdgeOptions {
    /// Transport selection policy.
    pub transport: Transport,
    /// Edge region override (`--region`); `None` uses the default SRV lookup.
    pub region: Option<String>,
    /// Edge IP version: `"4"` or `"6"` restricts connections to that
    /// family. Anything else, including `None` and `"auto"`, uses both with
    /// Happy Eyeballs (RFC 8305): the family the resolver lists first is
    /// tried first and the other joins after 250 ms if it has not connected.
    pub edge_ip_version: Option<String>,
    /// PEM-encoded CA certificates appended to the edge's available system
    /// PEM bundle and bundled Cloudflare origin roots. Does not affect the
    /// quick-tunnel HTTPS API's bundled web PKI roots.
    pub ca_cert_pem: Option<Vec<u8>>,
    /// JSON configuration pushed to the edge via `updateLocalConfiguration`
    /// for locally-managed tunnels.
    pub configuration_json: Vec<u8>,
    /// Per-connection establishment timeout.
    pub connect_timeout: Duration,
    /// Base reconnect delay between failed attempts (exponential backoff).
    /// Cloudflared's base is 1 second.
    pub backoff: Duration,
    /// Timeout budget for transport unregister/drain/close attempts, not an
    /// overall shutdown deadline. Remaining library-owned serving tasks are
    /// aborted and joined; completion of every request is not guaranteed.
    pub grace_period: Duration,
    /// QUIC failures before `Transport::Auto` falls back to HTTP/2.
    /// Cloudflared's default retry count is 5.
    pub maximum_quic_failures: u8,
    /// HTTP/2 flow-control window, in bytes, advertised to the edge for each
    /// stream. It bounds how much request data (uploads through the tunnel)
    /// the edge may send per round trip. Defaults to cloudflared's 1 MiB;
    /// the HTTP/2 protocol default of 65,535 caps upload throughput at
    /// roughly one window per round trip.
    pub h2_stream_window: u32,
    /// HTTP/2 flow-control window, in bytes, advertised to the edge for the
    /// whole connection, shared by all streams. Defaults to cloudflared's
    /// 1 MiB.
    pub h2_connection_window: u32,
    /// Called with each configuration the edge pushes for a
    /// remotely-managed tunnel (e.g. the hostnames routed to it).
    pub on_remote_configuration: Option<Arc<dyn Fn(RemoteConfiguration) + Send + Sync>>,
    /// Called when the connection has successfully registered with the edge.
    pub on_connected: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl std::fmt::Debug for EdgeOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EdgeOptions")
            .field("transport", &self.transport)
            .field("region", &self.region)
            .field("edge_ip_version", &self.edge_ip_version)
            .field("ca_cert_pem", &self.ca_cert_pem)
            .field("configuration_json", &self.configuration_json)
            .field("connect_timeout", &self.connect_timeout)
            .field("backoff", &self.backoff)
            .field("grace_period", &self.grace_period)
            .field("maximum_quic_failures", &self.maximum_quic_failures)
            .field("h2_stream_window", &self.h2_stream_window)
            .field("h2_connection_window", &self.h2_connection_window)
            .field(
                "on_remote_configuration",
                &self.on_remote_configuration.as_ref().map(|_| "<callback>"),
            )
            .field(
                "on_connected",
                &self.on_connected.as_ref().map(|_| "<callback>"),
            )
            .finish()
    }
}

impl Default for EdgeOptions {
    fn default() -> Self {
        Self {
            transport: default_transport(),
            region: None,
            edge_ip_version: None,
            ca_cert_pem: None,
            configuration_json: default_configuration_json().into(),
            connect_timeout: Duration::from_secs(15),
            backoff: Duration::from_secs(1),
            grace_period: Duration::from_secs(30),
            maximum_quic_failures: 5,
            h2_stream_window: DEFAULT_H2_WINDOW,
            h2_connection_window: DEFAULT_H2_WINDOW,
            on_remote_configuration: None,
            on_connected: None,
        }
    }
}

/// The default transport depends on which edge transports are enabled: auto
/// when both are, otherwise the only enabled one.
#[cfg(all(quic_any, feature = "h2-edge"))]
fn default_transport() -> Transport {
    Transport::Auto
}

#[cfg(all(quic_any, not(feature = "h2-edge")))]
fn default_transport() -> Transport {
    Transport::Quic
}

#[cfg(all(not(quic_any), feature = "h2-edge"))]
fn default_transport() -> Transport {
    Transport::H2
}

/// The default local configuration payload, matching the shape cloudflared
/// sends for a quick tunnel (a single catch-all ingress rule).
pub fn default_configuration_json() -> &'static str {
    r#"{"ingress":[{"hostname":"","service":"http://127.0.0.1:8080"}],"warp-routing":{}}"#
}

/// Applies the transport selection policy after `quic_failures` failures.
#[cfg(quic_any)]
#[cfg_attr(not(feature = "h2-edge"), allow(unused_variables))]
pub(crate) fn select_transport(
    requested: Transport,
    quic_failures: u8,
    maximum_quic_failures: u8,
) -> Transport {
    match requested {
        #[cfg(quic_any)]
        Transport::Quic => Transport::Quic,
        #[cfg(feature = "h2-edge")]
        Transport::H2 => Transport::H2,
        #[cfg(all(quic_any, feature = "h2-edge"))]
        Transport::Auto => {
            if quic_failures >= maximum_quic_failures {
                Transport::H2
            } else {
                Transport::Quic
            }
        }
    }
}

/// Without QUIC there is only the HTTP/2 transport to select.
#[cfg(not(quic_any))]
pub(crate) fn select_transport(
    requested: Transport,
    _quic_failures: u8,
    _maximum_quic_failures: u8,
) -> Transport {
    match requested {
        Transport::H2 => Transport::H2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(quic_any)]
    #[test]
    fn quic_only_transport_never_falls_back() {
        assert_eq!(select_transport(Transport::Quic, 100, 5), Transport::Quic);
    }

    #[cfg(all(quic_any, feature = "h2-edge"))]
    #[test]
    fn auto_falls_back_after_maximum_failures() {
        assert_eq!(select_transport(Transport::Auto, 0, 5), Transport::Quic);
        assert_eq!(select_transport(Transport::Auto, 4, 5), Transport::Quic);
        assert_eq!(select_transport(Transport::Auto, 5, 5), Transport::H2);
        assert_eq!(select_transport(Transport::Auto, 9, 5), Transport::H2);
    }

    #[cfg(feature = "h2-edge")]
    #[test]
    fn h2_stays_h2() {
        assert_eq!(select_transport(Transport::H2, 0, 5), Transport::H2);
    }

    #[cfg(all(quic_any, feature = "h2-edge"))]
    #[test]
    fn default_transport_is_auto_when_both_edges_enabled() {
        assert_eq!(EdgeOptions::default().transport, Transport::Auto);
    }

    #[cfg(all(quic_any, not(feature = "h2-edge")))]
    #[test]
    fn default_transport_is_quic_without_h2() {
        assert_eq!(EdgeOptions::default().transport, Transport::Quic);
    }

    #[cfg(all(not(quic_any), feature = "h2-edge"))]
    #[test]
    fn default_transport_is_h2_without_quic() {
        assert_eq!(EdgeOptions::default().transport, Transport::H2);
    }

    #[test]
    fn default_backoff_matches_cloudflared() {
        assert_eq!(EdgeOptions::default().backoff, Duration::from_secs(1));
        assert_eq!(EdgeOptions::default().maximum_quic_failures, 5);
    }
}
