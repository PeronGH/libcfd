//! Happy Eyeballs (RFC 8305) across the IPv6 and IPv4 edge addresses.

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use crate::error::Result;

/// RFC 8305's recommended Connection Attempt Delay.
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// Groups `addresses` into attempts holding one address per IP family,
/// keeping each family's order and leading with the family listed first.
/// Addresses of a single family become one attempt each.
pub(crate) fn pair_families(
    addresses: impl IntoIterator<Item = SocketAddr>,
) -> Vec<(SocketAddr, Option<SocketAddr>)> {
    let mut addresses = addresses.into_iter().peekable();
    let Some(lead_is_ipv4) = addresses.peek().map(SocketAddr::is_ipv4) else {
        return Vec::new();
    };
    let (lead, other): (Vec<_>, Vec<_>) =
        addresses.partition(|address| address.is_ipv4() == lead_is_ipv4);
    let mut other = other.into_iter();
    let mut attempts: Vec<_> = lead
        .into_iter()
        .map(|address| (address, other.next()))
        .collect();
    attempts.extend(other.map(|address| (address, None)));
    attempts
}

/// Connects to `first`, starting `second` alongside it once `first` has
/// spent the attempt delay without finishing, and returns whichever
/// succeeds first together with its address. If both fail, returns the
/// later failure. The losing attempt is dropped.
pub(crate) async fn race<T, F, Fut>(
    first: SocketAddr,
    second: Option<SocketAddr>,
    connect: F,
) -> (SocketAddr, Result<T>)
where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let Some(second) = second else {
        return (first, connect(first).await);
    };
    let primary = connect(first);
    let fallback = async {
        tokio::time::sleep(ATTEMPT_DELAY).await;
        connect(second).await
    };
    tokio::pin!(primary, fallback);
    tokio::select! {
        biased;
        result = &mut primary => match result {
            Ok(connection) => (first, Ok(connection)),
            Err(e) => {
                tracing::debug!(address = %first, "edge connection attempt failed: {e}");
                (second, fallback.await)
            }
        },
        result = &mut fallback => match result {
            Ok(connection) => (second, Ok(connection)),
            Err(e) => {
                tracing::debug!(address = %second, "edge connection attempt failed: {e}");
                (first, primary.await)
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;

    fn v4(last: u8) -> SocketAddr {
        SocketAddr::from(([198, 51, 100, last], 7844))
    }

    fn v6(last: u16) -> SocketAddr {
        SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, last], 7844))
    }

    #[test]
    fn pairs_one_address_per_family_leading_with_the_first_listed() {
        assert_eq!(
            pair_families([v6(1), v6(2), v4(1), v4(2), v4(3)]),
            [(v6(1), Some(v4(1))), (v6(2), Some(v4(2))), (v4(3), None)]
        );
        assert_eq!(
            pair_families([v4(1), v4(2)]),
            [(v4(1), None), (v4(2), None)]
        );
        assert!(pair_families([]).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn falls_back_to_the_other_family_when_the_first_stalls_or_fails() {
        let stalled = |address: SocketAddr| async move {
            if address == v6(1) {
                std::future::pending::<()>().await;
            }
            Ok(address)
        };
        let started = tokio::time::Instant::now();
        let (address, result) = race(v6(1), Some(v4(1)), stalled).await;
        assert_eq!((address, result.unwrap()), (v4(1), v4(1)));
        assert_eq!(started.elapsed(), ATTEMPT_DELAY);

        let refused = |address: SocketAddr| async move {
            if address == v6(1) {
                return Err(Error::h2("refused"));
            }
            Ok(address)
        };
        let (address, result) = race(v6(1), Some(v4(1)), refused).await;
        assert_eq!((address, result.unwrap()), (v4(1), v4(1)));
    }

    #[tokio::test(start_paused = true)]
    async fn prefers_the_first_address_when_it_connects_in_time() {
        let prompt = |address: SocketAddr| async move {
            tokio::time::sleep(ATTEMPT_DELAY / 2).await;
            Ok(address)
        };
        let (address, result) = race(v6(1), Some(v4(1)), prompt).await;
        assert_eq!((address, result.unwrap()), (v6(1), v6(1)));
    }
}
