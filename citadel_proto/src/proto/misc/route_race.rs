//! Racing a server's WebTransport route against its WebSocket, as part 5.4 of the R6 plan says:
//! WebTransport first; the WebSocket when WebTransport fails, or when it has not connected
//! within its head start; the first to connect wins and the other is dropped, which cancels it.
//!
//! "Connected" is the transport's own handshake: for WebTransport, TLS verified for the URL's
//! host and the session's CONNECT answered, which a captive portal cannot fake.
//!
//! Pure over the two dials: the platform supplies them, so the same race runs natively and in a
//! browser, and its tests run in-process.

use std::future::Future;
use std::io;
use std::pin::pin;
use std::time::Duration;

use futures::future::{select, Either};

/// Which route a connection took.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Route {
    WebTransport,
    WebSocket,
}

/// Runs the race. `websocket` is only called if WebTransport fails or outlasts `head_start`.
pub(crate) async fn race<S, WtDial, WsDial, MkWs>(
    webtransport: WtDial,
    websocket: MkWs,
    head_start: Duration,
) -> io::Result<(S, Route)>
where
    WtDial: Future<Output = io::Result<S>>,
    WsDial: Future<Output = io::Result<S>>,
    MkWs: FnOnce() -> WsDial,
{
    let mut webtransport = pin!(webtransport);
    let head_start = pin!(citadel_io::time::sleep(head_start));
    let wt_error = match select(webtransport.as_mut(), head_start).await {
        Either::Left((Ok(stream), _)) => return Ok((stream, Route::WebTransport)),
        Either::Left((Err(err), _)) => err,
        Either::Right(((), _)) => {
            let websocket = pin!(websocket());
            return match select(webtransport, websocket).await {
                Either::Left((Ok(stream), _)) => Ok((stream, Route::WebTransport)),
                Either::Right((Ok(stream), _)) => Ok((stream, Route::WebSocket)),
                Either::Left((Err(wt_error), websocket)) => websocket
                    .await
                    .map(|stream| (stream, Route::WebSocket))
                    .map_err(|ws_error| both_failed(&wt_error, &ws_error)),
                Either::Right((Err(ws_error), webtransport)) => webtransport
                    .await
                    .map(|stream| (stream, Route::WebTransport))
                    .map_err(|wt_error| both_failed(&wt_error, &ws_error)),
            };
        }
    };
    websocket()
        .await
        .map(|stream| (stream, Route::WebSocket))
        .map_err(|ws_error| both_failed(&wt_error, &ws_error))
}

fn both_failed(webtransport: &io::Error, websocket: &io::Error) -> io::Error {
    io::Error::new(
        websocket.kind(),
        format!("WebTransport failed ({webtransport}) and so did the WebSocket ({websocket})"),
    )
}
