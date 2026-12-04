//! For the heal tests: a kernel that shows the test each step of its session's heal
//! (`NodeResult::LinkHeal`) and otherwise behaves as the kernel it wraps.

use citadel_io::tokio::sync::mpsc::UnboundedSender;
use citadel_sdk::prelude::*;

/// A kernel that shows its heal steps to the test and hands everything to `inner`.
pub struct Observed<K> {
    pub inner: K,
    pub steps: UnboundedSender<LinkHealEvent>,
}

#[async_trait]
impl<K: NetKernel<StackedRatchet>> NetKernel<StackedRatchet> for Observed<K> {
    fn load_remote(&mut self, remote: NodeRemote<StackedRatchet>) -> Result<(), NetworkError> {
        self.inner.load_remote(remote)
    }

    async fn on_start(&self) -> Result<(), NetworkError> {
        self.inner.on_start().await
    }

    async fn on_node_event_received(
        &self,
        message: NodeResult<StackedRatchet>,
    ) -> Result<(), NetworkError> {
        if let NodeResult::LinkHeal(event) = &message {
            self.steps
                .send(event.clone())
                .expect("the test stopped listening");
        }
        self.inner.on_node_event_received(message).await
    }

    async fn on_stop(&mut self) -> Result<(), NetworkError> {
        self.inner.on_stop().await
    }
}
