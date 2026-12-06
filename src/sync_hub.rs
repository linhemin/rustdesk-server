use hbb_common::tokio::sync::broadcast;
use serde_derive::{Deserialize, Serialize};
use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};

const SYNC_CHANNEL_CAPACITY: usize = 256;

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncEvent {
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_guid: Option<String>,
    pub event_type: String,
    pub revision: i64,
    pub payload: Value,
    pub timestamp: i64,
}

#[derive(Clone)]
pub struct SyncHub {
    tx: broadcast::Sender<SyncEvent>,
}

impl Default for SyncHub {
    fn default() -> Self {
        Self::new()
    }
}

impl SyncHub {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(SYNC_CHANNEL_CAPACITY);
        Self { tx }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<SyncEvent> {
        self.tx.subscribe()
    }

    pub fn publish_user_event(
        &self,
        user_guid: &str,
        event_type: &str,
        revision: i64,
        payload: Value,
    ) {
        let event = SyncEvent {
            scope: "user".to_owned(),
            user_guid: Some(user_guid.to_owned()),
            event_type: event_type.to_owned(),
            revision,
            payload,
            timestamp: now_millis(),
        };
        let _ = self.tx.send(event);
    }

    pub fn publish_global_event(&self, event_type: &str, payload: Value) {
        let event = SyncEvent {
            scope: "global".to_owned(),
            user_guid: None,
            event_type: event_type.to_owned(),
            revision: 0,
            payload,
            timestamp: now_millis(),
        };
        let _ = self.tx.send(event);
    }
}
