//! Volatile observations expire independently of durable delivery facts.
use crate::participant::{ParticipantError, Result};
use serde_json::{json, Value};
use std::time::{Duration, Instant};
#[derive(Clone)]
pub(crate) struct Presence {
    pub version: u64,
    host: Value,
    pub host_at: Option<Instant>,
    pub host_uploaded_at: Option<Instant>,
    keys: Value,
    pub keys_at: Option<Instant>,
    pub keys_uploaded_at: Option<Instant>,
    /// The service confirmed this exact key head and will report a change.
    pub keys_held_until: Option<Instant>,
}
impl Default for Presence {
    fn default() -> Self {
        Self {
            version: 0,
            host: json!({"mode":"PROGRAM","ready":false,"execution_state":"UNKNOWN"}),
            host_at: None,
            host_uploaded_at: None,
            keys: json!({"state":"UNKNOWN","key_id":null,"epoch":null}),
            keys_at: None,
            keys_uploaded_at: None,
            keys_held_until: None,
        }
    }
}
impl Presence {
    #[cfg(test)]
    pub fn host(&mut self, value: Value) -> Result<()> {
        self.host_observed(value, Instant::now())
    }
    pub fn host_observed(&mut self, value: Value, observed_at: Instant) -> Result<()> {
        if observed_at > Instant::now()
            || value.as_object().is_none_or(|o| o.len() != 3)
            || !matches!(
                value["mode"].as_str(),
                Some("LIVE" | "IDLE_ONLY" | "QUEUED_ONLY" | "PROGRAM")
            )
            || !value["ready"].is_boolean()
            || !matches!(
                value["execution_state"].as_str(),
                Some("IDLE" | "BUSY" | "WAITING_APPROVAL" | "UNKNOWN" | "OFFLINE")
            )
        {
            return Err(ParticipantError::local(
                "HOST_PRESENCE_INVALID",
                "HOST_OBSERVATION",
            ));
        }
        // Refresh the observation's actual time without forcing a network
        // pulse for an unchanged, still-current host probe. A real state or
        // freshness transition must be advertised immediately.
        let now = Instant::now();
        let was_current = self.host_at.is_some_and(|at| now.duration_since(at) < Duration::from_secs(10));
        let is_current = now.duration_since(observed_at) < Duration::from_secs(10);
        if self.host != value || was_current != is_current {
            self.version = self.version.saturating_add(1);
        }
        self.host = value;
        self.host_at = Some(observed_at);
        Ok(())
    }
    pub fn keys(&mut self, value: Value) {
        let ready = matches!(value["state"].as_str(), Some("READY" | "NOT_REQUIRED"));
        if self.keys != value || (ready && !self.keys_current()) {
            self.version = self.version.saturating_add(1);
        }
        self.keys = value;
        self.keys_held_until = None;
        self.keys_at = Some(Instant::now());
    }
    pub fn confirms_key_head(&self, hint: &Value) -> bool {
        let Some(hint) = hint.as_object() else { return false; };
        match self.keys["state"].as_str() {
            Some("READY") => hint.get("usable").and_then(Value::as_bool) == Some(true)
                && hint.get("key_id") == self.keys.get("key_id")
                && hint.get("epoch") == self.keys.get("epoch"),
            Some("NOT_REQUIRED") => hint.get("key_id").is_some_and(Value::is_null)
                && hint.get("epoch").is_some_and(Value::is_null),
            _ => false,
        }
    }
    pub fn confirms_key_proof(&self, hint: &Value) -> bool {
        let Some(digest) = hint.get("intent_digest") else { return false; };
        if Some(digest) != self.keys.get("intent_digest") { return false; }
        match self.keys["state"].as_str() {
            Some("READY") => digest.is_string() && hint["usable"] == true
                && ((hint.get("key_id").is_none() && hint.get("epoch").is_none())
                    || self.confirms_key_head(hint)),
            Some("NOT_REQUIRED") => digest.is_null()
                && ((hint.get("key_id").is_none()
                    && hint.get("epoch").is_none()
                    && hint.get("usable").and_then(Value::as_bool) == Some(false))
                    || self.confirms_key_head(hint)),
            _ => false,
        }
    }
    pub fn key_id(&self) -> Option<&str> {
        self.keys["key_id"].as_str()
    }
    /// Schedule against the actual observation last uploaded, not the latest
    /// local probe. Renew before the service's10s host /15s key expiry, leaving
    /// 1s for dispatch and IO. Once the newest observation is uploaded, an old
    /// deadline cannot cause an immediate-pulse loop.
    fn pending_upload_deadline(&self) -> Option<Instant> {
        [
            (self.host_uploaded_at, self.host_at, 9),
            (self.keys_uploaded_at, self.keys_at, 14),
        ]
        .into_iter()
        .filter_map(|(uploaded, current, seconds)| {
            let (uploaded, current) = (uploaded?, current?);
            (current > uploaded).then_some(uploaded + Duration::from_secs(seconds))
        })
        .min()
    }
    pub fn next_pulse(&self, regular: Instant) -> Instant {
        self.pending_upload_deadline().map_or(regular, |deadline| deadline.min(regular))
    }
    pub fn upload_due(&self, now: Instant) -> bool {
        self.pending_upload_deadline().is_some_and(|deadline| deadline <= now)
    }
    pub fn uploaded(&mut self, snapshot: &Self) {
        self.host_uploaded_at = snapshot.host_at;
        self.keys_uploaded_at = snapshot.keys_at;
    }
    fn age(at: Option<Instant>) -> u64 {
        at.map(|at| at.elapsed().as_millis().min(60000) as u64)
            .unwrap_or(60000)
    }
    fn key_age(&self) -> u64 {
        let raw = Self::age(self.keys_at);
        let now = Instant::now();
        match self.keys_held_until.filter(|until| *until > now) {
            Some(until) => {
                let held_age = Duration::from_secs(15)
                    .saturating_sub(until.saturating_duration_since(now))
                    .as_millis() as u64;
                raw.min(held_age)
            }
            None => raw,
        }
    }
    pub fn wire(&self, destination: &str, ordered_ready: bool) -> Value {
        json!({"mode":self.host["mode"],"host_ready":self.host["ready"],"host_execution":self.host["execution_state"],"host_age_ms":Self::age(self.host_at),"key_state":self.keys["state"],"key_code":self.keys["code"],"key_id":self.keys["key_id"],"key_epoch":self.keys["epoch"],"key_age_ms":self.key_age(),"ordered_ready":ordered_ready,"destination_digest":destination})
    }
    pub fn local(&self) -> Value {
        json!({"host":self.host,"host_current":self.host_at.is_some_and(|t|t.elapsed()<Duration::from_secs(10)),"body_key":self.keys,"key_current":self.keys_current(),"model_response":"NOT_ATTESTED"})
    }
    pub fn keys_current(&self) -> bool {
        self.keys_at.is_some_and(|at| at.elapsed() < Duration::from_secs(15))
            || self.keys_held_until.is_some_and(|until| until > Instant::now())
    }
    pub fn host_current(&self) -> bool {
        self.host_at.is_some_and(|at| at.elapsed() < Duration::from_secs(10))
    }
    pub fn current_host_ready(&self) -> bool {
        self.host["ready"] == true && self.host_at.is_some_and(|at| at.elapsed() < Duration::from_secs(10))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn key_proof_requires_the_exact_digest_and_consistent_optional_epoch() {
        let mut p = Presence::default();
        p.keys(json!({"state":"READY","key_id":"a","epoch":1,"intent_digest":"same"}));
        let mut hint = json!({"usable":true,"intent_digest":"same"});
        assert!(p.confirms_key_proof(&hint));
        hint["epoch"] = json!(1);
        assert!(!p.confirms_key_proof(&hint));
        hint["key_id"] = json!("a");
        assert!(p.confirms_key_proof(&hint));
        hint["epoch"] = json!(2);
        assert!(!p.confirms_key_proof(&hint));
        hint["epoch"] = json!(1);
        hint["intent_digest"] = json!("changed");
        assert!(!p.confirms_key_proof(&hint));
        hint["intent_digest"] = json!("same");
        hint["usable"] = json!(false);
        assert!(!p.confirms_key_proof(&hint));
    }
    #[test]
    fn freshness_is_not_renewed_by_serializing_or_observing_old_facts() {
        let mut p = Presence::default();
        assert_eq!(p.wire("d", true)["host_age_ms"], 60000);
        p.host(json!({"mode":"LIVE","ready":true,"execution_state":"IDLE"}))
            .unwrap();
        p.keys(json!({"state":"READY","key_id":"K","epoch":1}));
        p.host_at = Some(Instant::now() - Duration::from_secs(11));
        p.keys_at = Some(Instant::now() - Duration::from_secs(16));
        assert_eq!(p.local()["host_current"], false);
        assert_eq!(p.local()["key_current"], false);
        assert!(p.wire("d", false)["host_age_ms"].as_u64().unwrap() >= 11000);
        assert_eq!(p.wire("d", false)["ordered_ready"], false);
        p.host(json!({"mode":"QUEUED_ONLY","ready":true,"execution_state":"UNKNOWN"})).unwrap();
        assert_eq!(p.wire("d", true)["mode"], "QUEUED_ONLY");
        assert_eq!(p.wire("d", true)["host_ready"], true);
    }
    #[test]
    fn repeated_current_observations_refresh_age_without_forcing_extra_pulses() {
        let mut p = Presence::default();
        let host = json!({"mode":"LIVE","ready":true,"execution_state":"IDLE"});
        let keys = json!({"state":"READY","key_id":"K","epoch":1});
        p.host(host.clone()).unwrap();p.keys(keys.clone());let initial=p.version;
        p.host_at=Some(Instant::now()-Duration::from_secs(3));
        p.keys_at=Some(Instant::now()-Duration::from_secs(3));
        p.host(host.clone()).unwrap();p.keys(keys.clone());
        assert_eq!(p.version,initial);
        assert!(p.wire("d",true)["host_age_ms"].as_u64().unwrap()<1000);
        assert!(p.wire("d",true)["key_age_ms"].as_u64().unwrap()<1000);
        p.host(json!({"mode":"LIVE","ready":true,"execution_state":"BUSY"})).unwrap();
        assert_eq!(p.version,initial+1);
        p.keys(json!({"state":"READY","key_id":"NEW","epoch":2}));
        assert_eq!(p.version,initial+2);
        p.host_at=Some(Instant::now()-Duration::from_secs(11));
        p.keys_at=Some(Instant::now()-Duration::from_secs(16));
        p.host(host).unwrap();p.keys(keys);assert_eq!(p.version,initial+4);
        let current=p.version;
        p.host_observed(json!({"mode":"LIVE","ready":true,"execution_state":"IDLE"}),Instant::now()-Duration::from_secs(11)).unwrap();
        assert_eq!(p.version,current+1);assert_eq!(p.local()["host_current"],false);
    }
    #[test]
    fn host_upload_deadline_uses_sent_probe_not_a_new_inflight_probe() {
        let now=Instant::now();let mut live=Presence::default();
        live.host_at=Some(now-Duration::from_secs(7));
        let sent=live.clone();
        live.host_at=Some(now);live.uploaded(&sent);
        assert_eq!(live.host_uploaded_at,sent.host_at);
        assert_eq!(live.next_pulse(now+Duration::from_secs(6)),now+Duration::from_secs(2));
        let sent=live.clone();live.uploaded(&sent);
        assert_eq!(live.next_pulse(now+Duration::from_secs(6)),now+Duration::from_secs(6));
        // Unchanged 3s probes must renew before10s without pulsing on every probe.
        live.host_uploaded_at=Some(now-Duration::from_secs(12));
        assert!(live.next_pulse(now+Duration::from_secs(6))<now);
        let sent=live.clone();live.uploaded(&sent);
        assert!(live.next_pulse(now+Duration::from_secs(6))>now);
    }
    #[test]
    fn pulse_snapshot_keeps_stale_age_across_clock_refresh() {
        let mut presence=Presence::default();
        presence.host_at=Some(Instant::now()-Duration::from_secs(12));
        presence.keys_at=Some(Instant::now()-Duration::from_secs(17));
        let sent=presence.clone();let before=sent.wire("destination",true);
        presence.host_at=Some(Instant::now());presence.keys_at=Some(Instant::now());
        let retry=sent.wire("destination",true);
        assert!(retry["host_age_ms"].as_u64().unwrap()>=before["host_age_ms"].as_u64().unwrap());
        assert!(retry["key_age_ms"].as_u64().unwrap()>=17000);
        assert_eq!(sent.local()["host_current"],false);
    }
    #[test]
    fn coalescing_cannot_schedule_new_keys_beyond_the_uploaded_freshness_deadline() {
        let mut p=Presence::default();let now=Instant::now();let regular=now+Duration::from_secs(6);
        assert_eq!(p.next_pulse(regular),regular);
        let prior=now-Duration::from_secs(13);
        p.keys_uploaded_at=Some(prior);p.keys_at=Some(now);
        assert_eq!(p.next_pulse(regular),prior+Duration::from_secs(14));
        p.keys_uploaded_at=p.keys_at;assert_eq!(p.next_pulse(regular),regular);
        p.keys_uploaded_at=Some(now-Duration::from_secs(16));
        assert!(p.next_pulse(regular)<now);
    }
    #[test]
    fn held_key_wire_age_stays_fresh_while_held_and_never_extends_dropped_cap() {
        let mut p = Presence::default();
        p.keys(json!({"state":"READY","key_id":"K","epoch":1,"intent_digest":"d"}));
        let now = Instant::now();
        p.keys_at = Some(now - Duration::from_secs(45));
        p.keys_held_until = Some(now + Duration::from_secs(65));
        assert_eq!(p.wire("dest", true)["key_age_ms"], 0);

        p.keys_held_until = Some(now + Duration::from_secs(9));
        let dropped_age = p.wire("dest", true)["key_age_ms"].as_u64().unwrap();
        assert!((5900..=6500).contains(&dropped_age), "dropped cap age={dropped_age}");

        p.keys_held_until = Some(now - Duration::from_secs(1));
        assert!(p.wire("dest", true)["key_age_ms"].as_u64().unwrap() >= 45_000);

        // Unchanged negative key retry does not bump presence.version.
        let mut missing = Presence::default();
        missing.keys(json!({"state":"MISSING","key_id":null,"epoch":null}));
        missing.keys_at = Some(now - Duration::from_secs(30));
        let v = missing.version;
        missing.keys(json!({"state":"MISSING","key_id":null,"epoch":null}));
        assert_eq!(missing.version, v);

        // 2-field NOT_REQUIRED compact hint confirms key proof when usable is false.
        let mut nr = Presence::default();
        nr.keys(json!({"state":"NOT_REQUIRED","key_id":null,"epoch":null,"intent_digest":null}));
        assert!(nr.confirms_key_proof(&json!({"intent_digest":null,"usable":false})));
        assert!(!nr.confirms_key_proof(&json!({"intent_digest":null,"usable":true})));
    }
}

#[cfg(test)]
mod delayed_probe_tests {
    use super::*;
    #[test]
    fn slow_host_probe_keeps_its_original_age_and_rejects_future_observation() {
        let mut presence = Presence::default();
        let value = json!({"mode":"LIVE","ready":true,"execution_state":"IDLE"});
        presence
            .host_observed(value.clone(), Instant::now() - Duration::from_secs(11))
            .unwrap();
        assert_eq!(presence.local()["host_current"], false);
        assert!(presence.wire("d", true)["host_age_ms"].as_u64().unwrap() >= 11000);
        let version = presence.version;
        assert!(presence
            .host_observed(value, Instant::now() + Duration::from_secs(1))
            .is_err());
        assert_eq!(presence.version, version);
    }
}
