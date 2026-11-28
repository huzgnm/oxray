//! Inbound side of a configuration reload.
//!
//! Users of an inbound whose listener, protocol, transport and other settings are unchanged
//! are synced in place (the same operations as the management API). Anything that would need
//! a new listener is reported back instead of being silently ignored.

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;
use uuid::Uuid;

use crate::config::InboundConfig;
use crate::protocol::InboundProtocol;

/// What a reload did and what it could not do without a restart.
#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ReloadReport {
    pub users_added: Vec<String>,
    pub users_removed: Vec<String>,
    pub restart_required: Vec<String>,
}

/// A user as configured, keyed by the email the handler uses for it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UserSpec {
    /// Everything that identifies the user; a change means remove + add.
    fingerprint: String,
    level: u32,
    credential: String,
    flow: String,
}

fn clients(ib: &InboundConfig) -> Vec<serde_json::Value> {
    ib.settings
        .get("clients")
        .and_then(|c| c.as_array())
        .cloned()
        .unwrap_or_default()
}

fn str_field(v: &serde_json::Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string()
}

/// Users of an inbound, by email, using the same default emails as the handlers.
fn users_of(ib: &InboundConfig) -> BTreeMap<String, UserSpec> {
    let proto = ib.protocol.to_ascii_lowercase();
    let mut out = BTreeMap::new();
    for c in clients(ib) {
        let level = c.get("level").and_then(|l| l.as_u64()).unwrap_or(0) as u32;
        let flow = str_field(&c, "flow");
        let (credential, default_email) = match proto.as_str() {
            "vless" | "vmess" => {
                let id = str_field(&c, "id");
                let default = Uuid::parse_str(&id)
                    .map(|u| u.to_string())
                    .unwrap_or(id.clone());
                (id, default)
            }
            "trojan" => {
                let pw = str_field(&c, "password");
                let hash = crate::protocol::trojan::trojan_password_hash(&pw);
                (pw, format!("trojan-{}", hex::encode(&hash[..8])))
            }
            "shadowsocks" => {
                let pw = str_field(&c, "password");
                (pw, String::new())
            }
            _ => continue,
        };
        let email = c
            .get("email")
            .and_then(|e| e.as_str())
            .map(str::to_string)
            .unwrap_or(default_email);
        if email.is_empty() {
            continue;
        }
        out.insert(
            email,
            UserSpec {
                fingerprint: format!("{credential}|{level}|{flow}"),
                level,
                credential,
                flow,
            },
        );
    }
    out
}

/// Everything about an inbound except its user list.
fn shape_of(ib: &InboundConfig) -> String {
    let mut settings = ib.settings.clone();
    if let Some(obj) = settings.as_object_mut() {
        obj.remove("clients");
    }
    format!(
        "{:?}|{:?}|{}|{}|{:?}|{:?}",
        ib.listen,
        ib.port,
        ib.protocol.to_ascii_lowercase(),
        settings,
        ib.stream_settings,
        ib.sniffing,
    )
}

fn tag_of(ib: &InboundConfig, idx: usize) -> String {
    ib.tag.clone().unwrap_or_else(|| format!("inbound[{idx}]"))
}

/// Applies user changes between `old` and `new` to the running handlers.
pub fn sync_inbounds(
    old: &[InboundConfig],
    new: &[InboundConfig],
    handlers: &HashMap<String, InboundProtocol>,
) -> ReloadReport {
    let mut report = ReloadReport::default();
    let old_by_tag: HashMap<String, &InboundConfig> = old
        .iter()
        .enumerate()
        .map(|(i, ib)| (tag_of(ib, i), ib))
        .collect();
    let new_by_tag: HashMap<String, &InboundConfig> = new
        .iter()
        .enumerate()
        .map(|(i, ib)| (tag_of(ib, i), ib))
        .collect();

    for tag in old_by_tag.keys() {
        if !new_by_tag.contains_key(tag) {
            report
                .restart_required
                .push(format!("inbound '{tag}' was removed"));
        }
    }

    let mut tags: Vec<&String> = new_by_tag.keys().collect();
    tags.sort();
    for tag in tags {
        let new_ib = new_by_tag[tag];
        let Some(old_ib) = old_by_tag.get(tag) else {
            report
                .restart_required
                .push(format!("inbound '{tag}' was added"));
            continue;
        };
        if shape_of(old_ib) != shape_of(new_ib) {
            report.restart_required.push(format!(
                "inbound '{tag}' changed its listener, protocol, transport or settings"
            ));
            continue;
        }
        let Some(handler) = handlers.get(tag) else {
            continue;
        };
        let before = users_of(old_ib);
        let after = users_of(new_ib);
        for (email, spec) in &before {
            if after.get(email).map(|a| &a.fingerprint) != Some(&spec.fingerprint)
                && remove_user(handler, email)
            {
                report.users_removed.push(format!("{tag}: {email}"));
            }
        }
        for (email, spec) in &after {
            if before.get(email).map(|b| &b.fingerprint) == Some(&spec.fingerprint) {
                continue;
            }
            match add_user(handler, email, spec) {
                Ok(()) => report.users_added.push(format!("{tag}: {email}")),
                Err(e) => report
                    .restart_required
                    .push(format!("inbound '{tag}': could not add user {email}: {e}")),
            }
        }
    }
    report
}

/// The inbound config actually running after a reload: inbounds whose shape is unchanged
/// take the new config (their users were synced); everything else keeps the old one until
/// a restart.
pub fn running_after(old: &[InboundConfig], new: &[InboundConfig]) -> Vec<InboundConfig> {
    old.iter()
        .map(|o| match new.iter().find(|n| n.tag == o.tag) {
            Some(n) if shape_of(n) == shape_of(o) => n.clone(),
            _ => o.clone(),
        })
        .collect()
}

fn remove_user(handler: &InboundProtocol, email: &str) -> bool {
    match handler {
        InboundProtocol::Vless(h) => h.remove_user_by_email(email),
        InboundProtocol::Vmess(h) => h.remove_user_by_email(email),
        InboundProtocol::Trojan(h) => h.remove_user_by_email(email),
        InboundProtocol::Shadowsocks(h) => h.remove_user_by_email(email),
    }
}

fn add_user(handler: &InboundProtocol, email: &str, spec: &UserSpec) -> anyhow::Result<()> {
    match handler {
        InboundProtocol::Vless(h) => h.add_user(
            Uuid::parse_str(&spec.credential)?,
            email.to_string(),
            spec.level,
            spec.flow.clone(),
        ),
        InboundProtocol::Vmess(h) => h.add_user(
            Uuid::parse_str(&spec.credential)?,
            email.to_string(),
            spec.level,
        ),
        InboundProtocol::Trojan(h) => h.add_user(&spec.credential, email.to_string(), spec.level),
        InboundProtocol::Shadowsocks(h) => {
            h.add_user(&spec.credential, email.to_string(), spec.level)
        }
    }
}
