//! Inbound side of a configuration reload.
//!
//! Users of an inbound whose listener, protocol, transport and other settings are unchanged
//! are synced in place (the same operations as the management API). Added inbounds are
//! started, removed ones stopped, and changed ones stopped and started again. Anything that
//! fails is reported back with the previous state kept.

use std::collections::BTreeMap;

use serde::Serialize;
use uuid::Uuid;

use crate::config::InboundConfig;
use crate::protocol::InboundProtocol;

/// What a reload did and what it could not apply.
#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ReloadReport {
    pub users_added: Vec<String>,
    pub users_removed: Vec<String>,
    /// Inbounds started by this reload.
    pub inbounds_added: Vec<String>,
    /// Inbounds stopped by this reload.
    pub inbounds_removed: Vec<String>,
    /// Inbounds whose listener, protocol, transport or settings changed; they were stopped
    /// and started again with the new config.
    pub inbounds_restarted: Vec<String>,
    /// Changes that could not be applied; the previous state is kept for each of them.
    pub restart_required: Vec<String>,
}

/// How the inbound list changes between two configs.
#[derive(Debug, Default)]
pub struct InboundPlan {
    /// Tags present before and gone now.
    pub removed: Vec<String>,
    /// New inbounds, with their tag filled in.
    pub added: Vec<InboundConfig>,
    /// Same tag, different shape: (old, new), tags filled in.
    pub reshaped: Vec<(InboundConfig, InboundConfig)>,
    /// Same tag and shape: (old, new); only users may differ.
    pub unchanged: Vec<(InboundConfig, InboundConfig)>,
}

fn with_tag(ib: &InboundConfig, idx: usize) -> InboundConfig {
    let mut ib = ib.clone();
    ib.tag = Some(tag_of(&ib, idx));
    ib
}

/// Works out which inbounds to stop, start, restart or sync users for.
pub fn plan_inbounds(old: &[InboundConfig], new: &[InboundConfig]) -> InboundPlan {
    let old_tagged: Vec<InboundConfig> = old
        .iter()
        .enumerate()
        .map(|(i, ib)| with_tag(ib, i))
        .collect();
    let new_tagged: Vec<InboundConfig> = new
        .iter()
        .enumerate()
        .map(|(i, ib)| with_tag(ib, i))
        .collect();
    let mut plan = InboundPlan::default();
    for o in &old_tagged {
        if !new_tagged.iter().any(|n| n.tag == o.tag) {
            plan.removed.push(o.tag.clone().unwrap_or_default());
        }
    }
    for n in &new_tagged {
        match old_tagged.iter().find(|o| o.tag == n.tag) {
            None => plan.added.push(n.clone()),
            Some(o) if shape_of(o) != shape_of(n) => plan.reshaped.push((o.clone(), n.clone())),
            Some(o) => plan.unchanged.push((o.clone(), n.clone())),
        }
    }
    plan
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

/// Applies user changes of one inbound whose shape did not change.
pub fn sync_users(
    tag: &str,
    old_ib: &InboundConfig,
    new_ib: &InboundConfig,
    handler: &InboundProtocol,
    report: &mut ReloadReport,
) {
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
