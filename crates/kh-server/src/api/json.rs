//! The lending core's views as the JSON in `docs/api/openapi.yaml`.

use kh_core::broker::Destination;
use kh_core::ceiling::Ceiling;
use kh_core::model::Terms;
use kh_lend::{CeilingView, Halt, LoanView, Paused, RequestView, Status, Unsaid, WhoAmI};
use serde_json::{Value, json};

/// RFC 3339, UTC, millisecond precision: `2026-12-19T18:40:12.345Z`.
pub fn time(ms: i64) -> Value {
    let fmt = time::macros::format_description!(
        "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
    );
    let t = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .ok()
        .and_then(|t| t.format(&fmt).ok());
    t.map_or(Value::Null, Value::String)
}

fn opt_time(ms: Option<i64>) -> Value {
    ms.map_or(Value::Null, time)
}

pub fn terms(t: Terms) -> Value {
    json!({ "duration_secs": t.duration_secs, "uses": t.uses })
}

pub fn paused(p: Option<&Paused>) -> Value {
    p.map_or(
        Value::Null,
        |p| json!({ "at": time(p.at_ms), "reason": p.reason }),
    )
}

pub fn halted(h: Halt) -> Value {
    json!({ "reason": h.as_str(), "message": h.message() })
}

pub fn lending(h: Option<Halt>) -> Value {
    json!({ "open": h.is_none(), "halted": h.map_or(Value::Null, halted) })
}

pub fn loan(l: &LoanView) -> Value {
    json!({
        "id": l.id.to_string(),
        "request_id": l.request.to_string(),
        "key": { "id": l.key.id.to_string(), "name": l.key.name },
        "kind": l.kind.as_str(),
        "tier": l.tier.as_str(),
        "state": l.state.as_str(),
        "terms": terms(l.terms),
        "uses_made": l.uses_made,
        "uses_left": l.uses_left(),
        "created_at": time(l.created_ms),
        "expires_at": time(l.expires_ms),
        "paused_reason": l.paused_reason,
        "ended_at": opt_time(l.ended_ms),
        "end_reason": l.end_reason.map(|e| e.as_str()),
        "reported_at": opt_time(l.reported_ms),
        "retry": l.retry.as_ref().map_or(Value::Null, |r| json!({
            "expires_at": time(r.expires_ms),
            "request_id": r.used_by.map(|u| u.to_string()),
        })),
        "destination": l.destination.as_ref().map_or(Value::Null, destination),
    })
}

/// What an agent needs to use the loan. How the key is attached is the broker's business.
fn destination(d: &Destination) -> Value {
    let text =
        |rules: &[kh_core::broker::Rule]| rules.iter().map(ToString::to_string).collect::<Vec<_>>();
    json!({
        "hosts": d.hosts().iter().map(ToString::to_string).collect::<Vec<_>>(),
        "allow": text(&d.access().allow),
        "deny": text(&d.access().deny),
    })
}

/// A request. `ceiling` words a refusal; without it the message names only the rule.
pub fn request(r: &RequestView, ceiling: Option<&Ceiling>) -> Value {
    let mut v = json!({
        "id": r.id.to_string(),
        "state": r.state.as_str(),
        "asks": if r.new_key.is_some() { "new" } else { "existing" },
        "key": r.key.as_ref().map_or(Value::Null, |k| json!({ "id": k.id.to_string(), "name": k.name })),
        "requested": terms(r.requested),
        "approved": r.approved.map_or(Value::Null, terms),
        "reason": r.reason,
        "created_at": time(r.created_ms),
        "decided_at": opt_time(r.decided_ms),
        "decision_note": r.decision_note,
        "refusal": r.refusal_rule.as_deref().map_or(Value::Null, |rule| refusal(rule, ceiling)),
        "loan": r.loan.as_ref().map_or(Value::Null, loan),
        "retry_of": r.retry_of.map(|u| u.to_string()),
    });
    if let Some(k) = &r.key_ref {
        v["key_ref"] = json!(k);
    }
    if let Some(n) = &r.new_key {
        let mut nk = json!({ "service": n.service, "kind": n.kind.as_str() });
        if let Some(a) = &n.access {
            nk["access"] = json!(a);
        }
        v["new_key"] = nk;
    }
    v
}

pub fn refusal(rule: &str, ceiling: Option<&Ceiling>) -> Value {
    let message = match ceiling {
        Some(c) => kh_lend::refusal_message(rule, c),
        None => format!("refused by the ceiling rule {rule}"),
    };
    json!({ "rule": rule, "message": message })
}

pub fn ceiling(c: &CeilingView) -> Value {
    let named = |v: &[kh_lend::Named<String>]| {
        v.iter()
            .map(|n| json!({ "id": n.id, "name": n.name }))
            .collect::<Vec<_>>()
    };
    let x = &c.ceiling;
    json!({
        "max_terms": terms(x.max_terms),
        "max_open_loans": x.max_open_loans,
        "scope": { "folders": c.folders.iter().map(|f| json!({
            "id": f.id, "name": f.name, "keys": f.keys, "more_keys": f.more_keys,
        })).collect::<Vec<_>>(), "keys": named(&c.keys) },
        "max_tier": x.max_tier.as_str(),
        "new_key_kinds": x.new_key_kinds.iter().map(|k| k.as_str()).collect::<Vec<_>>(),
        "allow_ssh": x.allow_ssh,
        "allow_admin": x.allow_admin,
        "max_requests_per_hour": x.max_requests_per_hour,
        "max_refusals_per_hour": x.max_refusals_per_hour,
        "hours": x.hours.map_or(Value::Null, |h| json!({ "start": h.start, "end": h.end })),
    })
}

/// `broker` is the broker's origin, when there is one.
pub fn whoami(w: &WhoAmI, broker: Option<&str>) -> Value {
    json!({
        "identity": { "id": w.identity.id.to_string(), "name": w.identity.name },
        "ceiling": ceiling(&w.ceiling),
        "paused": paused(w.paused.as_ref()),
        "lending": lending(w.halted),
        "requests_per_hour": w.requests_per_hour,
        "broker": broker,
        "token": w.token.as_ref().map_or(Value::Null, |t| json!({
            "expires_at": time(t.expires_ms),
            "bound_to": t.bound_to,
        })),
    })
}

pub fn status(s: &Status, ceiling: Option<&Ceiling>, unsaid: &[Unsaid]) -> Value {
    json!({
        "paused": paused(s.paused.as_ref()),
        "lending": lending(s.halted),
        "requests": s.requests.iter().map(|r| request(r, ceiling)).collect::<Vec<_>>(),
        "loans": s.loans.iter().map(loan).collect::<Vec<_>>(),
        "say_what_for": unsaid.iter().map(|u| json!({
            "id": u.id, "kind": u.kind, "name": u.name, "ended_at": time(u.ended_ms),
        })).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_have_milliseconds() {
        assert_eq!(time(1_766_169_612_345), json!("2025-12-19T18:40:12.345Z"));
        assert_eq!(time(1_766_169_612_000), json!("2025-12-19T18:40:12.000Z"));
    }
}
