use sha2::{Digest, Sha256};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// What a marker looks like, so code that checks token shapes accepts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// A secret value of any kind.
    Secret,
    /// An agent bearer token, `kh_…`.
    AgentToken,
    /// A vault token, `hvs.…`.
    VaultToken,
    /// A setup or recovery code, `xxxx-xxxx-xxxx-xxxx`.
    Code,
}

/// A planted secret.
#[derive(Clone)]
pub struct Marker {
    label: String,
    value: String,
}

impl Marker {
    /// The label used in reports.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// The value to hand to the system. Never put it in a report or a log.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl fmt::Debug for Marker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Marker")
            .field("label", &self.label)
            .field("value", &"…")
            .finish()
    }
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// 32 lower-case letters and digits that nothing else produces.
fn random_body(label: &str) -> String {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut h = Sha256::new();
    h.update(b"keyholder/noleak/v1");
    h.update(n.to_le_bytes());
    h.update(nanos.to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    h.update(label.as_bytes());
    // Heap and stack addresses differ between runs; they add entropy cheaply.
    let probe = Box::new(0u8);
    h.update((std::ptr::from_ref::<u8>(&probe) as usize).to_le_bytes());
    const A: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
    h.finalize()
        .iter()
        .map(|b| char::from(A[usize::from(*b) & 31]))
        .collect()
}

pub(crate) fn make(label: &str, shape: Shape) -> Marker {
    let body = random_body(label);
    let value = match shape {
        Shape::Secret => format!("khleak{body}"),
        Shape::AgentToken => format!("kh_khleak{body}"),
        Shape::VaultToken => format!("hvs.khleak{body}"),
        Shape::Code => {
            let b = &body;
            format!("{}-{}-{}-{}", &b[0..4], &b[4..8], &b[8..12], &b[12..16])
        }
    };
    Marker {
        label: label.to_owned(),
        value,
    }
}
