//! Keys: every key by folder, with its tier badge. Values are never shown here.

use askama::Template;
use axum::Form;
use axum::extract::{Path, State};
use axum::response::Response;
use kh_core::id::{FolderId, KeyId};
use kh_core::model::{ExposureTier, KeyKind};
use kh_lend::{AddKey, KeyFolder, LendError};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::destination::{self, DestinationForm};
use super::lending;
use super::query;
use super::{Tier, chrome, fmt, person_or_redirect};
use crate::auth::lend_actions::app_error;
use crate::auth::routes::require_person;
use crate::web::error::{AppError, AppResult};
use crate::web::session::Session;
use crate::web::{AppState, Chrome, page, see_other};

#[derive(Debug)]
pub struct KeyView {
    pub id: String,
    /// Offer "Replace value": not out now. Marked as needed for an Exposed key read since its
    /// last rotation.
    pub replace: bool,
    pub rotate_needed: bool,
    /// Offer "Where it may be sent": a kind the broker can carry, and not a decoy.
    pub sendable: bool,
    pub name: String,
    pub description: String,
    pub tier: Tier,
    pub kind: &'static str,
    pub last_lent: String,
    pub rotated: String,
    /// The hosts it may be sent to, or why there are none.
    pub sent_to: String,
    /// The AIs that have it now.
    pub with: Option<String>,
    pub tags: Vec<(&'static str, bool)>,
}

#[derive(Debug)]
pub struct Group {
    pub name: String,
    pub count: String,
    pub keys: Vec<KeyView>,
}

#[derive(Template)]
#[template(path = "keys.html")]
struct KeysPage {
    c: Chrome,
    summary: String,
    groups: Vec<Group>,
}

/// The heading of the keys in no folder. No folder can have this name.
const NO_FOLDER: &str = "No folder";

fn count(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// `GET /keys`.
pub async fn list(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let now = fmt::now_ms();
    let keys = query::keys(app.store.pool()).await?;
    let mut groups: Vec<Group> = Vec::new();
    let mut conn = app.store.pool().acquire().await?;
    for k in &keys {
        let folder = k.folder.clone().unwrap_or_else(|| NO_FOLDER.into());
        if groups.last().is_none_or(|g| g.name != folder) {
            groups.push(Group {
                name: folder,
                count: String::new(),
                keys: Vec::new(),
            });
        }
        let mut tags = Vec::new();
        if k.tier == ExposureTier::Exposed && k.used_since_rotation {
            tags.push(("used, replace its value", true));
        }
        if k.admin {
            tags.push(("admin", false));
        }
        if k.canary {
            tags.push(("decoy", false));
        }
        let key = KeyId::parse(&k.id).map_err(|_| AppError::NotFound)?;
        let sent_to = if k.canary {
            "Nowhere, it is a trap".into()
        } else {
            match kh_store::rows::current_destination(&mut conn, key).await {
                Ok(Some(d)) => {
                    let hosts = d.destination.hosts().iter().map(ToString::to_string);
                    hosts.collect::<Vec<_>>().join(", ")
                }
                Ok(None) => "Nowhere yet, only kept".into(),
                Err(e) => {
                    tracing::warn!(key = %k.id, error = %e, "a key's destination can't be read");
                    "It can't be read: the database was changed".into()
                }
            }
        };
        let with = if k.out_now {
            Some(query::holders(&mut conn, &k.id).await?.join(", "))
        } else {
            None
        };
        let view = KeyView {
            sent_to,
            with,
            id: k.id.clone(),
            replace: !k.out_now && !k.canary,
            sendable: destination::brokerable(k.kind) && !k.canary,
            rotate_needed: k.tier == ExposureTier::Exposed && k.used_since_rotation,
            name: k.name.clone(),
            description: k.description.clone(),
            tier: k.tier.into(),
            kind: fmt::kind(k.kind),
            last_lent: k
                .last_lent_ms
                .map_or_else(|| "never".into(), |t| fmt::ago(t, now)),
            rotated: match (k.tier, k.rotated_ms) {
                (ExposureTier::Minted, _) => "per loan".into(),
                (_, Some(t)) => fmt::ago(t, now),
                (_, None) => "never".into(),
            },
            tags,
        };
        if let Some(g) = groups.last_mut() {
            g.keys.push(view);
        }
    }
    // A folder with no key in it, so that a new or emptied one can be found.
    for f in query::folders(app.store.pool()).await? {
        if !groups.iter().any(|g| g.name == f.name) {
            let before = |g: &Group| g.name < f.name && g.name != NO_FOLDER;
            let at = groups.iter().take_while(|g| before(g)).count();
            groups.insert(
                at,
                Group {
                    name: f.name,
                    count: String::new(),
                    keys: Vec::new(),
                },
            );
        }
    }
    let folders = groups.len();
    for g in &mut groups {
        g.count = count(g.keys.len(), "key", "keys");
    }
    let summary = if keys.is_empty() {
        "No keys yet. Add one here, or approve an AI's request for a new one.".into()
    } else {
        format!(
            "{} in {}. Values are never shown here.",
            count(keys.len(), "key", "keys"),
            count(folders, "group", "groups")
        )
    };
    page(&KeysPage {
        c: chrome(&app, "Keys", "keys", &s).await?,
        summary,
        groups,
    })
}

/// A folder choice in a form.
#[derive(Debug)]
pub struct FolderOpt {
    pub id: String,
    pub name: String,
    pub selected: bool,
}

/// A kind choice in a form.
#[derive(Debug)]
pub struct KindOpt {
    pub value: &'static str,
    pub label: &'static str,
    pub selected: bool,
}

const KINDS: &[KeyKind] = &[
    KeyKind::ApiKey,
    KeyKind::Token,
    KeyKind::Password,
    KeyKind::Login,
    KeyKind::SshKey,
    KeyKind::Certificate,
    KeyKind::Env,
    KeyKind::Text,
];

#[derive(Template)]
#[template(path = "key_new.html")]
struct NewKeyPage {
    c: Chrome,
    error: Option<String>,
    name: String,
    description: String,
    admin: bool,
    generated: bool,
    folders: Vec<FolderOpt>,
    new_folder: Option<String>,
    kinds: Vec<KindOpt>,
    /// Keep the key without saying where it may be sent. No agent can use it until then.
    store_only: bool,
    /// Never lent. An identity that asks for it is paused.
    decoy: bool,
    dest: DestinationForm,
}

/// What the Add a key form sends. The value fields are only ever passed on to the vault.
#[derive(Deserialize)]
pub struct NewKeyForm {
    #[serde(default)]
    name: String,
    #[serde(default)]
    folder: String,
    #[serde(default)]
    new_folder: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    admin: Option<String>,
    #[serde(default)]
    value_source: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    /// `store` to keep the key without a destination, `decoy` for a decoy.
    #[serde(default)]
    lend: String,
    #[serde(flatten)]
    dest: DestinationForm,
}

impl std::fmt::Debug for NewKeyForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewKeyForm")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// The folder that a form chose: an id, `new` with a name, or nothing.
pub(crate) fn folder_choice(folder: &str, new: &str) -> Result<KeyFolder, &'static str> {
    match folder {
        "" => Ok(KeyFolder::None),
        "new" if new.trim().is_empty() => Err("Give the new folder a name."),
        "new" => Ok(KeyFolder::New(new.trim().to_owned())),
        id => FolderId::parse(id)
            .map(KeyFolder::In)
            .map_err(|_| "Choose a folder."),
    }
}

async fn new_key_page(
    app: &AppState,
    s: &Session,
    form: Option<&NewKeyForm>,
    error: Option<String>,
) -> AppResult<Response> {
    let folders = query::folders(app.store.pool()).await?;
    let chosen_folder = form.map(|f| f.folder.as_str()).unwrap_or_default();
    let chosen_kind = form.map_or("api_key", |f| f.kind.as_str());
    page(&NewKeyPage {
        c: chrome(app, "Add a key", "key-new", s).await?,
        error,
        name: form.map(|f| f.name.clone()).unwrap_or_default(),
        description: form.map(|f| f.description.clone()).unwrap_or_default(),
        admin: form.is_some_and(|f| f.admin.is_some()),
        generated: form.is_some_and(|f| f.value_source == "generated"),
        folders: folders
            .into_iter()
            .map(|f| FolderOpt {
                selected: f.id == chosen_folder,
                id: f.id,
                name: f.name,
            })
            .collect(),
        new_folder: form
            .filter(|f| f.folder == "new")
            .map(|f| f.new_folder.clone()),
        kinds: KINDS
            .iter()
            .map(|k| KindOpt {
                value: k.as_str(),
                label: fmt::kind(*k),
                selected: k.as_str() == chosen_kind,
            })
            .collect(),
        store_only: form.is_some_and(|f| f.lend == "store"),
        decoy: form.is_some_and(|f| f.lend == "decoy"),
        dest: form.map_or_else(DestinationForm::read_only, |f| f.dest.clone()),
    })
}

/// "a key with that name already exists" as a sentence.
pub(crate) fn sentence(m: &str) -> String {
    let mut c = m.chars();
    match c.next() {
        Some(first) => format!("{}{}.", first.to_uppercase(), c.as_str()),
        None => String::new(),
    }
}

/// `GET /keys/new`.
pub async fn new_form(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    new_key_page(&app, &s, None, None).await
}

/// The value a form describes, as the vault stores it: a login as JSON, anything else as given.
/// `generated` makes a random value (a login keeps its username and gets a random password).
fn form_value(
    kind: KeyKind,
    generated: bool,
    value: &Zeroizing<String>,
    username: &str,
    password: &Zeroizing<String>,
) -> Result<Zeroizing<String>, &'static str> {
    let random = || Zeroizing::new(crate::util::b64url(&crate::util::random_bytes::<32>()));
    if kind == KeyKind::Login {
        if username.is_empty() {
            return Err("A login needs a username.");
        }
        let pw = if generated {
            random()
        } else {
            password.clone()
        };
        if pw.is_empty() {
            return Err("Give the password, or choose Generate one.");
        }
        let json = serde_json::json!({ "username": username, "password": pw.as_str() });
        return Ok(Zeroizing::new(json.to_string()));
    }
    if generated {
        return Ok(random());
    }
    if value.is_empty() {
        return Err("Give the value, or choose Generate one.");
    }
    Ok(value.clone())
}

/// `POST /keys`, a plain form: adds a key and writes its value to the vault. Needs no passkey,
/// because nothing is lent without an approval. If the vault does not take the value, no key is
/// saved.
pub async fn add(
    State(app): State<AppState>,
    s: Session,
    Form(mut f): Form<NewKeyForm>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    // The secret fields leave the form at once, so they are wiped however this ends.
    let entered = Zeroizing::new(std::mem::take(&mut f.value));
    let password = Zeroizing::new(std::mem::take(&mut f.password));
    let Some(kind) = KeyKind::parse(&f.kind) else {
        return new_key_page(
            &app,
            &s,
            Some(&f),
            Some("Choose what kind of key it is.".into()),
        )
        .await;
    };
    let folder = match folder_choice(&f.folder, &f.new_folder) {
        Ok(to) => to,
        Err(m) => return new_key_page(&app, &s, Some(&f), Some(m.into())).await,
    };
    let decoy = f.lend == "decoy";
    // A decoy's value is always random, so a real one can't end up behind it.
    let generated = decoy || f.value_source == "generated";
    let username = if decoy { "admin" } else { f.username.trim() };
    let value = match form_value(kind, generated, &entered, username, &password) {
        Ok(v) => v,
        Err(m) => return new_key_page(&app, &s, Some(&f), Some(m.into())).await,
    };
    let dest = if destination::brokerable(kind) && f.lend != "store" && !decoy {
        match f.dest.read(Some(kind)) {
            Ok(d) => Some(d),
            Err(m) => return new_key_page(&app, &s, Some(&f), Some(m)).await,
        }
    } else {
        None
    };
    let key = AddKey {
        name: f.name.trim().to_owned(),
        folder,
        kind,
        tier: if dest.is_some() {
            ExposureTier::Brokered
        } else {
            ExposureTier::Exposed
        },
        destination: dest,
        admin: !decoy && f.admin.is_some(),
        decoy,
        description: f.description.trim().to_owned(),
        generated,
    };
    match lending(&app)?.add_key(person, key, value).await {
        Ok(_) => Ok(see_other("/keys")),
        Err(LendError::InvalidText { error, .. }) => {
            new_key_page(
                &app,
                &s,
                Some(&f),
                Some(format!("Agents could not ask for that name: {error}.")),
            )
            .await
        }
        Err(LendError::BadInput(m)) => new_key_page(&app, &s, Some(&f), Some(sentence(m))).await,
        Err(LendError::Vault(err)) => {
            tracing::warn!(error = %err, "the vault did not take a new key's value");
            new_key_page(
                &app,
                &s,
                Some(&f),
                Some(
                    "The vault did not take the value, so the key was not saved. Try again.".into(),
                ),
            )
            .await
        }
        Err(e) => Err(app_error(e)),
    }
}

#[derive(Template)]
#[template(path = "key_replace.html")]
struct ReplacePage {
    c: Chrome,
    id: String,
    name: String,
    folder: String,
    tier: Tier,
    kind: &'static str,
    login: bool,
    rotated: String,
    out_now: bool,
}

/// `GET /keys/{id}/replace`: put a new value in the vault after rotating the key at its service.
/// The change itself is the `key.replace_value` step-up.
pub async fn replace_page(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let id = KeyId::parse(&id)
        .map_err(|_| AppError::NotFound)?
        .to_string();
    let keys = query::keys(app.store.pool()).await?;
    let k = keys
        .into_iter()
        .find(|k| k.id == id)
        .ok_or(AppError::NotFound)?;
    let now = fmt::now_ms();
    page(&ReplacePage {
        c: chrome(
            &app,
            format!("Replace the value of {}", k.name),
            "key-replace",
            &s,
        )
        .await?,
        id: k.id,
        name: k.name,
        folder: k.folder.unwrap_or_else(|| "No folder".into()),
        tier: k.tier.into(),
        kind: fmt::kind(k.kind),
        login: k.kind == KeyKind::Login,
        rotated: k
            .rotated_ms
            .map_or_else(|| "never".into(), |t| fmt::ago(t, now)),
        out_now: k.out_now,
    })
}

#[derive(Template)]
#[template(path = "key_move.html")]
struct MovePage {
    c: Chrome,
    id: String,
    name: String,
    folder: String,
    in_folder: bool,
    folders: Vec<FolderOpt>,
    new_folder: Option<String>,
    out_now: bool,
}

/// `GET /keys/{id}/folder`: put the key in another folder. The change itself is the `key.move` step-up.
pub async fn move_page(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let id = KeyId::parse(&id)
        .map_err(|_| AppError::NotFound)?
        .to_string();
    let k = query::keys(app.store.pool())
        .await?
        .into_iter()
        .find(|k| k.id == id)
        .ok_or(AppError::NotFound)?;
    // Folder names are unique, so the name says which one the key is in.
    let folders = query::folders(app.store.pool())
        .await?
        .into_iter()
        .filter(|f| k.folder.as_ref() != Some(&f.name))
        .map(|f| FolderOpt {
            id: f.id,
            name: f.name,
            selected: false,
        })
        .collect();
    page(&MovePage {
        c: chrome(&app, format!("Move {}", k.name), "key-move", &s).await?,
        id: k.id,
        name: k.name,
        in_folder: k.folder.is_some(),
        folder: k.folder.unwrap_or_else(|| NO_FOLDER.into()),
        folders,
        new_folder: None,
        out_now: k.out_now,
    })
}
