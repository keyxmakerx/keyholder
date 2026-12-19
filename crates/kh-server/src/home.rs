//! The home page. The real "Now" screen arrives with loans in wave 2; until then it says where things stand.

use askama::Template;
use axum::extract::State;
use axum::response::Response;

use crate::auth::people;
use crate::setup::Progress;
use crate::web::error::{AppError, AppResult};
use crate::web::session::Session;
use crate::web::{AppState, Chrome, page, see_other};

#[derive(Template)]
#[template(path = "home.html")]
struct HomePage {
    c: Chrome,
    name: String,
}

pub async fn home(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    let p = Progress::load(app.store.pool()).await?;
    if !p.owner {
        return Ok(see_other("/setup"));
    }
    let Some(person) = s.person() else {
        return Ok(see_other("/login"));
    };
    if !p.complete {
        return Ok(see_other(p.next_path()));
    }
    let me = people::get(app.store.pool(), person)
        .await?
        .ok_or(AppError::NotFound)?;
    page(&HomePage {
        c: Chrome::new("Now", "home", &s),
        name: me.display_name,
    })
}
