//! What an AI says that it used an access for, as the pages show it: its claim, as text, beside what was recorded.

use kh_core::root::shown::shown;
use kh_lend::{AccessId, Said};
use sqlx::SqlitePool;

use crate::auth::lend_actions::app_error;
use crate::web::error::AppResult;

/// What there is to show about an access that is over.
#[derive(Debug, Default)]
pub struct SaidView {
    /// The AI's words, with what can't be seen written out.
    pub points: Vec<String>,
    /// Keyholder's words about them, or about their absence.
    pub line: Option<&'static str>,
}

/// `None` for an id that isn't an access, and where there is nothing to say.
pub async fn of(pool: &SqlitePool, id: &str, now: i64) -> AppResult<Option<SaidView>> {
    let Some(id) = AccessId::parse(id) else {
        return Ok(None);
    };
    let mut conn = pool.acquire().await?;
    let said = kh_lend::said(&mut conn, id, now).await.map_err(app_error)?;
    Ok(said.map(|s| match s {
        Said::Points { points, unchanged } => SaidView {
            points: points.iter().map(|p| shown(p)).collect(),
            line: (!unchanged).then_some(
                "This isn't what the event log says the AI wrote. Someone changed the database.",
            ),
        },
        Said::NotYet => SaidView {
            line: Some("The AI hasn't said yet what it used this for."),
            ..SaidView::default()
        },
        Said::Nothing => SaidView {
            line: Some("The AI didn't say what it used this for."),
            ..SaidView::default()
        },
    }))
}
