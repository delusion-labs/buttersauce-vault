use thiserror::Error;

#[derive(Debug, Error)]
pub enum BsvError {
    #[error("{0}")]
    Msg(String),
    #[error("APPROVAL_REQUIRED: this action needs a signed approval")]
    ApprovalRequired(Box<serde_json::Value>),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

impl BsvError {
    pub fn msg(text: impl Into<String>) -> Self {
        Self::Msg(text.into())
    }
}

pub type Result<T> = std::result::Result<T, BsvError>;
