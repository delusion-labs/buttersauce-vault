use thiserror::Error;

#[derive(Debug, Error)]
pub enum BsvError {
    #[error("{0}")]
    Msg(String),
    #[error(transparent)]
    Core(#[from] bsv_core::BsvError),
    #[error(transparent)]
    Sandbox(#[from] bsv_sandbox::SandboxError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl BsvError {
    pub fn msg(text: impl Into<String>) -> Self {
        Self::Msg(text.into())
    }
}

pub type Result<T> = std::result::Result<T, BsvError>;
