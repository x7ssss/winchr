use thiserror::Error;

pub type CoreResult<T> = Result<T, CoreError>;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),

    #[error("http error: {}", crate::http::format_error_chain(.0))]
    Http(#[from] reqwest::Error),

    #[cfg(feature = "browser-tls")]
    #[error("http error: {}", crate::http::format_error_chain(.0))]
    Wreq(#[from] wreq::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid url: {0}")]
    Url(#[from] url::ParseError),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("invalid state: {0}")]
    InvalidState(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("server ignored range request")]
    RangeIgnored,

    #[error("download URL expired: {0}")]
    UrlExpired(String),

    #[error("plugin error: {0}")]
    Plugin(String),

    #[error("extraction error: {0}")]
    Extraction(String),

    #[error("task error: {0}")]
    Task(String),
}
