//! Единый тип ошибок ядра VaultCore.

use thiserror::Error;

/// Ошибки ядра VaultCore.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("ошибка ввода-вывода: {0}")]
    Io(#[from] std::io::Error),

    #[error("ошибка формата KDBX: {0}")]
    KdbxOpen(String),

    #[error("ошибка сохранения KDBX: {0}")]
    KdbxSave(String),

    #[error("запись или группа не найдены: {0}")]
    NotFound(String),

    #[error("недопустимый формат: {0}")]
    InvalidFormat(String),

    #[error("неподдерживаемый шифр KDBX: {0} (разрешены только AES-256-CBC и ChaCha20)")]
    UnsupportedCipher(String),

    #[error("криптографическая ошибка: {0}")]
    Crypto(String),

    #[error("ошибка сериализации: {0}")]
    Json(#[from] serde_json::Error),

    #[error("ошибка генерации случайных чисел")]
    Rng,
}

pub type CoreResult<T> = Result<T, CoreError>;

impl From<keepass::db::DatabaseOpenError> for CoreError {
    fn from(e: keepass::db::DatabaseOpenError) -> Self {
        CoreError::KdbxOpen(e.to_string())
    }
}

impl From<keepass::db::DatabaseSaveError> for CoreError {
    fn from(e: keepass::db::DatabaseSaveError) -> Self {
        CoreError::KdbxSave(e.to_string())
    }
}
