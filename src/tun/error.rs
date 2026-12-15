//! I/O error context retaining the original kernel error.
use std::{fmt, io};
pub(super) fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub(super) fn context(error: io::Error, what: impl fmt::Display) -> io::Error {
    io::Error::new(
        error.kind(),
        OperationError {
            operation: what.to_string(),
            source: error,
        },
    )
}

/// The code of the system call that failed with `error`, which
/// [`context`] keeps.
pub(super) fn os_error(error: &io::Error) -> Option<i32> {
    error.raw_os_error().or_else(|| {
        let operation = error.get_ref()?.downcast_ref::<OperationError>()?;
        os_error(&operation.source)
    })
}

#[derive(Debug)]
struct OperationError {
    operation: String,
    source: io::Error,
}

impl fmt::Display for OperationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.operation, self.source)?;
        if self.source.kind() == io::ErrorKind::PermissionDenied {
            // What a program without the right has to be given.
            f.write_str(" (TUN devices and their routing need CAP_NET_ADMIN)")?;
        }
        Ok(())
    }
}

impl std::error::Error for OperationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}
