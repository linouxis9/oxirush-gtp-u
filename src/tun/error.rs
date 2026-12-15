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

/// `error` of the creation of the TUN device itself, which [`refused`]
/// tells from an error of its routing.
pub(super) fn device(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), DeviceError(error))
}

/// Whether Linux refused the TUN device itself with EINVAL, as it refuses
/// a TUN of several queues or its offloads.
pub(super) fn refused(error: &io::Error) -> bool {
    (error.get_ref())
        .and_then(|inner| inner.downcast_ref::<DeviceError>())
        .is_some_and(|device| os_error(&device.0) == Some(libc::EINVAL))
}

/// The code of the system call that failed with `error`, which
/// [`context`] keeps.
fn os_error(error: &io::Error) -> Option<i32> {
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

/// An error of the TUN device's creation, written as it is.
#[derive(Debug)]
struct DeviceError(io::Error);

impl fmt::Display for DeviceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for DeviceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.get_ref().map(|inner| inner as _)
    }
}
