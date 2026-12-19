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

/// `error` of the creation of the TUN device itself: an EINVAL is marked,
/// so that [`refused`] tells it from an EINVAL of its routing; any other
/// error stays as it is, with its code.
pub(super) fn device(error: io::Error) -> io::Error {
    if os_error(&error) != Some(libc::EINVAL) {
        return error;
    }
    io::Error::new(error.kind(), DeviceError(error))
}

/// Whether Linux refused the TUN device itself with EINVAL, as it refuses
/// a TUN of several queues or its offloads.
pub(super) fn refused(error: &io::Error) -> bool {
    (error.get_ref()).is_some_and(|inner| inner.is::<DeviceError>())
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

/// An EINVAL of the TUN device's creation, written as it is.
#[derive(Debug)]
struct DeviceError(io::Error);

impl fmt::Display for DeviceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for DeviceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        // What the error that it marks reads from, not that error again.
        std::error::Error::source(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    /// The messages of `error` and of its sources, in order.
    fn chain(error: &io::Error) -> Vec<String> {
        let mut lines = vec![error.to_string()];
        let mut source = error.source();
        while let Some(error) = source {
            lines.push(error.to_string());
            source = error.source();
        }
        lines
    }

    /// An error of the TUN device's creation reads as the error that it
    /// marks, once in a chain, and an error other than EINVAL keeps its
    /// code.
    #[test]
    fn a_device_error_reads_once_and_keeps_its_code() {
        let einval = || io::Error::from_raw_os_error(libc::EINVAL);
        let marked = device(context(einval(), "create TUN oxu1"));
        assert!(refused(&marked));
        assert_eq!(
            chain(&marked),
            [
                format!("create TUN oxu1: {}", einval()),
                einval().to_string()
            ]
        );
        // TUNSETOFFLOAD's refusal comes as it is.
        assert!(refused(&device(einval())));
        let eperm = device(io::Error::from_raw_os_error(libc::EPERM));
        assert_eq!(eperm.raw_os_error(), Some(libc::EPERM));
        assert!(!refused(&eperm));
    }
}
