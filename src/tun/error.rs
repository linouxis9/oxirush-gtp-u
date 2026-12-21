//! Adds context to an I/O error and keeps the error of the kernel.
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

// Marks an EINVAL of the device's creation, so that `refused` can tell it from
// an EINVAL of its routing.
pub(super) fn device(error: io::Error) -> io::Error {
    if os_error(&error) != Some(libc::EINVAL) {
        return error;
    }
    io::Error::new(error.kind(), DeviceError(error))
}

pub(super) fn refused(error: &io::Error) -> bool {
    (error.get_ref()).is_some_and(|inner| inner.is::<DeviceError>())
}

// The error code under the added context.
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
        write!(f, "cannot {}: {}", self.operation, self.source)?;
        if self.source.kind() == io::ErrorKind::PermissionDenied {
            // What a program without the right has to be given.
            f.write_str(" (CAP_NET_ADMIN is needed)")?;
        }
        Ok(())
    }
}

impl std::error::Error for OperationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        // `Display` already prints the source itself.
        std::error::Error::source(&self.source)
    }
}

#[derive(Debug)]
struct DeviceError(io::Error);

impl fmt::Display for DeviceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for DeviceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        // `Display` already prints the marked error itself.
        std::error::Error::source(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    fn chain(error: &io::Error) -> Vec<String> {
        let mut lines = vec![error.to_string()];
        let mut source = error.source();
        while let Some(error) = source {
            lines.push(error.to_string());
            source = error.source();
        }
        lines
    }

    #[test]
    fn an_error_reads_once_and_a_device_error_keeps_its_code() {
        let einval = || io::Error::from_raw_os_error(libc::EINVAL);
        let marked = device(context(einval(), "create TUN oxu1"));
        assert!(refused(&marked));
        let line = format!("cannot create TUN oxu1: {}", einval());
        assert_eq!(chain(&marked), [line.as_str()]);
        assert_eq!(chain(&context(einval(), "create TUN oxu1")), [line]);
        // TUNSETOFFLOAD's refusal comes as it is.
        assert!(refused(&device(einval())));
        let eperm = device(io::Error::from_raw_os_error(libc::EPERM));
        assert_eq!(eperm.raw_os_error(), Some(libc::EPERM));
        assert!(!refused(&eperm));
    }
}
