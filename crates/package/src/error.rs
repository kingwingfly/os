use std::fmt;

pub type Result<T> = std::result::Result<T, PackageError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageError {
    InvalidFormat(String),
    SignatureFailed(String),
    RollbackRejected {
        repo_id: String,
        incoming: u64,
        floor: u64,
    },
    MetadataExpired(String),
    ClockRollback(String),
    NotFound(String),
    DependencyUnsatisfied(String),
    DependencyCycle(Vec<String>),
    Conflict(String),
    ReverseDependency {
        target: String,
        required_by: Vec<String>,
    },
    ProtectedSlot(String),
    ScopeViolation(String),
    LimitExceeded(String),
    Journal(String),
    PolicyViolation(String),
}

impl fmt::Display for PackageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat(m) => write!(f, "invalid package metadata: {m}"),
            Self::SignatureFailed(m) => write!(f, "signature verification failed: {m}"),
            Self::RollbackRejected {
                repo_id,
                incoming,
                floor,
            } => write!(
                f,
                "repository '{repo_id}' rollback rejected: generation {incoming} is below persisted anti-rollback floor {floor}"
            ),
            Self::MetadataExpired(m) => write!(f, "repository metadata expired: {m}"),
            Self::ClockRollback(m) => write!(f, "clock rollback detected: {m}"),
            Self::NotFound(m) => write!(f, "package not found: {m}"),
            Self::DependencyUnsatisfied(m) => write!(f, "unsatisfied dependency: {m}"),
            Self::DependencyCycle(cycle) => {
                write!(f, "dependency cycle detected: {}", cycle.join(" -> "))
            }
            Self::Conflict(m) => write!(f, "package conflict: {m}"),
            Self::ReverseDependency {
                target,
                required_by,
            } => write!(
                f,
                "cannot remove '{target}': required by {}",
                required_by.join(", ")
            ),
            Self::ProtectedSlot(m) => write!(f, "protected OS slot cannot be removed: {m}"),
            Self::ScopeViolation(m) => write!(f, "install scope violation: {m}"),
            Self::LimitExceeded(m) => write!(f, "solver limit exceeded: {m}"),
            Self::Journal(m) => write!(f, "deployment journal error: {m}"),
            Self::PolicyViolation(m) => write!(f, "security policy violation: {m}"),
        }
    }
}

impl std::error::Error for PackageError {}

impl From<os_image::Error> for PackageError {
    fn from(value: os_image::Error) -> Self {
        Self::SignatureFailed(value.0)
    }
}
