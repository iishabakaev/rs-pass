//! Reference stages only: anyhow contexts can contain references, fields and paths.

use rs_pass_diagnostics::Cause;

#[derive(Debug, Clone, Copy)]
pub(super) enum Source {
    Local,
    Service,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum Stage {
    Resolve,
    Validate,
    Open,
    Lookup,
}

pub(super) fn run<T>(
    source: Source,
    stage: Stage,
    action: impl FnOnce() -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    tracing::debug!(?source, ?stage, "vault reference stage started");
    let result = action();
    match &result {
        Ok(_) => tracing::debug!(?source, ?stage, "vault reference stage succeeded"),
        Err(error) => {
            let cause = Cause::of(error.as_ref()).unwrap_or(Cause::new("APP"));
            tracing::warn!(?source, ?stage, %cause, "vault reference stage failed");
        }
    }
    result
}
