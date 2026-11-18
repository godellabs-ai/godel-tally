//! Whether a connector may fall back to the collector's own cloud identity: the AWS default
//! credential chain (including an instance or task role), the Azure workload, developer, or
//! managed-identity chain, or Google application-default credentials (including an attached
//! service account).
//!
//! That identity belongs to whoever operates the machine. A standalone collector or a self-hosted
//! Gödel Gate Console runs on the customer's infrastructure, so it may use it. The hosted Gödel
//! Gate worker embeds this runtime for every tenant on platform infrastructure, where the ambient
//! identity is the platform's own: a tenant selecting "collector identity" there would act as the
//! platform. The hosted deployment sets `GGATE_DEPLOYMENT_MODE=saas`, and any mode other than
//! unset or `single` fails closed. Keep this aligned with `ggate_config::cloud_identity`.

use anyhow::{Result, bail};

pub(crate) fn ensure_allowed(provider: &str) -> Result<()> {
    if allowed_for(std::env::var("GGATE_DEPLOYMENT_MODE").ok().as_deref()) {
        return Ok(());
    }
    bail!(
        "{provider} collector identity is unavailable on a hosted deployment; configure explicit connector credentials"
    )
}

fn allowed_for(mode: Option<&str>) -> bool {
    match mode.map(str::trim) {
        None | Some("") => true,
        Some(mode) => mode.eq_ignore_ascii_case("single"),
    }
}

#[cfg(test)]
mod tests {
    use super::allowed_for;

    #[test]
    fn only_customer_operated_deployments_use_the_collector_identity() {
        assert!(allowed_for(None));
        assert!(allowed_for(Some("single")));
        assert!(!allowed_for(Some("saas")));
        assert!(!allowed_for(Some("SAAS")));
        assert!(!allowed_for(Some("unknown")));
    }
}
