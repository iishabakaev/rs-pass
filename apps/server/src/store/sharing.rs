use rs_pass_model::{ShareId, VaultId};
use rs_pass_sync_proto::server::sharing::{Issue, Parcel, Summary};

use super::Store;

#[derive(Clone, Copy)]
pub(crate) struct ShareLookup {
    pub vault: VaultId,
    pub id: ShareId,
    pub now: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct VerifiedShare {
    pub lookup: ShareLookup,
    pub verifier: [u8; 32],
}

impl Store {
    pub(crate) async fn issue_share(
        &self,
        vault: VaultId,
        now: u64,
        issue: Issue,
    ) -> anyhow::Result<bool> {
        dispatch!(self, s => s.issue_share(vault, now, issue))
    }

    pub(crate) async fn list_shares(
        &self,
        vault: VaultId,
        now: u64,
    ) -> anyhow::Result<Vec<Summary>> {
        dispatch!(self, s => s.list_shares(vault, now))
    }

    pub(crate) async fn revoke_share(&self, share: ShareLookup) -> anyhow::Result<bool> {
        dispatch!(self, s => s.revoke_share(share))
    }

    pub(crate) async fn share_verifier(
        &self,
        share: ShareLookup,
    ) -> anyhow::Result<Option<[u8; 32]>> {
        dispatch!(self, s => s.share_verifier(share))
    }

    pub(crate) async fn request_share(
        &self,
        share: VerifiedShare,
    ) -> anyhow::Result<Option<Summary>> {
        dispatch!(self, s => s.request_share(share))
    }

    pub(crate) async fn escrow_signer(
        &self,
        share: ShareLookup,
    ) -> anyhow::Result<Option<[u8; 32]>> {
        dispatch!(self, s => s.escrow_signer(share))
    }

    pub(crate) async fn refresh_escrow(
        &self,
        share: VerifiedShare,
        parcel: Parcel,
    ) -> anyhow::Result<bool> {
        dispatch!(self, s => s.refresh_escrow(share, parcel))
    }

    pub(crate) async fn deliver_share(
        &self,
        share: VerifiedShare,
        emergency: bool,
    ) -> anyhow::Result<Option<Parcel>> {
        dispatch!(self, s => s.deliver_share(share, emergency))
    }
}

#[cfg(test)]
mod tests;
