use rs_pass_crypto::UserKeyset;
use rs_pass_model::Timestamp;
use secrecy::ExposeSecret as _;

use super::*;
use crate::DeviceLabel;
use crate::membership::{Member, MemberKey};

fn member(user: UserId, keys: &UserKeyset, role: Role) -> Result<Member> {
    Ok(Member {
        key: MemberKey {
            user_id: user,
            public: keys.public_key()?,
        },
        role,
        removed: false,
        old_keys: Vec::new(),
    })
}

#[test]
fn viewer_can_sign_but_only_current_owner_can_open_the_activity() -> Result<()> {
    let owner = UserKeyset::generate()?;
    let viewer = UserKeyset::generate()?;
    let owner_id = [1; 16];
    let viewer_id = [2; 16];
    let mut roster = Roster::default();
    roster
        .members
        .insert(owner_id, member(owner_id, &owner, Role::Owner)?);
    roster
        .members
        .insert(viewer_id, member(viewer_id, &viewer, Role::Viewer)?);
    let vault = VaultId::new_random();
    let signer = SigningKey::generate()?;
    let cert = DeviceCert::issue_as(
        viewer.signing_key(),
        Some(viewer_id),
        DeviceId::new_random(),
        &signer.verifying_key(),
        Timestamp(1),
        DeviceLabel {
            name: None,
            platform: None,
        },
    )?;
    let bytes = ActivityPacket::seal(vault, 1, &cert, &signer, &roster, b"synthetic event")?;
    let packet = ActivityPacket::decode(&bytes)?;
    assert_eq!(packet.cert(), &cert);
    assert_eq!(
        packet
            .open(vault, &roster, &owner_id, &owner)?
            .expose_secret(),
        b"synthetic event"
    );
    assert!(packet.open(vault, &roster, &viewer_id, &viewer).is_err());
    assert!(packet.open(vault, &roster, &owner_id, &viewer).is_err());
    assert!(packet.verify(VaultId::new_random(), &roster).is_err());
    let mut modified = bytes;
    if let Some(last) = modified.last_mut() {
        *last ^= 1;
    }
    assert!(ActivityPacket::decode(&modified).is_err());

    // A new ownership policy cannot reuse a packet wrapped to the former owner.
    roster
        .members
        .get_mut(&owner_id)
        .ok_or(Error::Signature)?
        .role = Role::Viewer;
    roster
        .members
        .get_mut(&viewer_id)
        .ok_or(Error::Signature)?
        .role = Role::Owner;
    assert!(packet.verify(vault, &roster).is_err());
    let updated = ActivityPacket::seal(vault, 2, &cert, &signer, &roster, b"after change")?;
    let updated = ActivityPacket::decode(&updated)?;
    assert!(updated.open(vault, &roster, &owner_id, &owner).is_err());
    assert_eq!(
        updated
            .open(vault, &roster, &viewer_id, &viewer)?
            .expose_secret(),
        b"after change"
    );

    let reporter = roster.members.get_mut(&viewer_id).ok_or(Error::Signature)?;
    reporter.removed = true;
    assert!(updated.verify(vault, &roster).is_err());
    Ok(())
}
