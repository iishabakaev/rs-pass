use super::*;

#[test]
fn both_endpoints_must_authenticate_the_same_code_and_channel() -> Result<()> {
    let server = [5; 32];
    let channel = [7; 32];
    let (registration, pin) = PakeRegistration::generate(server)?;
    let (client, ke1) = PakeClient::begin(&pin)?;
    let mut padded = ke1.clone();
    padded.push(0);
    assert!(registration.begin(&padded, &channel).is_err());
    let (attempt, ke2) = registration.begin(&ke1, &channel)?;
    let (client_secret, ke3) = client.finish(&pin, &server, &channel, &ke2)?;
    let server_secret = attempt.finish(&ke3)?;
    let keys = crate::Pairing::derive(&client_secret, &server, &[9; 32])?;
    assert!(crate::Pairing::derive(&server_secret, &server, &[9; 32])?.check_proof(&keys.proof()));

    let wrong = if pin.as_str() == "00000000" {
        "00000001"
    } else {
        "00000000"
    };
    for (entry, endpoint, binding) in [
        (wrong, server, channel),
        (pin.as_str(), [6; 32], channel),
        (pin.as_str(), server, [8; 32]),
    ] {
        let (client, ke1) = PakeClient::begin(entry)?;
        let (attempt, ke2) = registration.begin(&ke1, &channel)?;
        assert!(client.finish(entry, &endpoint, &binding, &ke2).is_err());
        assert!(attempt.finish(&ke3).is_err());
    }
    Ok(())
}
