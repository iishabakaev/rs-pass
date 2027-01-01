use secrecy::ExposeSecret as _;

use super::*;

const SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

fn uri(query: &str) -> SecretText {
    SecretText::from(format!("otpauth://hotp/ACME:alice?secret={SEED}&{query}"))
}

#[test]
fn rfc4226_sequence_advances_uri_without_changing_other_parameters() -> Result<()> {
    // RFC 4226 Appendix D: the complete ten-counter SHA-1 sequence.
    let expected = [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
        "520489",
    ];
    let mut stored = uri("issuer=ACME&counter=0&algorithm=SHA1&digits=6");
    for (counter, expected) in expected.iter().enumerate() {
        let (code, next) = hotp_next(&stored)?;
        assert_eq!(code.value.expose_secret(), *expected);
        assert_eq!(code.counter, counter as u64);
        assert_eq!(
            next.expose(),
            uri(&format!(
                "issuer=ACME&counter={}&algorithm=SHA1&digits=6",
                counter + 1
            ))
            .expose(),
        );
        stored = next;
    }
    Ok(())
}

#[test]
fn normalizing_parsing_and_time_polling_never_consume_hotp() -> Result<()> {
    let original = uri("counter=0000&issuer=ACME");
    assert!(crate::is_hotp(&original)?);
    assert!(!crate::is_hotp(&SecretText::from(
        "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP".to_owned(),
    ))?);
    assert!(matches!(
        crate::is_hotp(&uri("issuer=ACME")),
        Err(Error::InvalidUri)
    ));
    let normalized = crate::normalize(&original, None, None)?;
    assert_eq!(normalized.expose(), original.expose());
    let padded = SecretText::from(format!(" \n{}\n ", original.expose()));
    assert_eq!(
        crate::normalize(&padded, None, None)?.expose(),
        original.expose()
    );
    assert!(hotp_next(&padded).is_err());
    assert!(crate::parse_uri(padded).is_err());
    let parsed = crate::parse_uri(normalized)?;
    assert_eq!(parsed.issuer.as_deref(), Some("ACME"));
    assert_eq!(parsed.account.as_deref(), Some("alice"));
    assert_eq!(parsed.uri.expose(), original.expose());
    for seconds in [0, 59, u64::MAX] {
        assert!(matches!(
            crate::code(&parsed.uri, seconds),
            Err(Error::HotpRequiresConsumption),
        ));
    }
    assert_eq!(hotp_next(&parsed.uri)?.0.value.expose_secret(), "755224");
    assert_eq!(hotp_next(&parsed.uri)?.0.value.expose_secret(), "755224");
    Ok(())
}

#[test]
fn digits_and_encoded_labels_keep_the_same_counter() -> Result<()> {
    for (digits, expected) in [(6, "755224"), (7, "4755224"), (8, "84755224")] {
        let original = SecretText::from(format!(
            "otpauth://hotp/ACME%20Co:alice%2520x?counter=0&secret={SEED}&issuer=ACME%20Co&digits={digits}",
        ));
        let parsed = crate::parse_uri(original.clone())?;
        assert_eq!(parsed.issuer.as_deref(), Some("ACME Co"));
        assert_eq!(parsed.account.as_deref(), Some("alice%20x"));
        let (code, next) = hotp_next(&original)?;
        assert_eq!(code.value.expose_secret(), expected);
        assert_eq!(
            next.expose(),
            original.expose().replace("counter=0", "counter=1")
        );
    }
    Ok(())
}

#[test]
fn final_consumable_counter_persists_an_exhausted_state_without_wrapping() -> Result<()> {
    let (_, exhausted) = hotp_next(&uri(&format!("counter={}", u64::MAX - 1)))?;
    assert_eq!(
        exhausted.expose(),
        uri(&format!("counter={}", u64::MAX)).expose()
    );
    crate::parse_uri(crate::normalize(&exhausted, None, None)?)?;
    assert!(matches!(
        hotp_next(&exhausted),
        Err(Error::CounterExhausted)
    ));
    Ok(())
}

#[test]
fn invalid_or_ambiguous_parameters_are_refused_without_secret_errors() {
    for query in [
        "",
        "counter=",
        "counter=-1",
        "counter=+1",
        "counter=%31",
        "counter=１",
        "counter=18446744073709551616",
        "counter=0&counter=1",
        "counter=0&%63ounter=1",
        "counter=0&Counter=1",
        "counter=0&algorithm=SHA256",
        "counter=0&algorithm=Steam",
        "counter=0&algorithm=sha1",
        "counter=0&algorithm=SHA1&algorithm=SHA1",
        "counter=0&digits=5",
        "counter=0&digits=9",
        "counter=0&digits=10",
        "counter=0&digits=%36",
        "counter=0&digits=6&digits=7",
        "counter=0&period=1",
        "counter=0&unknown=value",
        "counter=0&secret=JBSWY3DPEHPK3PXP",
        "counter=0&issuer=ACME&issuer=ACME",
        "counter=0&issuer=",
        "counter=0#fragment",
        "counter=0&",
        "counter=0&issuer=AC\nME",
    ] {
        let original = uri(query);
        let error = hotp_next(&original).expect_err(query);
        assert_eq!(error.to_string(), "invalid otpauth URI");
        assert!(!format!("{error:?}").contains(SEED));
        assert!(crate::normalize(&original, None, None).is_err());
        assert!(crate::parse_uri(original).is_err());
    }
}

#[test]
fn non_hotp_missing_secrets_and_library_steam_override_are_refused() {
    for raw in [
        "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP",
        "otpauth://hotp/alice?counter=0",
        "otpauth://hotp/alice?secret=&counter=0",
        "otpauth://hotp/alice?secret=NOT*BASE32&counter=0",
        "otpauth://hotp/?secret=JBSWY3DPEHPK3PXP&counter=0",
        "otpauth://hotp/alice?secret=JBSWY3DPEHPK3PXP&counter=0&issuer=Steam",
        "otpauth://hotp/Steam:alice?secret=JBSWY3DPEHPK3PXP&counter=0",
        "otpauth://hotp@evil/alice?secret=JBSWY3DPEHPK3PXP&counter=0",
    ] {
        assert!(matches!(
            hotp_next(&SecretText::from(raw.to_owned())),
            Err(Error::InvalidUri)
        ));
    }
}
