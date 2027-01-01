#![no_main]

use libfuzzer_sys::fuzz_target;
use secrecy::SecretString;

fuzz_target!(|data: &[u8]| {
    let password = SecretString::from("fixture-password-1");
    let _ = rs_pass_devsecrets::ansible_vault_decrypt(data, &password);
    let mut framed = b"$ANSIBLE_VAULT;1.1;AES256\n".to_vec();
    framed.extend_from_slice(data);
    let _ = rs_pass_devsecrets::ansible_vault_decrypt(&framed, &password);
    let _ =
        rs_pass_devsecrets::ansible_vault_import(data, &password, rs_pass_devsecrets::Format::Yaml);
    let text = String::from_utf8_lossy(data);
    let mut inline = String::from("value: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n");
    for line in text.lines() {
        inline.push_str("  ");
        inline.push_str(line);
        inline.push('\n');
    }
    let _ = rs_pass_devsecrets::ansible_vault_import(
        inline.as_bytes(),
        &password,
        rs_pass_devsecrets::Format::Yaml,
    );
});
