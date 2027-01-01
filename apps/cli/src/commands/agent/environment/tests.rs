use super::*;

fn fields(names: &[&str]) -> Vec<Binding> {
    names
        .iter()
        .map(|name| Binding {
            name: (*name).into(),
            reference: "rs-pass://a/b/c".into(),
        })
        .collect()
}

#[test]
fn windows_refuses_implicit_batch_execution_and_case_aliases_before_reading_credentials() {
    let bindings = fields(&["PASSWORD"]);
    for program in ["app", "app.cmd", "app.bat", "app.exe.", "app.exe "] {
        assert!(validate(&[program.into()], &bindings, true).is_err());
    }
    let command = [
        "C:\\trusted path\\app.EXE".into(),
        "literal %PASSWORD% & $(exit 91) {{PASSWORD}}".into(),
    ];
    assert!(validate(&command, &bindings, true).is_ok());
    for names in [
        vec!["PASSWORD", "password"],
        vec!["rs_pass_service_token"],
        vec!["Rs_Pass_Service_Token"],
    ] {
        assert!(validate(&command, &fields(&names), true).is_err());
        assert!(validate(&command, &fields(&names), false).is_ok());
    }
    assert!(validate(&command, &fields(&[TOKEN_ENV]), false).is_err());
}
