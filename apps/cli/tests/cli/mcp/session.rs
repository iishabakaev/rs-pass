use super::*;

fn tools<'a>(
    stdin: &'a mut ChildStdin,
    stdout: &'a mut impl BufRead,
) -> impl FnMut(&str, Value) -> (bool, String) + 'a {
    let mut next = 2;
    move |name, arguments: Value| {
        let id = next;
        next += 1;
        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            })
        )
        .expect("tool call");
        let result = read_reply(stdout, id)["result"].clone();
        (
            result["isError"] == true,
            result["content"][0]["text"]
                .as_str()
                .expect("text")
                .to_owned(),
        )
    }
}

#[test]
fn mcp_cli_session_requires_opt_in_and_exact_item_command_grants() {
    let vault = crate::Vault::init();
    let id = vault.out(&["add", "login", "--title", "Granted"], &[SECRET]);
    let id = id.trim();
    let hidden = vault.out(&["add", "login", "--title", "Hidden"], &["hidden-value"]);
    let vault_id = rs_pass_vault::Vault::peek_id(&vault.path).expect("vault id");
    let data = vault.dir.path().join("data");
    let policy_path = vault.dir.path().join("mcp.json");
    let cmd = ["/bin/sh", "-c", "printf '%s' \"$TOKEN\""];
    let policy = json!({
        "items": [id],
        "commands": [{
            "command": cmd,
            "cwd": vault.dir.path(),
            "env": {"TOKEN": {"item": id, "field": "password"}},
        }],
    });
    std::fs::write(&policy_path, policy.to_string()).expect("write policy");
    let unlock = |policy: Option<&std::path::Path>| {
        let mut command = vault.cmd(&["unlock", "--timeout", "1m"], &[]);
        if let Some(path) = policy {
            command.arg("--mcp-policy").arg(path);
        }
        command.env("RS_PASS_DATA_DIR", &data).assert().success();
    };
    unlock(None);
    let (mut mcp, mut stdin, mut stdout) = start_backend(&data, "session");
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 100, "method": "tools/list"})
    )
    .expect("list tools");
    let listed = read_reply(&mut stdout, 100);
    let names = listed["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|tool| tool["name"].as_str().expect("name"))
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(names, ["run_with_secrets", "search"].into());
    {
        let mut tool = tools(&mut stdin, &mut stdout);
        let search = json!({"query": ""});
        assert_eq!(
            tool("search", search.clone()),
            (
                true,
                "The rs-pass CLI unlock session has no MCP policy.".into()
            )
        );
        unlock(Some(&policy_path));
        // The live daemon holds its own immutable snapshot.
        std::fs::remove_file(&policy_path).expect("remove fixture policy");
        let (error, indexed) = tool("search", search.clone());
        assert!(!error);
        let indexed: Value = serde_json::from_str(&indexed).expect("search result");
        assert_eq!(indexed.as_array().expect("items").len(), 1);
        assert_eq!(indexed[0]["id"], id);
        assert_eq!(indexed[0]["fields"], json!(["password"]));
        assert!(!indexed.to_string().contains(SECRET));

        let arguments = json!({
            "command": cmd, "cwd": vault.dir.path(),
            "env": {"TOKEN": format!("rs-pass://{vault_id}/{id}/password")},
        });
        let mut denied = arguments.clone();
        denied["command"][2] = json!("echo another command");
        assert!(tool("run_with_secrets", denied).0);
        let mut denied = arguments.clone();
        denied["env"]["TOKEN"] = json!(format!("rs-pass://{vault_id}/{}/password", hidden.trim()));
        assert!(tool("run_with_secrets", denied).0);
        let mut denied = arguments.clone();
        denied["cwd"] = json!("/");
        assert!(tool("run_with_secrets", denied).0);
        let mut denied = arguments.clone();
        denied["env"]["TOKEN"] = json!(format!("rs-pass://{vault_id}/{id}/notes"));
        assert!(tool("run_with_secrets", denied).0);

        let (error, outcome) = tool("run_with_secrets", arguments);
        assert!(!error, "{outcome}");
        assert!(!outcome.contains(SECRET));
        assert_eq!(
            serde_json::from_str::<Value>(&outcome).expect("outcome")["stdout"],
            "********"
        );

        crate::bare()
            .env("RS_PASS_DATA_DIR", &data)
            .arg("lock")
            .assert()
            .success();
        assert_eq!(
            tool("search", search),
            (
                true,
                "The rs-pass CLI unlock session is unavailable.".into()
            )
        );
    }
    drop(stdin);
    assert!(mcp.wait().expect("wait").success());
}
