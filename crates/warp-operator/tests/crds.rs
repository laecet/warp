//! The CRDs render, carry status subresources, and keep role documents whole.

#[test]
fn crds_render_with_status_and_open_schemas() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_warp-operator")).arg("crds").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let yaml = String::from_utf8(output.stdout).unwrap();
    for kind in ["WarpUser", "WarpRole", "WarpOidcConnector", "WarpSamlConnector", "WarpJoinToken"] {
        assert!(yaml.contains(&format!("kind: {kind}")), "missing {kind}");
    }
    assert_eq!(yaml.matches("subresources:").count(), 5, "every resource has a status subresource");
    assert!(yaml.contains("x-kubernetes-preserve-unknown-fields: true"), "role documents are free-form");
    assert!(yaml.contains("name: warpusers.warp.dev"));
    assert!(yaml.contains("- wuser"));
}
