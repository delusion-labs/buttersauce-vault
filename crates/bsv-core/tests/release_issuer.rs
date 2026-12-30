#![cfg(not(debug_assertions))]

#[test]
fn release_without_injected_issuer_rejects_runtime_development_override() {
    assert!(
        option_env!("BSV_LICENSE_ISSUER_PUBKEY").is_none(),
        "run this test without an injected issuer"
    );
    std::env::set_var(
        "BSV_LICENSE_PUBKEY",
        "5c3f3218bf7f1b8bf1d6b5b590fe82af2af728e64cb77491e6f67c774aa46b31",
    );
    assert!(bsv_core::license::trusted_issuer_key().is_err());

    // Confirm BSV_ALLOW_TEST_SSH is compiled out without the non-default test-hooks feature.
    std::env::set_var("BSV_ALLOW_TEST_SSH", "1");
    assert!(!bsv_core::ssh::test_ssh_allowed());
}
