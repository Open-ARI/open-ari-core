// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ncdents, LLC.
//! Library code must not use private-key operations. OpenARI only verifies.

#[test]
fn library_code_uses_only_public_keys() {
    let source = include_str!("../src/lib.rs");
    for forbidden in [
        "PrivateKey",
        "SigningKey",
        "sign_with_rng",
        "pss_sign",
        "decrypt",
    ] {
        assert!(
            !source.contains(forbidden),
            "src/lib.rs mentions {forbidden}; library code only verifies signatures"
        );
    }
}
