// SPDX-License-Identifier: GPL-2.0-only
extern crate std;
use super::*;
use std::{format, string::String, vec::Vec};

fn digest(data: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(data))
}

fn descriptor(data: &[u8]) -> String {
    format!(r#"{{"size":{},"digest":"{}"}}"#, data.len(), digest(data))
}

fn manifest(config: &[u8], layers: &[&[u8]]) -> String {
    let entries = layers
        .iter()
        .map(|data| descriptor(data))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{"layers":[{entries}],"config":{},"schemaVersion":2}}"#,
        descriptor(config)
    )
}

const CONFIG: &[u8] = br#"{"os":"linux","architecture":"amd64","config":{"Env":["K=[{"]}}"#;

#[test]
fn only_exact_ordered_blobs_are_accepted() {
    let layers: &[&[u8]] = &[b"lower", b"upper"];
    let document = manifest(CONFIG, layers);
    let bytes = document.as_bytes();
    let id = digest(bytes);
    let verified = verify_image(&id, bytes, CONFIG, layers).unwrap();
    assert_eq!(verified.manifest(), bytes);
    assert_eq!(verified.config(), CONFIG);
    assert_eq!(verified.layers(), layers);
    assert_eq!(
        verify_image(&digest(CONFIG), bytes, CONFIG, layers).unwrap_err(),
        ImportError::ManifestDigest
    );
    assert_eq!(
        verify_image(&id, bytes, b"{}", layers).unwrap_err(),
        ImportError::InvalidConfig
    );
    for invalid in [
        &[b"upper".as_slice(), b"lower"][..],
        &[b"lower", b"uppEr"],
        &[b"lower"],
        &[b"lower", b"upper", b"extra"],
    ] {
        assert!(verify_image(&id, bytes, CONFIG, invalid).is_err());
    }
}

#[test]
fn reject_bad_descriptors_and_wrong_platform() {
    let document = manifest(CONFIG, &[b"blob"]);
    for invalid in [
        document.replace("\"size\":4,", "\"size\":5,"),
        document.replace("\"layers\":", "\"layers\":[],\"layers\":"),
        format!("{document} trailing"),
    ] {
        assert!(verify_image(
            &digest(invalid.as_bytes()),
            invalid.as_bytes(),
            CONFIG,
            &[b"blob"]
        )
        .is_err());
    }
    let config = br#"{"os":"linux","architecture":"arm64"}"#;
    let document = manifest(config, &[]);
    assert_eq!(
        verify_image(
            &digest(document.as_bytes()),
            document.as_bytes(),
            config,
            &[]
        )
        .unwrap_err(),
        ImportError::UnsupportedPlatform
    );
}
