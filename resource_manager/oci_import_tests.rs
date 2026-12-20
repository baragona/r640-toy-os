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

fn frame(manifest: &[u8], config: &[u8], layers: &[&[u8]]) -> Vec<u8> {
    let mut packet = Vec::from([0; 8]);
    for data in [manifest, config].into_iter().chain(layers.iter().copied()) {
        packet.extend_from_slice(&(data.len() as u64).to_le_bytes());
        packet.extend_from_slice(data);
    }
    let size = packet.len() as u64 - 8;
    packet[..8].copy_from_slice(&size.to_le_bytes());
    packet
}

fn verify_image(
    id: &str,
    document: &[u8],
    config: &[u8],
    layers: &[&[u8]],
) -> Result<(), ImportError> {
    import_image(id, &frame(document, config, layers)).map(|_| ())
}

#[test]
fn only_exact_ordered_blobs_are_accepted() {
    let layers: &[&[u8]] = &[b"lower", b"upper"];
    let document = manifest(CONFIG, layers);
    let bytes = document.as_bytes();
    let id = digest(bytes);
    let packet = frame(bytes, CONFIG, layers);
    let verified = import_image(&id, &packet).unwrap();
    assert_eq!(verified.manifest(), bytes);
    assert_eq!(verified.config(), CONFIG);
    assert!(verified.layers().eq(layers.iter().copied()));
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

#[test]
fn frame_boundaries_cannot_consume_the_next_request() {
    let layers: &[&[u8]] = &[b"abc"];
    let document = manifest(CONFIG, layers);
    let id = digest(document.as_bytes());
    let mut bytes = frame(document.as_bytes(), CONFIG, layers);
    for end in 0..bytes.len() {
        assert!(import_image(&id, &bytes[..end]).is_err());
    }
    bytes.push(0);
    assert_eq!(
        import_image(&id, &bytes).unwrap_err(),
        ImportError::InvalidFrame
    );
    bytes.pop();
    for offset in [
        0,
        8,
        16 + document.len(),
        24 + document.len() + CONFIG.len(),
    ] {
        let mut invalid = bytes.clone();
        invalid[offset..offset + 8].fill(255);
        assert!(import_image(&id, &invalid).is_err());
    }
}

#[test]
fn client_stream_imports_original_oci_layers() {
    let output = std::process::Command::new("python3")
        .current_dir("../workloads/container_images")
        .args([
            "-B",
            "-c",
            r#"
from test_package_oci import layout
from stream_oci import send_image
from pathlib import Path
import json, sys, tempfile
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    layout(root)
    digest = json.loads((root / "index.json").read_bytes())["manifests"][0]["digest"]
    print(digest, flush=True)
    send_image(root, digest, sys.stdout.buffer)
"#,
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    let mut parts = output.stdout.splitn(2, |&b| b == b'\n');
    let id = core::str::from_utf8(parts.next().unwrap()).unwrap();
    let mut packet = parts.next().unwrap().to_vec();
    let verified = import_image(id, &packet).unwrap();
    assert_eq!(verified.layers().count(), 2);
    *packet.last_mut().unwrap() ^= 1;
    assert!(import_image(id, &packet).is_err());
}

#[test]
fn layer_decode_checks_budget_checksum_and_uncompressed_identity() {
    use crate::layer_decoder::{LayerDecoder, LayerError};
    let original = b"abc".repeat(40000);
    let compressed = std::process::Command::new("python3")
        .args([
            "-c",
            "import gzip,sys;sys.stdout.buffer.write(gzip.compress(b'abc'*40000))",
        ])
        .output()
        .unwrap();
    assert!(compressed.status.success());
    let mut decoder = LayerDecoder::default();
    let mut run = |layers: &[&[u8]], limit, id: &str| {
        let config = format!(
            r#"{{"os":"linux","architecture":"amd64","rootfs":{{"type":"layers","diff_ids":["{id}","{id}"]}}}}"#
        );
        let document = manifest(config.as_bytes(), layers);
        let packet = frame(document.as_bytes(), config.as_bytes(), layers);
        let image = import_image(&digest(document.as_bytes()), &packet).unwrap();
        let mut received = [Vec::new(), Vec::new()];
        let total = decoder.unpack(&image, limit, |index, chunk| {
            received[index].extend_from_slice(chunk);
            Ok(())
        })?;
        assert_eq!(received[0], original);
        assert_eq!(received[1], original);
        Ok(total)
    };
    let layers = &[compressed.stdout.as_slice(), original.as_slice()];
    let id = digest(&original);
    assert_eq!(run(layers, 240000, &id), Ok(240000));
    assert_eq!(run(layers, 239999, &id), Err(LayerError::BudgetExceeded));
    assert_eq!(
        run(layers, 240000, &digest(b"other")),
        Err(LayerError::DigestMismatch)
    );
    let mut corrupt = compressed.stdout;
    let crc = corrupt.len() - 8;
    corrupt[crc] ^= 1;
    assert_eq!(
        run(&[&corrupt, &original], 240000, &id),
        Err(LayerError::InvalidGzip)
    );
}
