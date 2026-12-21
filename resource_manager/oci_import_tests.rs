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
    let mut storage = [0; 32768];
    let mut records = [image_index::ImageRecord::default(); 32];
    assert!(verified.prepare(20479, &mut records, &mut storage).is_err());
    let staged = verified.prepare(20480, &mut records, &mut storage).unwrap();
    assert_eq!(staged.executable, b"app/start");
    assert_eq!(staged.command.program(), Some(b"start".as_slice()));
    let view = image_index::ImageDirectoryView::parse(staged.directory, staged.payload.len() as u64).unwrap();
    let file = view.regular_files().find(|file| file.path == staged.executable).unwrap();
    assert_eq!(&staged.payload[file.offset as usize..(file.offset + file.size) as usize], b"#!/bin/run -q\n");
    use tar_entries::{EntryKind, TarEvent};
    let mut markers = Vec::new();
    let mut links = Vec::new();
    let mut decoder = layer_decoder::LayerDecoder::default();
    decoder
        .visit_entries(&verified, 20480, &mut [0; 512], |layer, event| {
            if let TarEvent::Entry(entry) = event {
                match entry.kind {
                    EntryKind::Remove => markers.push((layer, entry.path.to_vec())),
                    EntryKind::HardLink(link) => links.push((entry.path.to_vec(), link.to_vec())),
                    _ => {}
                }
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(markers, [(1, b"app/.wh.old".to_vec())]);
    assert_eq!(links, [(b"usr/bin/tool".to_vec(), b"usr/bin/run".to_vec())]);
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

#[test]
fn split_tar_records_preserve_long_paths_and_exclude_padding() {
    use tar_entries::{EntryKind, TarEvent, TarReader};
    let output = std::process::Command::new("python3")
        .current_dir("../workloads/container_images")
        .args([
            "-B",
            "-c",
            r#"
import sys
from test_package_oci import layer
sys.stdout.buffer.write(layer({"a"*170: b"x"*513, "d/.wh..wh..opq": b""}))
"#,
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let mut scratch = [0; 512];
    let mut reader = TarReader::new(&mut scratch);
    let mut events = 0;
    let mut bytes = Vec::new();
    for chunk in output.stdout.chunks(37) {
        reader
            .push(chunk, |event| {
                match event {
                    TarEvent::Entry(entry) => {
                        if events == 0 {
                            assert_eq!(entry.path, &[b'a'; 170]);
                            assert_eq!(entry.size, 513);
                            assert_eq!(entry.mode, 0o755);
                        } else {
                            assert_eq!(entry.kind, EntryKind::Opaque);
                        }
                        events += 1;
                    }
                    TarEvent::Data(data) => bytes.extend_from_slice(data),
                }
                Ok(())
            })
            .unwrap();
    }
    reader.finish().unwrap();
    assert_eq!(events, 2);
    assert_eq!(bytes, [b'x'; 513]);
    let mut bad = output.stdout;
    bad[0] ^= 1;
    assert!(TarReader::new(&mut scratch).push(&bad, |_| Ok(())).is_err());
    bad[0] ^= 1;
    let mut partial = TarReader::new(&mut scratch);
    partial.push(&bad[..1025], |_| Ok(())).unwrap();
    assert!(partial.finish().is_err());
    assert!(TarReader::new(&mut []).push(&bad, |_| Ok(())).is_err());
}

#[test]
fn merged_index_preserves_hard_links_and_hides_only_lower_entries() {
    use image_index::{build_index, ImageKind, ImageRecord};
    let output = std::process::Command::new("python3")
        .current_dir("../workloads/container_images")
        .args([
            "-B",
            "-c",
            r#"
import sys,tarfile
from test_package_oci import layer
sys.stdout.buffer.write(layer({
    "d": (tarfile.DIRTYPE, ""), "d/old": b"old", "d/file": b"previous",
    "keep": (tarfile.LNKTYPE,"d/file"), "alias": (tarfile.LNKTYPE,"keep"),
    "gone/deep/path": b"gone", "gone2": b"sibling", "tree/x": b"x"}))
sys.stdout.buffer.write(layer({
    "d/file": b"new", "d/.wh..wh..opq": b"", "gone/live": b"live",
    ".wh.gone": b"", "tree": (tarfile.SYMTYPE,"d")}))
"#,
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let layers = output.stdout.chunks_exact(10240).collect::<Vec<_>>();
    assert_eq!(layers.len(), 2);
    let config = format!(
        r#"{{"os":"linux","architecture":"amd64","rootfs":{{"type":"layers","diff_ids":["{}","{}"]}}}}"#,
        digest(layers[0]),
        digest(layers[1])
    );
    let document = manifest(config.as_bytes(), &layers);
    let packet = frame(document.as_bytes(), config.as_bytes(), &layers);
    let image = import_image(&digest(document.as_bytes()), &packet).unwrap();
    let mut records = [ImageRecord::default(); 16];
    let mut names = [0; 512];
    let mut payload = Vec::new();
    let index = build_index(&image, 20480, &mut records, &mut names, &mut [], |chunk| {
        payload.extend_from_slice(chunk);
        Ok(())
    })
    .unwrap();
    assert_eq!(index.payload_bytes, payload.len() as u64);
    assert_eq!(index.entries().len(), 7);
    let mut directory = [0; 1024];
    let len = index.write_directory(&mut directory).unwrap();
    let parse =
        |bytes: &[u8]| image_index::ImageDirectoryView::parse(bytes, index.payload_bytes).is_some();
    let view =
        image_index::ImageDirectoryView::parse(&directory[..len], index.payload_bytes).unwrap();
    assert!(view.entries().eq(index.entries()));
    for entry in index.entries() {
        assert_eq!(view.lookup(entry.path), Some(entry));
    }
    assert!(view.lookup(b"d/old").is_none());
    assert!(image_index::ImageDirectoryView::parse(&directory[..len], 0).is_none());
    assert!(!parse(&directory[..len + 1]));
    for end in 0..len {
        assert!(!parse(&directory[..end]));
    }
    let mut corrupt = directory;
    corrupt[..8].fill(255);
    assert!(!parse(&corrupt[..len]));
    let start = directory.windows(6).position(|w| w == b"d/file").unwrap();
    directory[start] = b'/';
    assert!(!parse(&directory[..len]));
    assert!(index.write_directory(&mut directory[..len - 1]).is_none());
    for path in [
        b"d/old".as_slice(),
        b"gone/deep/path",
        b"tree/x",
        b"d/.wh..wh..opq",
        b".wh.gone",
    ] {
        assert!(index.lookup(path).is_none());
    }
    let read = |path: &[u8]| {
        let ImageKind::Regular { offset, size } = index.lookup(path).unwrap().kind else {
            panic!()
        };
        &payload[offset as usize..(offset + size) as usize]
    };
    assert_eq!(read(b"gone/live"), b"live");
    assert_eq!(read(b"gone2"), b"sibling");
    assert_eq!(read(b"d/file"), b"new");
    assert_eq!(read(b"keep"), b"previous");
    assert_eq!(
        index.lookup(b"keep").unwrap().inode,
        index.lookup(b"alias").unwrap().inode
    );
    assert_eq!(index.lookup(b"tree").unwrap().link, b"d");
    assert_eq!(index.lookup(b"d").unwrap().kind, ImageKind::Directory);
    assert_eq!(
        build_index(&image, 20480, &mut [], &mut names, &mut [], |_| Ok(())).unwrap_err(),
        LayerError::StorageFull
    );
    assert_eq!(
        build_index(&image, 20480, &mut records, &mut [], &mut [], |_| Ok(())).unwrap_err(),
        LayerError::StorageFull
    );
    assert_eq!(
        build_index(&image, 20480, &mut records, &mut names, &mut [], |_| Err(
            LayerError::StorageFull
        ))
        .unwrap_err(),
        LayerError::StorageFull
    );
}

#[test]
fn launch_sources_are_exclusive_and_budgets_are_required() {
    use crate::launch_request::{decode_launch, LaunchSource};
    let id = digest(b"image");
    let request = |source: &str| {
        format!(
            r#"{{"source":{{{source}}},"network":{{"ipv4":"10.0.2.15"}},"budget":{{"memory_pages":4096,"writable_pages":64,"vcpus":2}}}}"#
        )
    };
    for (op, source) in [
        ("run", LaunchSource::Run(&id)),
        ("freeze_when_ready", LaunchSource::FreezeWhenReady(&id)),
    ] {
        let packet = request(&format!(r#""{op}":"{id}""#));
        assert_eq!(decode_launch(packet.as_bytes()).unwrap().source, source);
    }
    let clone = request(r#""clone":{"id":0,"generation":7}"#);
    assert!(
        matches!(decode_launch(clone.as_bytes()).unwrap().source, LaunchSource::Clone(t) if t.generation.get() == 7)
    );
    let offline = clone.replace(r#""network":{"ipv4":"10.0.2.15"},"#, "");
    assert!(decode_launch(offline.as_bytes()).unwrap().network.is_none());
    for invalid in [
        request(r#""run":"tag""#),
        request(r#""clone":{"id":0,"generation":0}"#),
        request(&format!(
            r#""run":"{id}","clone":{{"id":0,"generation":7}}"#
        )),
        clone.replace("10.0.2.15", "0.0.0.0"),
        clone.replace("10.0.2.15", "127.0.0.1"),
        clone.replace("10.0.2.15", "10.0.2.256"),
        clone.replace(r#""ipv4""#, r#""listen_port":0,"ipv4""#),
        clone.replace(r#""ipv4""#, r#""listen_port":65536,"ipv4""#),
        clone.replace("4096", "0"),
        clone.replace("vcpus", "unknown"),
        clone + "{}",
    ] {
        assert!(decode_launch(invalid.as_bytes()).is_none(), "{invalid}");
    }
}

fn fragment(offset: usize, total: usize, bytes: &[u8]) -> Vec<u8> {
    let mut packet = Vec::from((offset as u64).to_le_bytes());
    packet.extend_from_slice(&(total as u64).to_le_bytes());
    packet.extend_from_slice(bytes);
    packet
}

#[test]
fn interrupted_upload_never_dispatches_partial_or_spliced_requests() {
    use control_port::{ControlPort, ControlResult, ControlUpload};
    use core::sync::atomic::Ordering::{Acquire, Release};
    let port = ControlPort::EMPTY;
    let writer = toy_ipc::byte_ring::RingWriter {
        bytes: &port.bytes, published: &port.published, readers: [&port.acknowledged],
    };
    let mut storage = [0; 128];
    let mut upload = ControlUpload::new(&mut storage);
    let mut seq = 254u8;
    for (offset, total, data, expected) in [
        (0, 5, b"abc".as_slice(), ControlResult::Continue),
        (2, 5, b"x", ControlResult::InvalidRequest),
        (3, 5, b"yz", ControlResult::InvalidRequest),
        (0, 5, b"abc", ControlResult::Continue),
        (3, 4, b"x", ControlResult::InvalidRequest),
        (0, 129, b"x", ControlResult::InvalidRequest),
        (0, 5, b"abc", ControlResult::Continue),
        (0, 3, b"a", ControlResult::Continue),
        (2, 3, b"x", ControlResult::InvalidRequest),
        (usize::MAX, 5, b"abc", ControlResult::InvalidRequest),
    ] {
        seq = seq.wrapping_add(1);
        assert!(writer.write_frame(&fragment(offset, total, data), &port.length, || {}));
        port.wake.store(seq, Release);
        port.receive(&mut upload, |_| panic!("unexpected dispatch"));
        assert_eq!(port.completed.load(Acquire), seq);
        assert_eq!(port.result.load(Acquire), expected as u8);
    }
    assert_eq!(storage, [0; 128]);
}

#[test]
fn control_ring_validates_deployment_and_recovers_after_bad_input() {
    use control_port::{ControlPort, ControlResult};
    use core::sync::atomic::Ordering::{Acquire, Release};
    use toy_ipc::byte_ring::RingWriter;
    let port = ControlPort::EMPTY;
    let writer = RingWriter {
        bytes: &port.bytes, published: &port.published, readers: [&port.acknowledged],
    };
    let mut scratch = std::vec![0; 1024 * 1024];
    let mut upload = control_port::ControlUpload::new(&mut scratch);
    let mut send = |packet: &[u8], expected: ControlResult| {
        let mut offset = 0;
        loop {
            let seq = port.completed.load(Acquire).wrapping_add(1);
            let end = (offset + port.bytes.len() - 16).min(packet.len());
            let part = fragment(offset, packet.len(), &packet[offset..end]);
            assert!(writer.write_frame(&part, &port.length, || {}));
            port.wake.store(seq, Release);
            port.receive(&mut upload, |request| {
                let control_port::ControlRequest::Run(bytes) = request else { panic!() };
                use toy_abi::image_handoff::ImageHandoff;
                let image = ImageHandoff::parse(bytes).unwrap();
                assert_eq!(image.executable, b"program");
                assert_eq!(image.resolve_executable(b"/large").unwrap(), &[b'x'; 200000]);
                assert_eq!(image.resolve_executable(b"/lib/ld"), Some(b"loader".as_slice()));
                assert_eq!(image.resolve_executable(b"/lib/missing"), None);
                assert_eq!(image.resolve_executable(b"lib/ld"), None);
                assert_eq!(image.path, b"/program");
                assert_eq!(image.packet, b"\x01\0/program\0");
                assert_eq!(image.cwd, b"/");
                assert_eq!(image.limits.memory_pages, 256);
                assert_eq!(image.limits.writable_files, 17);
                    assert_eq!(image.limits.ipv4, [10, 0, 2, 15]);
                    assert_eq!(image.limits.listen_port.unwrap().get(), 9123);
                assert!(ImageHandoff::parse(&bytes[..bytes.len()-1]).is_none());
                for word in [0, 5, 6, 7, 8, 9, 10, 11] {
                    let mut damaged = bytes.to_vec();
                    damaged[word*8..word*8+8].fill(255);
                    assert!(ImageHandoff::parse(&damaged).is_none());
                }
                ControlResult::Verified
            });
            assert_eq!(port.completed.load(Acquire), seq);
            if end == packet.len() {
                assert_eq!(port.result.load(Acquire), expected as u8);
                break;
            }
            assert_eq!(port.result.load(Acquire), ControlResult::Continue as u8);
            offset = end;
        }
    };
    let tar = std::process::Command::new("python3")
        .current_dir("../workloads/container_images")
        .args(["-B", "-c", "import sys; from test_package_oci import layer; sys.stdout.buffer.write(layer({'program': b'program', 'lib/ld': (b'2', '../loader'), 'loader': b'loader', 'large': b'x' * 200000}))"])
        .output().unwrap();
    assert!(tar.status.success());
    let layer = tar.stdout.as_slice();
    let deployment = |config: &[u8]| {
        let doc = manifest(config, &[layer]);
        let request = format!(r#"{{"source":{{"run":"{}"}},"network":{{"ipv4":"10.0.2.15","listen_port":9123}},"budget":{{"memory_pages":256,"writable_pages":0,"writable_files":17,"vcpus":1}}}}"#, digest(doc.as_bytes()));
        let mut packet = Vec::from((request.len() as u64).to_le_bytes());
        packet.extend_from_slice(request.as_bytes());
        packet.extend(frame(doc.as_bytes(), config, &[layer]));
        packet
    };
    let config = format!(r#"{{"os":"linux","architecture":"amd64","config":{{"Cmd":["/program"]}},"rootfs":{{"type":"layers","diff_ids":["{}"]}}}}"#, digest(layer));
    let mut packet = deployment(config.as_bytes());
    send(&[], ControlResult::InvalidRequest);
    send(&packet, ControlResult::Verified);
    *packet.last_mut().unwrap() ^= 1;
    send(&packet, ControlResult::InvalidImage);
    *packet.last_mut().unwrap() ^= 1;
    send(&packet, ControlResult::Verified);
    send(&deployment(CONFIG), ControlResult::Unsupported);
    send(&deployment(config.replace("/program", "/absent").as_bytes()), ControlResult::Unsupported);
    send(&deployment(config.replace(&digest(layer), &digest(b"wrong")).as_bytes()), ControlResult::InvalidImage);
    send(&packet, ControlResult::Verified);
    assert!(scratch.iter().all(|&b| b == 0));
}

#[test]
fn image_command_orders_fields_and_decodes_strings() {
    fn encode<'a>(config: &[u8], out: &'a mut [u8]) -> Option<image_command::ImageCommand<'a>> {
        VerifiedImage { manifest: &[], config, layers: &[] }.command(out)
    }
    let mut storage = [0; 128];
    let config = br#"{"config":{"Env":["A=x\\y","B=\u03bb"],"Cmd":["","x\ny"],"WorkingDir":"/work","Entrypoint":["/bin/tool","-c"]}}"#;
    let cmd = encode(config, &mut storage).unwrap();
    assert_eq!(cmd.packet, b"\x04\x02/bin/tool\0-c\0\0x\ny\0A=x\\y\0B=\xce\xbb\0");
    assert_eq!(cmd.program(), Some(&b"/bin/tool"[..]));
    assert_eq!(cmd.cwd, b"/work");
    assert!(encode(config, &mut [0; 8]).is_none());
    let cmd = encode(br#"{"config":{"Cmd":["bin"],"Env":null,"Entrypoint":null}}"#, &mut storage).unwrap();
    assert_eq!(cmd.packet, b"\x01\0bin\0");
    assert_eq!(cmd.cwd, b"/");
    for bad in [r#"{}"#,r#"{"Cmd":[""]}"#,r#"{"Cmd":["a\u0000b"]}"#,r#"{"Cmd":["x"],"Cmd":["y"]}"#,r#"{"Cmd":["x"],"WorkingDir":"rel"}"#] {
        assert!(encode(format!(r#"{{"config":{bad}}}"#).as_bytes(), &mut storage).is_none());
    }
}

#[test]
fn stop_requires_one_exact_token_and_no_image() {
    use control_port::{ControlPort, ControlRequest, ControlResult};
    use core::sync::atomic::Ordering::{Acquire, Release};
    let port = ControlPort::EMPTY;
    let writer = toy_ipc::byte_ring::RingWriter {
        bytes: &port.bytes, published: &port.published, readers: [&port.acknowledged],
    };
    for (seq, json, extra) in [
        (1, r#"{"stop":0}"#, false), (2, r#"{"stop":16777216}"#, false),
        (3, r#"{"stop":7,"other":0}"#, false), (4, r#"{"stop":7}"#, true),
        (5, r#"{"stop":7}"#, false),
    ] {
        let mut frame = Vec::from((json.len() as u64).to_le_bytes());
        frame.extend_from_slice(json.as_bytes());
        if extra { frame.push(0); }
        assert!(writer.write_frame(&fragment(0, frame.len(), &frame), &port.length, || {}));
        port.wake.store(seq, Release);
        port.receive(&mut control_port::ControlUpload::new(&mut [0; 256]), |request| {
            assert_eq!(seq, 5);
            assert_eq!(port.accepted.load(Acquire), seq);
            assert_eq!(port.completed.load(Acquire), seq - 1);
            assert!(matches!(request, ControlRequest::Stop(id) if id.token() == 7));
            ControlResult::Stopped
        });
        assert_eq!(port.completed.load(Acquire), seq);
        let expected = if seq == 5 { ControlResult::Stopped } else { ControlResult::InvalidRequest };
        assert_eq!(port.result.load(Acquire), expected as u8);
    }
}

#[test]
fn blob_headers_allow_unaligned_records_and_preserve_input_on_failure() {
    let mut records = &b"\x01\0\0\0\0\0\0\0a\x02\0\0\0\0\0\0\0bc"[..];
    assert_eq!(take_blob(&mut records), Some(&b"a"[..]));
    assert_eq!(take_blob(&mut records), Some(&b"bc"[..]));
    assert!(records.is_empty());

    for invalid in [&[0_u8; 7][..], &[255; 8], &[1, 0, 0, 0, 0, 0, 0, 0]] {
        let mut input = invalid;
        assert_eq!(take_blob(&mut input), None);
        assert_eq!(input, invalid);
    }
}
