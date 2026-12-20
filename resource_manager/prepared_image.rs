// SPDX-License-Identifier: GPL-2.0-only
//! Assemble a launch in unpublished storage owned by the request handler.
use super::{
    image_command::ImageCommand,
    image_index::{build_index, ImageDirectoryView, ImageKind, ImageRecord},
    LayerError, VerifiedImage,
};
use LayerError::{InvalidArchive, StorageFull};

#[derive(Debug)]
#[must_use]
pub struct PreparedImage<'a> {
    pub command: ImageCommand<'a>,
    pub directory: &'a [u8],
    pub payload: &'a [u8],
    /// Resolved image-relative name, independent of argv[0].
    pub executable: &'a [u8],
}

impl VerifiedImage<'_> {
    /// The frame remains immutable through diff-ID verification. Only the
    /// returned slices may be handed off, and only until storage is reused.
    pub fn prepare<'a>(
        &self,
        budget: u64,
        records: &mut [ImageRecord],
        storage: &'a mut [u8],
    ) -> Result<PreparedImage<'a>, LayerError> {
        let command = self.command(storage).ok_or(LayerError::InvalidRootfs)?;
        let command_len = command.packet.len() + command.cwd.len();
        let packet_len = command.packet.len();
        let (encoded, workspace) = storage.split_at_mut(command_len);
        let (packet, cwd) = encoded.split_at(packet_len);
        let command = ImageCommand { packet, cwd };

        // Reuse the extended-header scratch for the published directory.
        let (metadata, payload) = workspace.split_at_mut(workspace.len() / 2);
        let (names, directory) = metadata.split_at_mut(metadata.len() / 3);
        let mut used = 0usize;
        let index = build_index(self, budget, records, names, directory, |bytes| {
            let end = used.checked_add(bytes.len()).ok_or(StorageFull)?;
            payload
                .get_mut(used..end)
                .ok_or(StorageFull)?
                .copy_from_slice(bytes);
            used = end;
            Ok(())
        })?;
        let len = index.write_directory(directory).ok_or(StorageFull)?;
        let directory = &directory[..len];
        let view = ImageDirectoryView::parse(directory, used as u64).ok_or(InvalidArchive)?;
        let executable = resolve_program(&command, &view).ok_or(LayerError::InvalidRootfs)?;
        Ok(PreparedImage {
            command,
            directory,
            payload: &payload[..used],
            executable,
        })
    }
}

fn resolve_program<'a>(
    command: &ImageCommand<'_>,
    view: &ImageDirectoryView<'a>,
) -> Option<&'a [u8]> {
    let program = command.program()?;
    let lookup = |dir: &[u8]| {
        let mut path = [0; 4096];
        let mut used = 0usize;
        let base = if dir.starts_with(b"/") || program.starts_with(b"/") {
            &[][..]
        } else {
            command.cwd
        };
        for part in [base, dir, program] {
            if part.is_empty() {
                continue;
            }
            if used != 0 && path[used - 1] != b'/' {
                *path.get_mut(used)? = b'/';
                used += 1;
            }
            let end = used.checked_add(part.len())?;
            path.get_mut(used..end)?.copy_from_slice(part);
            used = end;
        }
        let entry = view.resolve_regular(&path[..used], &mut [0; 4096])?;
        if let ImageKind::Regular { size: 1.., .. } = entry.kind {
            if entry.mode & 0o111 != 0 {
                return Some(entry.path);
            }
        }
        None
    };
    if program.contains(&b'/') {
        return lookup(b"");
    }
    let path = command.packet[2..]
        .split(|&b| b == 0)
        .skip(usize::from(command.packet[0]))
        .find_map(|field| field.strip_prefix(b"PATH="))?;
    path.split(|&b| b == b':').find_map(lookup)
}

impl VerifiedImage<'_> {
    /// Compact the disjoint staging areas in place before leaving the VM.
    pub fn handoff<'a>(
        &self,
        limits: toy_abi::image_handoff::ImageLimits,
        records: &mut [ImageRecord],
        buffer: &'a mut [u8],
    ) -> Result<&'a [u8], LayerError> {
        use toy_abi::image_handoff::HEADER_BYTES;
        let budget = limits
            .memory_pages
            .checked_mul(4096)
            .ok_or(LayerError::BudgetExceeded)?;
        let (header, storage) = buffer
            .split_at_mut_checked(HEADER_BYTES)
            .ok_or(StorageFull)?;
        let base = storage.as_ptr() as usize;
        let staged = self.prepare(budget, records, storage)?;
        let offset = |slice: &[u8]| {
            (slice.as_ptr() as usize)
                .checked_sub(base)
                .ok_or(StorageFull)
        };
        let dir = offset(staged.directory)?;
        let payload = offset(staged.payload)?;
        let name = offset(staged.executable)?
            .checked_sub(dir)
            .ok_or(StorageFull)?;
        let packet = staged.command.packet.len();
        let cwd = staged.command.cwd.len();
        let dir_len = staged.directory.len();
        let file_bytes = staged.payload.len();
        let path_len = staged.executable.len() + 1;
        let dir_start = packet + cwd;
        let data_start = dir_start + dir_len;
        let path_start = data_start + file_bytes;
        let end = path_start
            .checked_add(path_len)
            .filter(|&n| n <= storage.len())
            .ok_or(StorageFull)?;
        header.copy_from_slice(
            &limits
                .header([packet, cwd, dir_len, file_bytes, path_len])
                .ok_or(StorageFull)?,
        );
        // Only move ranges toward the front. The executable name is a
        // subslice of the directory, so read it from the relocated copy.
        storage.copy_within(dir..dir + dir_len, dir_start);
        storage.copy_within(payload..payload + file_bytes, data_start);
        storage[path_start] = b'/';
        let start = dir_start + name;
        storage.copy_within(start..start + path_len - 1, path_start + 1);
        Ok(&buffer[..HEADER_BYTES + end])
    }
}
