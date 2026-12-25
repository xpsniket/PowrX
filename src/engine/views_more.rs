// Included by `views.rs` (textual include, same module scope).

impl Analyzer<'_> {
    // -----------------------------------------------------------------------
    // PDF
    // -----------------------------------------------------------------------

    pub(super) fn inspect_pdf(&mut self, data: &[u8], prefix: &str, depth: u8) {
        let extracted = containers::extract_pdf_flate_streams(
            data,
            MAX_PDF_STREAMS,
            MAX_PDF_STREAM_BYTES,
            MAX_PDF_TOTAL_BYTES,
        );

        if extracted.skipped > 0 {
            self.add_caveat(format!(
                "{prefix}: {} of {} FlateDecode stream(s) could not be decoded or exceeded the inspection cap and were not scanned.",
                extracted.skipped, extracted.flate_seen
            ));
        }
        if extracted.truncated > 0 {
            self.add_caveat(format!(
                "{prefix}: {} decoded FlateDecode stream(s) exceeded the {} per-stream cap and were scanned only up to that cap.",
                extracted.truncated,
                human_bytes(MAX_PDF_STREAM_BYTES as u64)
            ));
        }

        const OTHER_FILTERS: &[&str] = &[
            "LZWDecode",
            "ASCII85Decode",
            "ASCIIHexDecode",
            "RunLengthDecode",
            "CCITTFaxDecode",
            "JBIG2Decode",
            "DCTDecode",
            "JPXDecode",
            "Crypt",
        ];
        let mut found_filters: Vec<&str> = Vec::new();
        for filter in OTHER_FILTERS {
            if memchr::memmem::find(data, filter.as_bytes()).is_some() {
                found_filters.push(filter);
            }
        }
        if !found_filters.is_empty() {
            self.add_caveat(format!(
                "{prefix}: stream or security filters that PowrX does not decode are present ({}); data encoded only with those filters is covered only by raw-byte scanning.",
                found_filters.join(", ")
            ));
        }
        if memchr::memmem::find(data, b"/Encrypt").is_some() {
            self.add_caveat(format!(
                "{prefix}: the PDF declares encryption (/Encrypt); encrypted strings and streams cannot be decoded by static inspection."
            ));
        }

        for stream in extracted.streams {
            let label = format!("{prefix} › FlateDecode stream #{}", stream.index);
            let status = if stream.truncated {
                LayerStatus::Partial
            } else {
                LayerStatus::Scanned
            };
            let note = stream.truncated.then(|| {
                format!(
                    "Decoded stream exceeded {}; only the first {} were inspected.",
                    human_bytes(MAX_PDF_STREAM_BYTES as u64),
                    human_bytes(MAX_PDF_STREAM_BYTES as u64)
                )
            });
            if !self.derive_layer(
                &label,
                "pdf_stream",
                stream.data.len() as u64,
                depth + 1,
                status,
                note,
            ) {
                break;
            }
            if stream.truncated {
                self.add_caveat(format!(
                    "{label}: decoded stream output exceeded {} and was truncated before inspection.",
                    human_bytes(MAX_PDF_STREAM_BYTES as u64)
                ));
            }
            self.inspect_blob(&stream.data, &label, depth + 1, true, false, true);
        }
    }

    // -----------------------------------------------------------------------
    // ZIP / OOXML packages
    // -----------------------------------------------------------------------

    pub(super) fn inspect_zip(&mut self, data: &[u8], prefix: &str, depth: u8, ooxml_pkg: bool) {
        let mut archive = match ZipArchive::new(Cursor::new(data)) {
            Ok(archive) => archive,
            Err(err) => {
                self.add_caveat(format!(
                    "{prefix}: ZIP central directory could not be parsed ({err}); archive entries were not inspected."
                ));
                return;
            }
        };

        let total_entries = archive.len();
        if total_entries > MAX_ZIP_ENTRIES {
            self.add_caveat(format!(
                "{prefix}: archive lists {total_entries} entries; only the first {MAX_ZIP_ENTRIES} were considered."
            ));
        }
        let limit = total_entries.min(MAX_ZIP_ENTRIES);

        let mut exec_entries: Vec<String> = Vec::new();
        let mut total_extracted: u64 = 0;
        let mut has_vba = false;
        let mut encrypted: Vec<String> = Vec::new();
        let mut unreadable: Vec<String> = Vec::new();
        let mut skipped_remaining = 0usize;

        for i in 0..limit {
            // Peek at metadata through a raw handle: this works for encrypted
            // entries too, which `by_index` refuses without a password.
            let Ok(raw) = archive.by_index_raw(i) else {
                self.add_caveat(format!(
                    "{prefix}: central-directory entry #{i} could not be opened."
                ));
                continue;
            };
            let raw_name = raw.name().to_string();
            if raw_name.ends_with('/') || raw_name.ends_with('\\') {
                continue;
            }
            let declared = raw.size();
            let compressed = raw.compressed_size();
            let is_encrypted = raw.encrypted();
            drop(raw);
            let short = display_entry_name(&raw_name);
            let lowered = raw_name.replace('\\', "/").to_ascii_lowercase();
            let layer_name = format!("{prefix} › {short}");

            if let Some(reason) = traversal_reason(&raw_name) {
                self.emit(
                    "ARCHIVE_PATH_TRAVERSAL",
                    format!(
                        "Entry \"{short}\" in {prefix} has a {reason}; extractors that do not normalise names can be tricked into writing outside the destination folder."
                    ),
                    evidence_empty(prefix),
                );
            }

            if is_encrypted {
                encrypted.push(short.clone());
                self.skip_layer(
                    &layer_name,
                    "zip_entry",
                    depth + 1,
                    "Encrypted entry: not decrypted or scanned.".to_string(),
                );
                continue;
            }

            let ratio = if compressed > 0 {
                declared as f64 / compressed as f64
            } else {
                0.0
            };
            let bomb = (compressed > 0
                && declared >= 1024 * 1024
                && declared / compressed.max(1) >= 100)
                || declared >= 512 * 1024 * 1024;
            if bomb {
                self.emit(
                    "ARCHIVE_BOMB",
                    format!(
                        "Entry \"{short}\" in {prefix} declares {} of output from {} of compressed data (ratio {:.0}:1); expansion was stopped before decompression.",
                        human_bytes(declared),
                        human_bytes(compressed),
                        ratio
                    ),
                    evidence_empty(prefix),
                );
                self.skip_layer(
                    &layer_name,
                    "zip_entry",
                    depth + 1,
                    format!(
                        "Declared expansion ({ratio:.0}:1, {}) exceeded the expansion safety limit; entry not read.",
                        human_bytes(declared)
                    ),
                );
                self.add_caveat(format!(
                    "{prefix}: entry \"{short}\" was not expanded because its declared size ({} from {}) is bomb-like.",
                    human_bytes(declared),
                    human_bytes(compressed)
                ));
                continue;
            }
            if declared > MAX_ZIP_ENTRY_BYTES {
                self.skip_layer(
                    &layer_name,
                    "zip_entry",
                    depth + 1,
                    format!(
                        "Declared size {} exceeds the {} per-entry inspection cap; entry not read.",
                        human_bytes(declared),
                        human_bytes(MAX_ZIP_ENTRY_BYTES)
                    ),
                );
                self.add_caveat(format!(
                    "{prefix}: entry \"{short}\" declares {}, above the {} per-entry cap; it was not inspected.",
                    human_bytes(declared),
                    human_bytes(MAX_ZIP_ENTRY_BYTES)
                ));
                continue;
            }
            if total_extracted.saturating_add(declared) > MAX_ZIP_TOTAL_BYTES {
                skipped_remaining = limit - i;
                break;
            }

            let mut file = match archive.by_index(i) {
                Ok(file) => file,
                Err(err) => {
                    unreadable.push(format!("{short} ({err})"));
                    self.skip_layer(
                        &layer_name,
                        "zip_entry",
                        depth + 1,
                        format!("Entry could not be opened: {err}"),
                    );
                    continue;
                }
            };
            let mut buf = Vec::with_capacity(declared.min(1024 * 1024) as usize);
            let read_result = (&mut file)
                .take(MAX_ZIP_ENTRY_BYTES + 1)
                .read_to_end(&mut buf);
            drop(file);
            if let Err(err) = read_result {
                unreadable.push(format!("{short} ({err})"));
                self.skip_layer(
                    &layer_name,
                    "zip_entry",
                    depth + 1,
                    format!("Entry could not be read: {err}"),
                );
                continue;
            }
            if total_extracted.saturating_add(buf.len() as u64) > MAX_ZIP_TOTAL_BYTES {
                skipped_remaining = limit - i;
                break;
            }
            total_extracted = total_extracted.saturating_add(buf.len() as u64);

            let looks_zip = buf.starts_with(b"PK\x03\x04")
                || buf.starts_with(b"PK\x05\x06")
                || buf.starts_with(b"PK\x07\x08");
            let looks_gzip = buf.starts_with(&[0x1f, 0x8b]);
            let probe_len = buf.len().min(1024);
            let looks_pdf = memchr::memmem::find(&buf[..probe_len], b"%PDF-").is_some();
            let nested_blocked = (looks_zip || looks_gzip || looks_pdf) && depth + 1 >= MAX_DEPTH;

            let mut status = LayerStatus::Scanned;
            let mut note: Option<String> = None;
            if buf.len() as u64 > MAX_ZIP_ENTRY_BYTES {
                buf.truncate(MAX_ZIP_ENTRY_BYTES as usize);
                status = LayerStatus::Partial;
                note = Some(format!(
                    "Decompressed entry exceeded {}; only the first {} were scanned.",
                    human_bytes(MAX_ZIP_ENTRY_BYTES),
                    human_bytes(MAX_ZIP_ENTRY_BYTES)
                ));
                self.add_caveat(format!(
                    "{prefix}: entry \"{short}\" exceeded the {} per-entry cap while decompressing; only the first {} were inspected.",
                    human_bytes(MAX_ZIP_ENTRY_BYTES),
                    human_bytes(MAX_ZIP_ENTRY_BYTES)
                ));
            } else if nested_blocked {
                status = LayerStatus::Partial;
                note = Some(format!(
                    "Nested container not expanded: depth limit ({MAX_DEPTH}) reached."
                ));
            }

            if !self.derive_layer(
                &layer_name,
                "zip_entry",
                buf.len() as u64,
                depth + 1,
                status,
                note,
            ) {
                skipped_remaining = limit - i;
                break;
            }

            let entry_is_pe = detect::looks_like_pe_at(&buf, 0);
            let entry_is_elf = !entry_is_pe && detect::looks_like_elf_at(&buf, 0);
            let entry_is_macho =
                !entry_is_pe && !entry_is_elf && detect::looks_like_macho_at(&buf, 0);
            let entry_is_exec = entry_is_pe || entry_is_elf || entry_is_macho;
            if entry_is_exec {
                let what = if entry_is_pe {
                    "PE"
                } else if entry_is_elf {
                    "ELF"
                } else {
                    "Mach-O"
                };
                exec_entries.push(format!("{short} ({what})"));
            }

            if ooxml_pkg {
                if lowered == "vbaproject.bin" || lowered.ends_with("/vbaproject.bin") {
                    has_vba = true;
                    self.scan_vba_project(&buf, &layer_name);
                } else if lowered.ends_with(".rels") {
                    self.handle_relationships(&buf, &layer_name);
                }
                if lowered.contains("externallink")
                    && (contains_ignore_ascii_case(&buf, b"ddeservice")
                        || contains_ignore_ascii_case(&buf, b"ddetopic"))
                {
                    self.emit(
                        "OOXML_DDE",
                        format!(
                            "External-link part \"{short}\" in {prefix} contains DDE service/topic data."
                        ),
                        evidence_empty(&layer_name),
                    );
                }
            }

            if nested_blocked {
                self.add_caveat(format!(
                    "{layer_name}: nested container was not expanded because the depth limit ({MAX_DEPTH}) was reached."
                ));
                continue;
            }
            if looks_zip {
                let nested_kind = detect::detect(&buf, "").kind;
                self.inspect_zip(&buf, &layer_name, depth + 1, nested_kind.is_ooxml());
                continue;
            }
            if looks_gzip {
                self.inspect_gzip(&buf, &layer_name, depth + 1);
                continue;
            }
            if looks_pdf {
                let pdf_ctx = ViewCtx {
                    pdf: true,
                    ooxml: ooxml_pkg,
                    allow_encodings: detect::is_text_like(&buf),
                    scan_embedded: true,
                    depth: depth + 1,
                };
                self.scan_view(&buf, &layer_name, pdf_ctx);
                self.inspect_pdf(&buf, &layer_name, depth + 1);
                continue;
            }

            let textual = detect::is_text_like(&buf);
            let ctx = ViewCtx {
                pdf: false,
                ooxml: ooxml_pkg,
                allow_encodings: textual && !entry_is_exec,
                // A native executable stored under an executable extension is
                // the file's own content, not a payload embedded in data. It is
                // already counted by ARCHIVE_EXECUTABLE and gets structural
                // PE/ELF analysis; other entries are searched for executables.
                scan_embedded: !named_native_executable(&short),
                depth: depth + 1,
            };
            self.scan_view(&buf, &layer_name, ctx);
        }

        if has_vba && ooxml_pkg {
            let ext = extension_of(self.file_name);
            let macro_enabled = matches!(
                ext.as_deref(),
                Some(
                    "docm" | "dotm" | "xlsm" | "xltm" | "xlsb" | "xlam" | "pptm" | "potm" | "ppsm"
                        | "ppam"
                )
            );
            if macro_enabled {
                let ext = ext.unwrap_or_default();
                self.emit(
                    "OOXML_VBA_PROJECT",
                    format!(
                        "The package contains a VBA project (vbaProject.bin); the .{ext} extension is a macro-enabled Office format, so VBA macros can run when the document is opened."
                    ),
                    evidence_empty(prefix),
                );
            } else {
                let claimed = ext
                    .map(|e| format!(".{e}"))
                    .unwrap_or_else(|| "no extension".to_string());
                self.emit(
                    "OOXML_VBA_IN_MACRO_FREE",
                    format!(
                        "The OOXML package contains vbaProject.bin, but the file is named with {claimed}, which is not a macro-enabled Office extension."
                    ),
                    evidence_empty(prefix),
                );
            }
        }

        if !exec_entries.is_empty() {
            let shown = exec_entries
                .iter()
                .take(4)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            let more = if exec_entries.len() > 4 {
                format!(", plus {} more", exec_entries.len() - 4)
            } else {
                String::new()
            };
            self.emit(
                "ARCHIVE_EXECUTABLE",
                format!(
                    "{} executable entr{} inside {prefix}: {shown}{more}.",
                    exec_entries.len(),
                    if exec_entries.len() == 1 { "y" } else { "ies" }
                ),
                evidence_empty(prefix),
            );
        }
        if !encrypted.is_empty() {
            let shown = encrypted
                .iter()
                .take(4)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            let more = if encrypted.len() > 4 {
                format!(", plus {} more", encrypted.len() - 4)
            } else {
                String::new()
            };
            self.emit(
                "ARCHIVE_ENCRYPTED_ENTRY",
                format!(
                    "{} encrypted entr{} in {prefix} could not be decrypted: {shown}{more}.",
                    encrypted.len(),
                    if encrypted.len() == 1 { "y" } else { "ies" }
                ),
                evidence_empty(prefix),
            );
            self.add_caveat(format!(
                "{prefix}: {} encrypted entr{} ({shown}{more}) could not be decrypted and were not scanned.",
                encrypted.len(),
                if encrypted.len() == 1 { "y" } else { "ies" }
            ));
        }
        if !unreadable.is_empty() {
            let shown = unreadable
                .iter()
                .take(3)
                .cloned()
                .collect::<Vec<_>>()
                .join("; ");
            self.emit(
                "ARCHIVE_ENCRYPTED_ENTRY",
                format!(
                    "{} entr{} in {prefix} could not be decoded: {shown}.",
                    unreadable.len(),
                    if unreadable.len() == 1 { "y" } else { "ies" }
                ),
                evidence_empty(prefix),
            );
            self.add_caveat(format!(
                "{prefix}: {} entr{} could not be decoded ({shown}) and were not scanned.",
                unreadable.len(),
                if unreadable.len() == 1 { "y" } else { "ies" }
            ));
        }
        if skipped_remaining > 0 {
            self.add_caveat(format!(
                "{prefix}: archive expansion budget ({} total or view limit) was reached; {skipped_remaining} entr{} were not inspected.",
                human_bytes(MAX_ZIP_TOTAL_BYTES),
                if skipped_remaining == 1 { "y" } else { "ies" }
            ));
        }
    }

    // -----------------------------------------------------------------------
    // GZIP
    // -----------------------------------------------------------------------

    pub(super) fn inspect_gzip(&mut self, data: &[u8], prefix: &str, depth: u8) {
        match containers::gunzip_limited(data, MAX_GZIP_BYTES) {
            Ok((payload, truncated)) => {
                let label = format!("{prefix} › payload");
                let status = if truncated {
                    LayerStatus::Partial
                } else {
                    LayerStatus::Scanned
                };
                let note = truncated.then(|| {
                    format!(
                        "GZIP payload exceeded {}; only the first {} were inspected.",
                        human_bytes(MAX_GZIP_BYTES as u64),
                        human_bytes(MAX_GZIP_BYTES as u64)
                    )
                });
                if !self.derive_layer(
                    &label,
                    "gzip_payload",
                    payload.len() as u64,
                    depth + 1,
                    status,
                    note,
                ) {
                    return;
                }
                if truncated {
                    self.add_caveat(format!(
                        "{prefix}: the GZIP payload exceeded {} and was truncated before inspection.",
                        human_bytes(MAX_GZIP_BYTES as u64)
                    ));
                }
                self.inspect_blob(&payload, &label, depth + 1, false, false, true);
            }
            Err(message) => {
                self.add_caveat(format!(
                    "{prefix}: {message}; the compressed payload was not inspected."
                ));
            }
        }
    }

    // -----------------------------------------------------------------------
    // Decoded blobs (GZIP payloads, PDF streams, Base64 output)
    // -----------------------------------------------------------------------

    /// Content-aware inspection of a derived blob. The layer must already be
    /// registered by the caller. Containers are expanded while the depth limit
    /// allows; everything else goes through [`Analyzer::scan_view`].
    pub(super) fn inspect_blob(
        &mut self,
        data: &[u8],
        label: &str,
        depth: u8,
        pdf_scope: bool,
        ooxml_scope: bool,
        allow_encodings_hint: bool,
    ) {
        if data.is_empty() {
            return;
        }
        if detect::looks_like_pe_at(data, 0)
            || detect::looks_like_elf_at(data, 0)
            || detect::looks_like_macho_at(data, 0)
        {
            let ctx = ViewCtx {
                pdf: pdf_scope,
                ooxml: ooxml_scope,
                allow_encodings: false,
                scan_embedded: true,
                depth,
            };
            self.scan_view(data, label, ctx);
            return;
        }

        let looks_zip = data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06");
        if looks_zip {
            if depth < MAX_DEPTH {
                let kind = detect::detect(data, "").kind;
                self.inspect_zip(data, label, depth, kind.is_ooxml());
            } else {
                self.add_caveat(format!(
                    "{label}: nested archive was not expanded because the depth limit ({MAX_DEPTH}) was reached."
                ));
            }
            return;
        }

        if data.starts_with(&[0x1f, 0x8b]) {
            if depth < MAX_DEPTH {
                self.inspect_gzip(data, label, depth);
            } else {
                self.add_caveat(format!(
                    "{label}: nested GZIP data was not decompressed because the depth limit ({MAX_DEPTH}) was reached."
                ));
            }
            return;
        }

        let probe_len = data.len().min(1024);
        let looks_pdf = memchr::memmem::find(&data[..probe_len], b"%PDF-").is_some();
        let textual = detect::is_text_like(data);
        if looks_pdf {
            let ctx = ViewCtx {
                pdf: true,
                ooxml: ooxml_scope,
                allow_encodings: allow_encodings_hint && textual,
                scan_embedded: true,
                depth,
            };
            self.scan_view(data, label, ctx);
            if depth < MAX_DEPTH {
                self.inspect_pdf(data, label, depth);
            } else {
                self.add_caveat(format!(
                    "{label}: PDF streams were not decoded because the depth limit ({MAX_DEPTH}) was reached."
                ));
            }
            return;
        }

        let ctx = ViewCtx {
            pdf: pdf_scope,
            ooxml: ooxml_scope,
            allow_encodings: textual && allow_encodings_hint,
            scan_embedded: true,
            depth,
        };
        self.scan_view(data, label, ctx);
    }

    // -----------------------------------------------------------------------
    // Encoding layers: UTF-16 and Base64
    // -----------------------------------------------------------------------

    fn decode_utf16_layers(&mut self, data: &[u8], label: &str, ctx: ViewCtx) {
        for (name, little) in [("UTF-16LE", true), ("UTF-16BE", false)] {
            let Some(decoded) = decode_utf16_text(data, little) else {
                continue;
            };
            let layer_label = format!("{label} › {name} decoded");
            let status = if decoded.truncated {
                LayerStatus::Partial
            } else {
                LayerStatus::Scanned
            };
            let note = decoded.truncated.then(|| {
                format!(
                    "Decoded text exceeded {}; only the first {} were inspected.",
                    human_bytes(MAX_DECODED_LAYER_BYTES as u64),
                    human_bytes(MAX_DECODED_LAYER_BYTES as u64)
                )
            });
            if !self.derive_layer(
                &layer_label,
                "utf16",
                decoded.bytes.len() as u64,
                ctx.depth + 1,
                status,
                note,
            ) {
                return;
            }
            if decoded.truncated {
                self.add_caveat(format!(
                    "{layer_label}: decoded UTF-16 text exceeded {} and was truncated before inspection.",
                    human_bytes(MAX_DECODED_LAYER_BYTES as u64)
                ));
            }
            let child = ViewCtx {
                pdf: ctx.pdf,
                ooxml: ctx.ooxml,
                allow_encodings: ctx.depth + 1 < MAX_ENCODE_DEPTH,
                scan_embedded: true,
                depth: ctx.depth + 1,
            };
            self.scan_view(&decoded.bytes, &layer_label, child);
        }
    }

    fn decode_base64_layers(&mut self, data: &[u8], label: &str, ctx: ViewCtx) {
        let mut runs: Vec<(usize, usize)> = Vec::new();
        let mut more_runs = false;
        for m in BASE64_RUN_RE.find_iter(data) {
            if runs.len() >= MAX_BASE64_RUNS_PER_VIEW {
                more_runs = true;
                break;
            }
            runs.push((m.start(), m.end()));
        }
        if more_runs {
            self.add_caveat(format!(
                "{label}: only the first {MAX_BASE64_RUNS_PER_VIEW} long Base64 runs in this view were decoded; additional runs were not decoded."
            ));
        }

        for (start, end) in runs {
            if self.base64_layers >= MAX_BASE64_LAYERS {
                self.add_caveat(format!(
                    "The Base64 layer limit ({MAX_BASE64_LAYERS}) was reached; remaining Base64 runs were not decoded."
                ));
                return;
            }
            let run_len = end - start;
            let take_len = run_len.min(MAX_BASE64_RUN_BYTES);
            // `take_len` is a multiple of 4 because MAX_BASE64_RUN_BYTES is.
            let slice = &data[start..start + take_len];
            let decoded = STANDARD
                .decode(slice)
                .or_else(|_| STANDARD_NO_PAD.decode(slice));
            let Ok(mut decoded) = decoded else {
                continue;
            };
            if decoded.len() < 24 {
                continue;
            }

            let decoded_is_text = detect::is_text_like(&decoded);
            let probe_len = decoded.len().min(1024);
            let decoded_magic = detect::looks_like_pe_at(&decoded, 0)
                || detect::looks_like_elf_at(&decoded, 0)
                || detect::looks_like_macho_at(&decoded, 0)
                || decoded.starts_with(b"PK\x03\x04")
                || decoded.starts_with(b"PK\x05\x06")
                || decoded.starts_with(&[0x1f, 0x8b])
                || memchr::memmem::find(&decoded[..probe_len], b"%PDF-").is_some();
            // Random Base64-looking strings are common in binaries; only keep
            // decoded output that is text or starts with a known format.
            if !decoded_is_text && !decoded_magic {
                continue;
            }

            let mut truncated = run_len > take_len;
            if decoded.len() > MAX_DECODED_LAYER_BYTES {
                decoded.truncate(MAX_DECODED_LAYER_BYTES);
                truncated = true;
            }
            let status = if truncated {
                LayerStatus::Partial
            } else {
                LayerStatus::Scanned
            };
            let layer_label = format!("{label} › Base64 @ 0x{start:x}");
            let note = truncated.then(|| {
                format!(
                    "Base64 run of {run_len} characters was decoded only up to the {} inspection cap.",
                    human_bytes(MAX_DECODED_LAYER_BYTES as u64)
                )
            });
            if !self.derive_layer(
                &layer_label,
                "base64",
                decoded.len() as u64,
                ctx.depth + 1,
                status,
                note,
            ) {
                return;
            }
            self.base64_layers += 1;
            if truncated {
                self.add_caveat(format!(
                    "{layer_label}: the Base64-decoded layer was truncated at the {} inspection cap.",
                    human_bytes(MAX_DECODED_LAYER_BYTES as u64)
                ));
            }
            self.inspect_blob(
                &decoded,
                &layer_label,
                ctx.depth + 1,
                ctx.pdf,
                ctx.ooxml,
                true,
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Free helpers
// ---------------------------------------------------------------------------

/// True when an archive entry name carries a native executable extension, so
/// its own PE/ELF/Mach-O header is expected rather than an embedded payload.
fn named_native_executable(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        extension_of(&lower).as_deref(),
        Some(
            "exe" | "dll" | "sys" | "scr" | "com" | "cpl" | "ocx" | "efi" | "drv" | "mui"
                | "node" | "pyd" | "winmd" | "ax" | "acm" | "so" | "dylib" | "elf"
        )
    )
}

fn display_entry_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    truncate_chars(cleaned.trim(), 90)
}

fn traversal_reason(name: &str) -> Option<&'static str> {
    let normalized = name.replace('\\', "/");
    if normalized.starts_with("//") {
        return Some("UNC or absolute path prefix");
    }
    if normalized.starts_with('/') {
        return Some("absolute path");
    }
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Some("Windows drive prefix");
    }
    if normalized.split('/').any(|segment| segment == "..") {
        return Some("parent-directory segment (..)");
    }
    None
}

fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    let needle_lower: Vec<u8> = needle.iter().map(|b| b.to_ascii_lowercase()).collect();
    let haystack_lower: Vec<u8> = haystack.iter().map(|b| b.to_ascii_lowercase()).collect();
    memchr::memmem::find(&haystack_lower, &needle_lower).is_some()
}
