#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::Path;

use guap_export::{
    CustodyLeaf, CustodyManifest, ExportError, ExportFormat, ExportOptions, export_table, sha256_hex, sha512_hex,
    try_build_custody_manifest, write_custody_manifest_json, write_table_export,
};
use guap_table::TableData;

pub fn default_export_options(title_override: Option<String>) -> ExportOptions {
    ExportOptions {
        title_override,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        ..ExportOptions::default()
    }
}

pub fn render_table_report(
    data: &TableData,
    format: ExportFormat,
    opts: &ExportOptions,
) -> Result<Vec<u8>, ExportError> {
    export_table(data, format, opts)
}

pub fn write_table_report(
    data: &TableData,
    path: &Path,
    format: ExportFormat,
    opts: &ExportOptions,
) -> Result<CustodyManifest, ExportError> {
    write_table_export(data, path, format, opts)
}

fn ensure_not_symlink_if_present(path: &Path, label: &str) -> Result<(), ExportError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(ExportError::CustodyVerification(format!(
            "refusing to write {label} through symbolic link '{}'",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

pub fn write_bundle_report(
    tables: &[TableData],
    out_dir: &Path,
    format: ExportFormat,
    opts: &ExportOptions,
) -> Result<CustodyManifest, ExportError> {
    ensure_not_symlink_if_present(out_dir, "bundle output directory")?;
    fs::create_dir_all(out_dir)?;
    ensure_not_symlink_if_present(out_dir, "bundle output directory")?;
    let mut leaves = Vec::with_capacity(tables.len());
    let mut used_filenames: HashSet<String> = HashSet::new();
    used_filenames.insert("custody_manifest.json".to_string());

    for (idx, table) in tables.iter().enumerate() {
        let cleaned: String = table
            .schema
            .tool_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let safe_id = if cleaned.is_empty() {
            "table".to_string()
        } else {
            cleaned
        };
        let mut counter = 1usize;
        let filename = loop {
            let stem = if counter == 1 {
                safe_id.clone()
            } else {
                format!("{safe_id}_{counter}")
            };
            let candidate = format!("{stem}.{}", format.extension());
            if used_filenames.insert(candidate.to_ascii_lowercase()) {
                break candidate;
            }
            counter += 1;
        };
        let file_path = out_dir.join(&filename);
        ensure_not_symlink_if_present(&file_path, "bundle artifact")?;
        let bytes = export_table(table, format, opts)?;
        fs::write(&file_path, &bytes)?;
        leaves.push(CustodyLeaf {
            index: idx,
            path: filename,
            size_bytes: bytes.len() as u64,
            sha256: sha256_hex(&bytes),
            sha512: sha512_hex(&bytes),
        });
    }

    let manifest = try_build_custody_manifest("sys2rust_bundle", &opts.tool_version, leaves)?;
    let manifest_path = out_dir.join("custody_manifest.json");
    write_custody_manifest_json(&manifest, &manifest_path)?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use guap_table::{CellValue, ColumnDef, ColumnType, Row, TableSchema};

    use super::*;

    fn sample_table(tool_id: &str) -> TableData {
        let schema = TableSchema::new(
            tool_id,
            "Sample Report",
            vec![
                ColumnDef::new("name", "Name", ColumnType::Text),
                ColumnDef::new("value", "Value", ColumnType::Text),
            ],
        );
        TableData {
            schema,
            rows: vec![
                Row::new(1, vec![CellValue::Text("cmd".into()), CellValue::Text("=1+1".into())]),
                Row::new(2, vec![CellValue::Text("ok".into()), CellValue::Text("normal".into())]),
            ],
            total_rows: 2,
        }
    }

    #[test]
    fn all_seven_export_formats_and_merkle_bundle_succeed() {
        let data = sample_table("proc_list");
        let opts = default_export_options(None);
        let formats = [
            ExportFormat::Csv,
            ExportFormat::Tsv,
            ExportFormat::Json,
            ExportFormat::Jsonl,
            ExportFormat::Html,
            ExportFormat::HtmlVertical,
            ExportFormat::Markdown,
        ];

        for fmt in formats {
            let bytes = render_table_report(&data, fmt, &opts).unwrap();
            assert!(!bytes.is_empty(), "empty export for {fmt:?}");
            if fmt == ExportFormat::Csv {
                let s = String::from_utf8(bytes).unwrap();
                assert!(s.contains("'=1+1"), "formula neutralization missing in CSV: {s}");
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let single_path = tmp.path().join("single.json");
        let single_manifest = write_table_report(&data, &single_path, ExportFormat::Json, &opts).unwrap();
        assert_eq!(single_manifest.artifact_count, 1);
        assert_eq!(single_manifest.merkle_root_sha256.len(), 64);
        assert_eq!(single_manifest.merkle_root_sha512.len(), 128);

        let bundle_dir = tmp.path().join("bundle");
        let tables = vec![sample_table("proc_list"), sample_table("pe_info")];
        let bundle = write_bundle_report(&tables, &bundle_dir, ExportFormat::Markdown, &opts).unwrap();
        assert_eq!(bundle.artifact_count, 2);
        assert!(bundle_dir.join("proc_list.md").is_file());
        assert!(bundle_dir.join("pe_info.md").is_file());
        assert!(bundle_dir.join("custody_manifest.json").is_file());
    }

    #[test]
    fn bundle_report_deduplicates_case_insensitive_filename_collisions() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle_dir = tmp.path().join("dedup");
        let opts = default_export_options(None);
        let tables = vec![
            sample_table("Alpha.Tool"),
            sample_table("alpha/tool"),
            sample_table("ALPHA_TOOL"),
            sample_table("custody_manifest"),
            sample_table(""),
        ];
        let manifest = write_bundle_report(&tables, &bundle_dir, ExportFormat::Json, &opts).unwrap();
        guap_export::verify_custody_manifest_strict(&manifest).unwrap();
        assert_eq!(manifest.artifact_count, 5);
        assert_eq!(
            manifest.leaves.iter().map(|l| l.path.as_str()).collect::<Vec<_>>(),
            vec![
                "Alpha_Tool.json",
                "alpha_tool_2.json",
                "ALPHA_TOOL_3.json",
                "custody_manifest_2.json",
                "table.json",
            ]
        );
        assert!(bundle_dir.join("Alpha_Tool.json").is_file());
        assert!(bundle_dir.join("alpha_tool_2.json").is_file());
        assert!(bundle_dir.join("ALPHA_TOOL_3.json").is_file());
        assert!(bundle_dir.join("custody_manifest_2.json").is_file());
        assert!(bundle_dir.join("table.json").is_file());
        assert!(bundle_dir.join("custody_manifest.json").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn bundle_report_rejects_symlink_output_dir_and_artifact() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let real_dir = tmp.path().join("real");
        fs::create_dir_all(&real_dir).unwrap();
        let link_dir = tmp.path().join("link_dir");
        symlink(&real_dir, &link_dir).unwrap();

        let opts = default_export_options(None);
        let tables = vec![sample_table("proc_list")];
        assert!(matches!(
            write_bundle_report(&tables, &link_dir, ExportFormat::Json, &opts),
            Err(ExportError::CustodyVerification(_))
        ));

        let outside = tmp.path().join("outside.txt");
        fs::write(&outside, b"do-not-overwrite").unwrap();
        symlink(&outside, real_dir.join("proc_list.json")).unwrap();
        assert!(matches!(
            write_bundle_report(&tables, &real_dir, ExportFormat::Json, &opts),
            Err(ExportError::CustodyVerification(_))
        ));
        assert_eq!(fs::read(&outside).unwrap(), b"do-not-overwrite");
    }
}
