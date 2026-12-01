use std::sync::Arc;

use guap_mcp::{ActionCommand, ActionRiskLevel, McpToolError, RollbackSnapshot, RollbackStore};
use guap_table::{
    CellValue, ColumnDef, ColumnType, Row, TableData, TableError, TableProvider, TableQuery, TableSchema, apply_query,
};
use serde_json::{Value, json};

use crate::backend::{DesktopIconPosition, ShellBackend};

pub fn all_shell_providers(backend: Arc<dyn ShellBackend>) -> Vec<Arc<dyn TableProvider>> {
    vec![
        Arc::new(ShellStartupProvider::new(Arc::clone(&backend))),
        Arc::new(ShellUninstallProvider::new(Arc::clone(&backend))),
        Arc::new(ShellMsiProvider::new(Arc::clone(&backend))),
        Arc::new(ShellAppxProvider::new(Arc::clone(&backend))),
        Arc::new(ShellLegacyUninstProvider::new(Arc::clone(&backend))),
        Arc::new(ShellShellexProvider::new(Arc::clone(&backend))),
        Arc::new(ShellMenuProvider::new(Arc::clone(&backend))),
        Arc::new(ShellNewMenuProvider::new(Arc::clone(&backend))),
        Arc::new(ShellFiletypesProvider::new(Arc::clone(&backend))),
        Arc::new(ShellOpenwithProvider::new(Arc::clone(&backend))),
        Arc::new(ShellComProvider::new(Arc::clone(&backend))),
        Arc::new(ShellUrlProtoProvider::new(Arc::clone(&backend))),
        Arc::new(ShellAppcompatProvider::new(Arc::clone(&backend))),
        Arc::new(ShellMuiVerProvider::new(Arc::clone(&backend))),
        Arc::new(ShellExtViewProvider::new(Arc::clone(&backend))),
        Arc::new(ShellEnvVarsProvider::new(Arc::clone(&backend))),
        Arc::new(ShellDesktopIconsProvider::new(Arc::clone(&backend))),
        Arc::new(ShellTaskmgrExtProvider::new(Arc::clone(&backend))),
        Arc::new(ShellPrivacyAuditProvider::new(backend)),
    ]
}

pub fn all_shell_actions(backend: Arc<dyn ShellBackend>) -> Vec<Arc<dyn ActionCommand>> {
    all_shell_actions_with_rollback(backend, Arc::new(RollbackStore::in_memory()))
}

pub fn all_shell_actions_with_rollback(
    backend: Arc<dyn ShellBackend>,
    rollback_store: Arc<RollbackStore>,
) -> Vec<Arc<dyn ActionCommand>> {
    vec![
        Arc::new(ShellStartupToggleAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellStartupDeleteAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellUninstallRunAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellShellexToggleAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellMenuToggleAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellNewToggleAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellFiletypesEditAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellOpenwithToggleAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellComCleanOrphanAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellUrlProtoToggleAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellAppcompatSetAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellEnvVarsSetAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellDesktopIconsRestoreAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellPrivacyAuditCleanAction {
            backend,
            rollback_store,
        }),
    ]
}

fn finalize_rollback_snapshot(
    store: &RollbackStore,
    snapshot: RollbackSnapshot,
    dry_run: bool,
) -> Result<RollbackSnapshot, McpToolError> {
    if dry_run { Ok(snapshot) } else { store.record(snapshot) }
}

macro_rules! simple_shell_provider {
    ($struct_name:ident, $tool_id:expr, $title:expr, $desc:expr, $cols:expr, $fetch:ident, $map_row:expr) => {
        pub struct $struct_name {
            backend: Arc<dyn ShellBackend>,
        }
        impl $struct_name {
            pub fn new(backend: Arc<dyn ShellBackend>) -> Self {
                Self { backend }
            }
        }
        impl TableProvider for $struct_name {
            fn tool_id(&self) -> &'static str {
                $tool_id
            }
            fn description(&self) -> &'static str {
                $desc
            }
            fn schema(&self) -> TableSchema {
                TableSchema::new(self.tool_id(), $title, $cols)
            }
            fn query(&self, req: &TableQuery) -> Result<TableData, TableError> {
                let items = self.backend.$fetch()?;
                let mapper = $map_row;
                let rows: Vec<Row> = items
                    .into_iter()
                    .enumerate()
                    .map(|(idx, item)| mapper((idx + 1) as u64, item))
                    .collect();
                apply_query(&self.schema(), &rows, req)
            }
        }
    };
}

// 1. shell_startup
simple_shell_provider!(
    ShellStartupProvider,
    "shell_startup",
    "Windows Startup Items",
    "Inspect Run keys, StartupApproved binary states, and Startup folders",
    vec![
        ColumnDef::new("entry_name", "Entry Name", ColumnType::Text).with_width_hint(160),
        ColumnDef::new("type", "Type", ColumnType::Text).with_width_hint(100),
        ColumnDef::new("command_line", "Command Line", ColumnType::Text).with_width_hint(240),
        ColumnDef::new("exe_path", "Exe Path", ColumnType::Text).with_width_hint(200),
        ColumnDef::new("location", "Location", ColumnType::Text).with_width_hint(210),
        ColumnDef::new("disabled", "Disabled", ColumnType::Bool).with_width_hint(75),
        ColumnDef::new("user", "User", ColumnType::Text).with_width_hint(110),
        ColumnDef::new("product_name", "Product", ColumnType::Text).with_width_hint(140),
        ColumnDef::new("signed", "Signed", ColumnType::Bool).with_width_hint(70),
        ColumnDef::new("file_time", "Changed Time", ColumnType::Timestamp).with_width_hint(170),
    ],
    list_startup,
    |id, s: crate::backend::StartupItem| {
        Row::new(
            id,
            vec![
                CellValue::Text(s.entry_name.clone()),
                CellValue::Text(s.item_type.clone()),
                CellValue::Text(s.command_line.clone()),
                CellValue::Text(s.exe_path.clone()),
                CellValue::Text(s.location.clone()),
                CellValue::Bool(s.disabled),
                CellValue::Text(s.user.clone()),
                CellValue::Text(s.product_name.clone()),
                CellValue::Bool(s.signed),
                s.file_time.map(CellValue::Timestamp).unwrap_or(CellValue::Null),
            ],
        )
        .with_detail_json(json!(s))
    }
);

// 2. shell_uninstall
simple_shell_provider!(
    ShellUninstallProvider,
    "shell_uninstall",
    "Installed Programs",
    "Inspect installed programs across HKLM/WOW6432Node/HKCU Uninstall keys",
    vec![
        ColumnDef::new("display_name", "Display Name", ColumnType::Text).with_width_hint(200),
        ColumnDef::new("version", "Version", ColumnType::Text).with_width_hint(100),
        ColumnDef::new("publisher", "Publisher", ColumnType::Text).with_width_hint(160),
        ColumnDef::new("install_date", "Install Date", ColumnType::Text).with_width_hint(100),
        ColumnDef::new("estimated_size_kb", "Size (KB)", ColumnType::Uint).with_width_hint(90),
        ColumnDef::new("install_location", "Location", ColumnType::Text).with_width_hint(200),
        ColumnDef::new("uninstall_string", "Uninstall String", ColumnType::Text).with_width_hint(220),
        ColumnDef::new("quiet_uninstall_string", "Quiet Uninstall", ColumnType::Text).with_width_hint(220),
        ColumnDef::new("registry_key", "Registry Key", ColumnType::Text).with_width_hint(220),
        ColumnDef::new("arch", "Arch", ColumnType::Text).with_width_hint(70),
    ],
    list_uninstall,
    |id, u: crate::backend::UninstallItem| {
        Row::new(
            id,
            vec![
                CellValue::Text(u.display_name.clone()),
                CellValue::Text(u.version.clone()),
                CellValue::Text(u.publisher.clone()),
                CellValue::Text(u.install_date.clone()),
                CellValue::Uint(u.estimated_size_kb),
                CellValue::Text(u.install_location.clone()),
                CellValue::Text(u.uninstall_string.clone()),
                CellValue::Text(u.quiet_uninstall_string.clone()),
                CellValue::Text(u.registry_key.clone()),
                CellValue::Text(u.arch.clone()),
            ],
        )
        .with_detail_json(json!(u))
    }
);

// 3. shell_msi
simple_shell_provider!(
    ShellMsiProvider,
    "shell_msi",
    "Windows Installer Packages",
    "Inspect MSI products via MsiEnumProductsExW / MsiGetProductInfoExW",
    vec![
        ColumnDef::new("package_name", "Package Name", ColumnType::Text).with_width_hint(200),
        ColumnDef::new("product_code", "Product Code", ColumnType::Text).with_width_hint(220),
        ColumnDef::new("version", "Version", ColumnType::Text).with_width_hint(100),
        ColumnDef::new("vendor", "Vendor", ColumnType::Text).with_width_hint(160),
        ColumnDef::new("install_date", "Install Date", ColumnType::Text).with_width_hint(100),
        ColumnDef::new("local_package_msi", "Local MSI", ColumnType::Text).with_width_hint(200),
        ColumnDef::new("install_source", "Source", ColumnType::Text).with_width_hint(180),
        ColumnDef::new("files_count", "Files", ColumnType::Uint).with_width_hint(75),
        ColumnDef::new("registry_entries_count", "Reg Entries", ColumnType::Uint).with_width_hint(90),
    ],
    list_msi,
    |id, m: crate::backend::MsiPackageItem| {
        Row::new(
            id,
            vec![
                CellValue::Text(m.package_name.clone()),
                CellValue::Text(m.product_code.clone()),
                CellValue::Text(m.version.clone()),
                CellValue::Text(m.vendor.clone()),
                CellValue::Text(m.install_date.clone()),
                CellValue::Text(m.local_package_msi.clone()),
                CellValue::Text(m.install_source.clone()),
                CellValue::Uint(m.files_count),
                CellValue::Uint(m.registry_entries_count),
            ],
        )
        .with_detail_json(json!(m))
    }
);

// 4. shell_appx
simple_shell_provider!(
    ShellAppxProvider,
    "shell_appx",
    "Microsoft Store / Appx Packages",
    "Inspect UWP/MSIX Appx packages via WinRT PackageManager & AppxManifest.xml",
    vec![
        ColumnDef::new("package_name", "Package Name", ColumnType::Text).with_width_hint(200),
        ColumnDef::new("family_name", "Family Name", ColumnType::Text).with_width_hint(220),
        ColumnDef::new("version", "Version", ColumnType::Text).with_width_hint(110),
        ColumnDef::new("publisher", "Publisher", ColumnType::Text).with_width_hint(180),
        ColumnDef::new("architecture", "Arch", ColumnType::Text).with_width_hint(80),
        ColumnDef::new("install_location", "Install Location", ColumnType::Text).with_width_hint(240),
        ColumnDef::new("is_framework", "Framework", ColumnType::Bool).with_width_hint(80),
        ColumnDef::new("non_removable", "Non-Removable", ColumnType::Bool).with_width_hint(95),
        ColumnDef::new("app_user_model_id", "AUMID", ColumnType::Text).with_width_hint(220),
    ],
    list_appx,
    |id, a: crate::backend::AppxPkgItem| {
        Row::new(
            id,
            vec![
                CellValue::Text(a.package_name.clone()),
                CellValue::Text(a.family_name.clone()),
                CellValue::Text(a.version.clone()),
                CellValue::Text(a.publisher.clone()),
                CellValue::Text(a.architecture.clone()),
                CellValue::Text(a.install_location.clone()),
                CellValue::Bool(a.is_framework),
                CellValue::Bool(a.non_removable),
                CellValue::Text(a.app_user_model_id.clone()),
            ],
        )
        .with_detail_json(json!(a))
    }
);

// 5. shell_legacy_uninst
simple_shell_provider!(
    ShellLegacyUninstProvider,
    "shell_legacy_uninst",
    "Uninstaller Entries",
    "Compact installed software uninstaller inventory",
    vec![
        ColumnDef::new("program_name", "Program Name", ColumnType::Text).with_width_hint(200),
        ColumnDef::new("version", "Version", ColumnType::Text).with_width_hint(100),
        ColumnDef::new("publisher", "Publisher", ColumnType::Text).with_width_hint(160),
        ColumnDef::new("install_date", "Install Date", ColumnType::Text).with_width_hint(100),
        ColumnDef::new("uninstall_command", "Uninstall Command", ColumnType::Text).with_width_hint(240),
        ColumnDef::new("registry_path", "Registry Path", ColumnType::Text).with_width_hint(230),
    ],
    list_legacy_uninst,
    |id, l: crate::backend::LegacyUninstallItem| {
        Row::new(
            id,
            vec![
                CellValue::Text(l.program_name.clone()),
                CellValue::Text(l.version.clone()),
                CellValue::Text(l.publisher.clone()),
                CellValue::Text(l.install_date.clone()),
                CellValue::Text(l.uninstall_command.clone()),
                CellValue::Text(l.registry_path.clone()),
            ],
        )
        .with_detail_json(json!(l))
    }
);

// 6. shell_shellex
simple_shell_provider!(
    ShellShellexProvider,
    "shell_shellex",
    "Shell Extensions",
    "Inspect registered Explorer Shell Extensions and Approved/Blocked status",
    vec![
        ColumnDef::new("extension_name", "Extension Name", ColumnType::Text).with_width_hint(200),
        ColumnDef::new("disabled", "Disabled", ColumnType::Bool).with_width_hint(75),
        ColumnDef::new("type", "Type", ColumnType::Text).with_width_hint(120),
        ColumnDef::new("clsid", "CLSID", ColumnType::Text).with_width_hint(230),
        ColumnDef::new("filename", "Filename", ColumnType::Text).with_width_hint(220),
        ColumnDef::new("file_extensions", "Extensions", ColumnType::Text).with_width_hint(90),
        ColumnDef::new("company", "Company", ColumnType::Text).with_width_hint(140),
        ColumnDef::new("microsoft", "Microsoft", ColumnType::Bool).with_width_hint(80),
    ],
    list_shellex,
    |id, s: crate::backend::ShellExtItem| {
        Row::new(
            id,
            vec![
                CellValue::Text(s.extension_name.clone()),
                CellValue::Bool(s.disabled),
                CellValue::Text(s.ext_type.clone()),
                CellValue::Text(s.clsid.clone()),
                CellValue::Text(s.filename.clone()),
                CellValue::Text(s.file_extensions.clone()),
                CellValue::Text(s.company.clone()),
                CellValue::Bool(s.microsoft),
            ],
        )
        .with_detail_json(json!(s))
    }
);

// 7. shell_menu
simple_shell_provider!(
    ShellMenuProvider,
    "shell_menu",
    "Explorer Context Menus",
    "Inspect static Explorer context menu verbs under HKCR",
    vec![
        ColumnDef::new("menu_name", "Menu Text", ColumnType::Text).with_width_hint(170),
        ColumnDef::new("menu_key", "Key", ColumnType::Text).with_width_hint(120),
        ColumnDef::new("file_type", "File Type", ColumnType::Text).with_width_hint(110),
        ColumnDef::new("extension", "Extension", ColumnType::Text).with_width_hint(90),
        ColumnDef::new("command_line", "Command", ColumnType::Text).with_width_hint(240),
        ColumnDef::new("disabled", "Disabled", ColumnType::Bool).with_width_hint(75),
        ColumnDef::new("icon", "Icon", ColumnType::Text).with_width_hint(160),
        ColumnDef::new("registry_key", "Registry Key", ColumnType::Text).with_width_hint(200),
    ],
    list_menus,
    |id, m: crate::backend::ShellMenuItem| {
        Row::new(
            id,
            vec![
                CellValue::Text(m.menu_name.clone()),
                CellValue::Text(m.menu_key.clone()),
                CellValue::Text(m.file_type.clone()),
                CellValue::Text(m.extension.clone()),
                CellValue::Text(m.command_line.clone()),
                CellValue::Bool(m.disabled),
                CellValue::Text(m.icon.clone()),
                CellValue::Text(m.registry_key.clone()),
            ],
        )
        .with_detail_json(json!(m))
    }
);

// 8. shell_menu_new
simple_shell_provider!(
    ShellNewMenuProvider,
    "shell_menu_new",
    "Explorer 'New' Context Menu",
    "Inspect Explorer 'New' submenu ShellNew templates",
    vec![
        ColumnDef::new("extension", "Extension", ColumnType::Text).with_width_hint(90),
        ColumnDef::new("file_type", "File Type", ColumnType::Text).with_width_hint(140),
        ColumnDef::new("menu_text", "Menu Text", ColumnType::Text).with_width_hint(160),
        ColumnDef::new("template_type", "Template Type", ColumnType::Text).with_width_hint(110),
        ColumnDef::new("disabled", "Disabled", ColumnType::Bool).with_width_hint(75),
        ColumnDef::new("registry_key", "Registry Key", ColumnType::Text).with_width_hint(200),
    ],
    list_menu_new,
    |id, m: crate::backend::ShellNewItem| {
        Row::new(
            id,
            vec![
                CellValue::Text(m.extension.clone()),
                CellValue::Text(m.file_type.clone()),
                CellValue::Text(m.menu_text.clone()),
                CellValue::Text(m.template_type.clone()),
                CellValue::Bool(m.disabled),
                CellValue::Text(m.registry_key.clone()),
            ],
        )
        .with_detail_json(json!(m))
    }
);

// 9. shell_filetypes
simple_shell_provider!(
    ShellFiletypesProvider,
    "shell_filetypes",
    "Registered File Types",
    "Inspect registered file extensions, ProgIDs, MIME types, icons, and open commands",
    vec![
        ColumnDef::new("extension", "Extension", ColumnType::Text).with_width_hint(90),
        ColumnDef::new("type_name", "Type Name", ColumnType::Text).with_width_hint(150),
        ColumnDef::new("description", "Description", ColumnType::Text).with_width_hint(190),
        ColumnDef::new("mime_type", "MIME Type", ColumnType::Text).with_width_hint(130),
        ColumnDef::new("perceived_type", "Perceived", ColumnType::Text).with_width_hint(100),
        ColumnDef::new("default_icon", "Default Icon", ColumnType::Text).with_width_hint(180),
        ColumnDef::new("open_command", "Open Command", ColumnType::Text).with_width_hint(230),
        ColumnDef::new("flags", "Flags", ColumnType::Uint).with_width_hint(75),
        ColumnDef::new("modified_time", "Modified", ColumnType::Timestamp).with_width_hint(170),
    ],
    list_filetypes,
    |id, f: crate::backend::FileTypeItem| {
        Row::new(
            id,
            vec![
                CellValue::Text(f.extension.clone()),
                CellValue::Text(f.type_name.clone()),
                CellValue::Text(f.description.clone()),
                CellValue::Text(f.mime_type.clone()),
                CellValue::Text(f.perceived_type.clone()),
                CellValue::Text(f.default_icon.clone()),
                CellValue::Text(f.open_command.clone()),
                CellValue::Uint(u64::from(f.flags)),
                f.modified_time.map(CellValue::Timestamp).unwrap_or(CellValue::Null),
            ],
        )
        .with_detail_json(json!(f))
    }
);

// 10. shell_openwith
simple_shell_provider!(
    ShellOpenwithProvider,
    "shell_openwith",
    "'Open With' Applications",
    "Inspect applications registered in the Explorer 'Open With' dialog",
    vec![
        ColumnDef::new("application_name", "Application", ColumnType::Text).with_width_hint(160),
        ColumnDef::new("exe_path", "Executable", ColumnType::Text).with_width_hint(230),
        ColumnDef::new("disabled", "NoOpenWith", ColumnType::Bool).with_width_hint(85),
        ColumnDef::new("company", "Company", ColumnType::Text).with_width_hint(140),
        ColumnDef::new("description", "Description", ColumnType::Text).with_width_hint(170),
        ColumnDef::new("registry_key", "Registry Key", ColumnType::Text).with_width_hint(210),
    ],
    list_openwith,
    |id, o: crate::backend::OpenWithItem| {
        Row::new(
            id,
            vec![
                CellValue::Text(o.application_name.clone()),
                CellValue::Text(o.exe_path.clone()),
                CellValue::Bool(o.disabled),
                CellValue::Text(o.company.clone()),
                CellValue::Text(o.description.clone()),
                CellValue::Text(o.registry_key.clone()),
            ],
        )
        .with_detail_json(json!(o))
    }
);

// 11. shell_com
simple_shell_provider!(
    ShellComProvider,
    "shell_com",
    "Registered COM / ActiveX DLLs",
    "Inspect registered COM/OLE DLLs and missing orphan registrations",
    vec![
        ColumnDef::new("dll_path", "DLL Path", ColumnType::Text).with_width_hint(240),
        ColumnDef::new("clsid_count", "CLSIDs", ColumnType::Uint).with_width_hint(75),
        ColumnDef::new("prog_ids", "ProgIDs", ColumnType::Text).with_width_hint(180),
        ColumnDef::new("type_lib", "TypeLib", ColumnType::Text).with_width_hint(220),
        ColumnDef::new("last_registered", "Last Registered", ColumnType::Timestamp).with_width_hint(170),
        ColumnDef::new("file_exists", "Exists", ColumnType::Bool).with_width_hint(70),
        ColumnDef::new("company", "Company", ColumnType::Text).with_width_hint(140),
        ColumnDef::new("arch", "Arch", ColumnType::Text).with_width_hint(70),
    ],
    list_com,
    |id, c: crate::backend::ComRegItem| {
        Row::new(
            id,
            vec![
                CellValue::Text(c.dll_path.clone()),
                CellValue::Uint(u64::from(c.clsid_count)),
                CellValue::Text(c.prog_ids.clone()),
                CellValue::Text(c.type_lib.clone()),
                c.last_registered.map(CellValue::Timestamp).unwrap_or(CellValue::Null),
                CellValue::Bool(c.file_exists),
                CellValue::Text(c.company.clone()),
                CellValue::Text(c.arch.clone()),
            ],
        )
        .with_detail_json(json!(c))
    }
);

// 12. shell_url_proto
simple_shell_provider!(
    ShellUrlProtoProvider,
    "shell_url_proto",
    "URL Protocol Handlers",
    "Inspect custom Windows URI/URL protocol handlers",
    vec![
        ColumnDef::new("protocol_name", "Protocol", ColumnType::Text).with_width_hint(130),
        ColumnDef::new("description", "Description", ColumnType::Text).with_width_hint(190),
        ColumnDef::new("command_line", "Command", ColumnType::Text).with_width_hint(260),
        ColumnDef::new("disabled", "Disabled", ColumnType::Bool).with_width_hint(75),
        ColumnDef::new("registry_key", "Registry Key", ColumnType::Text).with_width_hint(190),
        ColumnDef::new("modified_time", "Modified", ColumnType::Timestamp).with_width_hint(170),
    ],
    list_url_proto,
    |id, u: crate::backend::UrlProtoItem| {
        Row::new(
            id,
            vec![
                CellValue::Text(u.protocol_name.clone()),
                CellValue::Text(u.description.clone()),
                CellValue::Text(u.command_line.clone()),
                CellValue::Bool(u.disabled),
                CellValue::Text(u.registry_key.clone()),
                u.modified_time.map(CellValue::Timestamp).unwrap_or(CellValue::Null),
            ],
        )
        .with_detail_json(json!(u))
    }
);

// 13. shell_appcompat
simple_shell_provider!(
    ShellAppcompatProvider,
    "shell_appcompat",
    "App Compatibility Flags",
    "Inspect AppCompatFlags\\Layers compatibility shims per executable",
    vec![
        ColumnDef::new("exe_path", "Executable Path", ColumnType::Text).with_width_hint(260),
        ColumnDef::new("layers", "Compatibility Layers", ColumnType::Text).with_width_hint(200),
        ColumnDef::new("scope", "Scope", ColumnType::Text).with_width_hint(80),
        ColumnDef::new("file_exists", "Exists", ColumnType::Bool).with_width_hint(70),
        ColumnDef::new("modified_time", "Modified", ColumnType::Timestamp).with_width_hint(170),
    ],
    list_appcompat,
    |id, a: crate::backend::AppCompatItem| {
        Row::new(
            id,
            vec![
                CellValue::Text(a.exe_path.clone()),
                CellValue::Text(a.layers.clone()),
                CellValue::Text(a.scope.clone()),
                CellValue::Bool(a.file_exists),
                a.modified_time.map(CellValue::Timestamp).unwrap_or(CellValue::Null),
            ],
        )
        .with_detail_json(json!(a))
    }
);

// 14. shell_mui_ver
simple_shell_provider!(
    ShellMuiVerProvider,
    "shell_mui_ver",
    "MUICache & File Version Info",
    "Inspect Shell MuiCache entries enriched with executable VS_VERSION_INFO metadata",
    vec![
        ColumnDef::new("exe_path", "Executable Path", ColumnType::Text).with_width_hint(250),
        ColumnDef::new("file_description", "Description", ColumnType::Text).with_width_hint(180),
        ColumnDef::new("product_name", "Product Name", ColumnType::Text).with_width_hint(180),
        ColumnDef::new("file_version", "Version", ColumnType::Text).with_width_hint(100),
        ColumnDef::new("company", "Company", ColumnType::Text).with_width_hint(150),
        ColumnDef::new("original_filename", "Original Name", ColumnType::Text).with_width_hint(130),
        ColumnDef::new("internal_name", "Internal Name", ColumnType::Text).with_width_hint(130),
        ColumnDef::new("signer", "Signer", ColumnType::Text).with_width_hint(140),
    ],
    list_mui_ver,
    |id, m: crate::backend::MuiVerItem| {
        Row::new(
            id,
            vec![
                CellValue::Text(m.exe_path.clone()),
                CellValue::Text(m.file_description.clone()),
                CellValue::Text(m.product_name.clone()),
                CellValue::Text(m.file_version.clone()),
                CellValue::Text(m.company.clone()),
                CellValue::Text(m.original_filename.clone()),
                CellValue::Text(m.internal_name.clone()),
                CellValue::Text(m.signer.clone()),
            ],
        )
        .with_detail_json(json!(m))
    }
);

// 15. shell_ext_view
simple_shell_provider!(
    ShellExtViewProvider,
    "shell_ext_view",
    "Per-Extension Explorer Handlers",
    "Inspect per-extension ShellEx handlers such as Thumbnail and Preview providers",
    vec![
        ColumnDef::new("extension", "Extension", ColumnType::Text).with_width_hint(90),
        ColumnDef::new("handler_kind", "Handler Kind", ColumnType::Text).with_width_hint(170),
        ColumnDef::new("clsid", "CLSID", ColumnType::Text).with_width_hint(230),
        ColumnDef::new("target_dll", "Target DLL", ColumnType::Text).with_width_hint(220),
        ColumnDef::new("enabled", "Enabled", ColumnType::Bool).with_width_hint(75),
        ColumnDef::new("description", "Description", ColumnType::Text).with_width_hint(180),
    ],
    list_ext_view,
    |id, e: crate::backend::ExplorerExtItem| {
        Row::new(
            id,
            vec![
                CellValue::Text(e.extension.clone()),
                CellValue::Text(e.handler_kind.clone()),
                CellValue::Text(e.clsid.clone()),
                CellValue::Text(e.target_dll.clone()),
                CellValue::Bool(e.enabled),
                CellValue::Text(e.description.clone()),
            ],
        )
        .with_detail_json(json!(e))
    }
);

// 16. shell_env_vars
simple_shell_provider!(
    ShellEnvVarsProvider,
    "shell_env_vars",
    "Environment Variables View",
    "Inspect User and System environment variables with expanded values",
    vec![
        ColumnDef::new("scope", "Scope", ColumnType::Text).with_width_hint(85),
        ColumnDef::new("name", "Name", ColumnType::Text).with_width_hint(160),
        ColumnDef::new("value", "Raw Value", ColumnType::Text).with_width_hint(240),
        ColumnDef::new("expanded_value", "Expanded Value", ColumnType::Text).with_width_hint(240),
        ColumnDef::new("registry_key", "Registry Key", ColumnType::Text).with_width_hint(200),
    ],
    list_env_vars,
    |id, e: crate::backend::EnvVarItem| {
        Row::new(
            id,
            vec![
                CellValue::Text(e.scope.clone()),
                CellValue::Text(e.name.clone()),
                CellValue::Text(e.value.clone()),
                CellValue::Text(e.expanded_value.clone()),
                CellValue::Text(e.registry_key.clone()),
            ],
        )
        .with_detail_json(json!(e))
    }
);

// 17. shell_desktop_icons
simple_shell_provider!(
    ShellDesktopIconsProvider,
    "shell_desktop_icons",
    "Desktop Icon Layout",
    "Inspect desktop SysListView32 icon coordinates via VirtualAllocEx+ReadProcessMemory & icon profile INI",
    vec![
        ColumnDef::new("icon_name", "Icon Name", ColumnType::Text).with_width_hint(180),
        ColumnDef::new("x", "X", ColumnType::Int).with_width_hint(70),
        ColumnDef::new("y", "Y", ColumnType::Int).with_width_hint(70),
        ColumnDef::new("monitor", "Monitor", ColumnType::Text).with_width_hint(110),
        ColumnDef::new("profile_name", "Profile", ColumnType::Text).with_width_hint(130),
        ColumnDef::new("saved_at", "Saved At", ColumnType::Timestamp).with_width_hint(170),
    ],
    list_desktop_icons,
    |id, d: crate::backend::DesktopIconItem| {
        Row::new(
            id,
            vec![
                CellValue::Text(d.icon_name.clone()),
                CellValue::Int(i64::from(d.x)),
                CellValue::Int(i64::from(d.y)),
                CellValue::Text(d.monitor.clone()),
                CellValue::Text(d.profile_name.clone()),
                CellValue::Timestamp(d.saved_at),
            ],
        )
        .with_detail_json(json!(d))
    }
);

// 18. shell_taskmgr_ext (Shell Tray Icons)
simple_shell_provider!(
    ShellTaskmgrExtProvider,
    "shell_taskmgr_ext",
    "Shell Notification / Tray Icons",
    "Inspect TrayNotify ROT13 IconStreams/PastIconsStream and Win11 NotifyIconSettings",
    vec![
        ColumnDef::new("executable", "Executable", ColumnType::Text).with_width_hint(240),
        ColumnDef::new("tip_text", "Tooltip", ColumnType::Text).with_width_hint(200),
        ColumnDef::new("guid", "GUID", ColumnType::Text).with_width_hint(220),
        ColumnDef::new("visibility", "Visibility", ColumnType::Text).with_width_hint(130),
        ColumnDef::new("registry_key", "Registry Key", ColumnType::Text).with_width_hint(240),
    ],
    list_tray_icons,
    |id, t: crate::backend::TrayIconItem| {
        Row::new(
            id,
            vec![
                CellValue::Text(t.executable.clone()),
                CellValue::Text(t.tip_text.clone()),
                CellValue::Text(t.guid.clone()),
                CellValue::Text(t.visibility.clone()),
                CellValue::Text(t.registry_key.clone()),
            ],
        )
        .with_detail_json(json!(t))
    }
);

// 19. shell_privacy_audit (read-only audit default)
simple_shell_provider!(
    ShellPrivacyAuditProvider,
    "shell_privacy_audit",
    "Shell Privacy Audit",
    "Read-only audit of RunMRU, TypedPaths, WordWheelQuery, Recent, and Temp artifacts",
    vec![
        ColumnDef::new("category", "Category", ColumnType::Text).with_width_hint(140),
        ColumnDef::new("location", "Location", ColumnType::Text).with_width_hint(260),
        ColumnDef::new("item_count", "Items", ColumnType::Uint).with_width_hint(85),
        ColumnDef::new("total_bytes", "Total Bytes", ColumnType::BytesSize).with_width_hint(110),
        ColumnDef::new("sample_entry", "Sample Entry", ColumnType::Text).with_width_hint(200),
    ],
    audit_privacy,
    |id, p: crate::backend::PrivacyAuditItem| {
        Row::new(
            id,
            vec![
                CellValue::Text(p.category.clone()),
                CellValue::Text(p.location.clone()),
                CellValue::Uint(p.item_count),
                CellValue::Bytes(p.total_bytes),
                CellValue::Text(p.sample_entry.clone()),
            ],
        )
        .with_detail_json(json!(p))
    }
);

// --- Mutating ActionCommands ---

fn validate_rollback_snapshot(
    cmd_id: &str,
    snapshot: &RollbackSnapshot,
    require_found: bool,
) -> Result<(), McpToolError> {
    if snapshot.action != cmd_id {
        return Err(McpToolError::InvalidParams(format!(
            "snapshot action '{}' does not match '{cmd_id}'",
            snapshot.action
        )));
    }
    if !snapshot.restorable {
        return Err(McpToolError::InvalidParams(format!(
            "snapshot '{}' for '{cmd_id}' is marked non-restorable",
            snapshot.snapshot_id
        )));
    }
    if require_found && snapshot.before_state.get("found").and_then(Value::as_bool) != Some(true) {
        return Err(McpToolError::InvalidParams(format!(
            "cannot rollback {cmd_id}: target was not found before execution"
        )));
    }
    Ok(())
}

fn rollback_response(
    action: &str,
    snapshot: &RollbackSnapshot,
    dry_run: bool,
    drift_detected: bool,
    plan: Vec<String>,
    message: String,
    current_state: Value,
) -> Value {
    json!({
        "status": "ok",
        "dry_run": dry_run,
        "action": action,
        "snapshot_id": snapshot.snapshot_id,
        "target": snapshot.target,
        "drift_detected": drift_detected,
        "plan": plan,
        "message": message,
        "before_state": snapshot.before_state,
        "current_state": current_state,
    })
}

pub struct ShellStartupToggleAction {
    backend: Arc<dyn ShellBackend>,
    rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellStartupToggleAction {
    fn command_id(&self) -> &'static str {
        "shell_startup_toggle"
    }
    fn description(&self) -> &'static str {
        "Enable or disable a Windows startup entry via StartupApproved"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "entry_name": { "type": "string" }, "enable": { "type": "boolean" } },
            "required": ["entry_name", "enable"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let name = args
            .get("entry_name")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'entry_name'".to_string()))?;
        let enable = args
            .get("enable")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'enable'".to_string()))?;

        let before = self
            .backend
            .list_startup()
            .ok()
            .and_then(|list| list.into_iter().find(|s| s.entry_name.eq_ignore_ascii_case(name)));
        let prev_enabled = before.as_ref().map(|s| !s.disabled).unwrap_or(!enable);
        let before_state = match &before {
            Some(s) => json!({
                "found": true,
                "entry_name": s.entry_name,
                "disabled": s.disabled,
                "location": s.location,
                "command_line": s.command_line,
            }),
            None => json!({ "found": false, "entry_name": name }),
        };
        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            name,
            before_state,
            format!("Call shell_startup_toggle(entry_name='{name}', enable={prev_enabled}) to restore"),
            true,
        );

        let msg = self.backend.toggle_startup(name, enable, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        validate_rollback_snapshot(self.command_id(), snapshot, true)?;
        let entry_name = snapshot
            .before_state
            .get("entry_name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(snapshot.target.as_str());
        let before_disabled = snapshot
            .before_state
            .get("disabled")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.disabled'".to_string()))?;

        let current = self
            .backend
            .list_startup()?
            .into_iter()
            .find(|s| s.entry_name.eq_ignore_ascii_case(entry_name))
            .ok_or_else(|| McpToolError::NotFound(format!("startup entry '{entry_name}'")))?;

        let drift_detected = current.disabled != before_disabled;
        let enable_target = !before_disabled;
        let plan = if drift_detected {
            vec![format!("toggle_startup('{entry_name}', enable={enable_target})")]
        } else {
            Vec::new()
        };
        let current_state = json!({
            "entry_name": current.entry_name,
            "disabled": current.disabled,
            "location": current.location,
            "command_line": current.command_line,
        });
        let msg = if !drift_detected {
            format!("startup entry '{entry_name}' already matches captured before_state (disabled={before_disabled})")
        } else {
            self.backend.toggle_startup(entry_name, enable_target, dry_run)?
        };
        Ok(rollback_response(
            self.command_id(),
            snapshot,
            dry_run,
            drift_detected,
            plan,
            msg,
            current_state,
        ))
    }
}

pub struct ShellStartupDeleteAction {
    backend: Arc<dyn ShellBackend>,
    rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellStartupDeleteAction {
    fn command_id(&self) -> &'static str {
        "shell_startup_delete"
    }
    fn description(&self) -> &'static str {
        "Delete a Windows startup entry from Run registry key"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "entry_name": { "type": "string" } },
            "required": ["entry_name"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let name = args
            .get("entry_name")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'entry_name'".to_string()))?;

        let before = self
            .backend
            .list_startup()
            .ok()
            .and_then(|list| list.into_iter().find(|s| s.entry_name.eq_ignore_ascii_case(name)));
        let (before_state, hint, restorable) = match &before {
            Some(s) => (
                json!({
                    "found": true,
                    "entry_name": s.entry_name,
                    "location": s.location,
                    "command_line": s.command_line,
                    "exe_path": s.exe_path,
                    "disabled": s.disabled,
                    "user": s.user,
                }),
                format!(
                    "Recreate registry value '{}' = '{}' under '{}'",
                    s.entry_name, s.command_line, s.location
                ),
                true,
            ),
            None => (
                json!({ "found": false, "entry_name": name }),
                format!("No pre-existing startup Run value captured for '{name}'"),
                false,
            ),
        };
        let snapshot = RollbackSnapshot::new(self.command_id(), name, before_state, hint, restorable);

        let msg = self.backend.delete_startup(name, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        validate_rollback_snapshot(self.command_id(), snapshot, true)?;
        let entry_name = snapshot
            .before_state
            .get("entry_name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(snapshot.target.as_str());
        let location = snapshot
            .before_state
            .get("location")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.location'".to_string()))?;
        let command_line = snapshot
            .before_state
            .get("command_line")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.command_line'".to_string()))?;
        let before_disabled = snapshot
            .before_state
            .get("disabled")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                McpToolError::InvalidParams("snapshot missing boolean 'before_state.disabled'".to_string())
            })?;

        let current = self
            .backend
            .list_startup()?
            .into_iter()
            .find(|s| s.entry_name.eq_ignore_ascii_case(entry_name));

        let drift_detected = match &current {
            Some(c) => {
                c.command_line != command_line
                    || c.disabled != before_disabled
                    || !c.location.eq_ignore_ascii_case(location)
            }
            None => true,
        };
        let plan = if drift_detected {
            vec![format!(
                "restore_startup_run('{entry_name}', '{location}', '{command_line}', disabled={before_disabled})"
            )]
        } else {
            Vec::new()
        };
        let current_state = match &current {
            Some(c) => json!({
                "found": true,
                "entry_name": c.entry_name,
                "location": c.location,
                "command_line": c.command_line,
                "disabled": c.disabled,
            }),
            None => json!({ "found": false, "entry_name": entry_name }),
        };
        let msg = if !drift_detected {
            format!("startup Run entry '{entry_name}' already matches captured before_state")
        } else {
            self.backend
                .restore_startup_run(entry_name, location, command_line, before_disabled, dry_run)?
        };
        Ok(rollback_response(
            self.command_id(),
            snapshot,
            dry_run,
            drift_detected,
            plan,
            msg,
            current_state,
        ))
    }
}

pub struct ShellUninstallRunAction {
    backend: Arc<dyn ShellBackend>,
    rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellUninstallRunAction {
    fn command_id(&self) -> &'static str {
        "shell_uninstall_run"
    }
    fn description(&self) -> &'static str {
        "Invoke an installed program's uninstaller"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::PrivilegedMutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "display_name": { "type": "string" }, "quiet": { "type": "boolean", "default": true } },
            "required": ["display_name"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let name = args
            .get("display_name")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'display_name'".to_string()))?;
        let quiet = args.get("quiet").and_then(Value::as_bool).unwrap_or(true);

        let before = self
            .backend
            .list_uninstall()
            .ok()
            .and_then(|list| list.into_iter().find(|u| u.display_name.eq_ignore_ascii_case(name)));
        let before_state = match &before {
            Some(u) => json!({
                "found": true,
                "display_name": u.display_name,
                "version": u.version,
                "publisher": u.publisher,
                "install_location": u.install_location,
                "uninstall_string": u.uninstall_string,
                "registry_key": u.registry_key,
            }),
            None => json!({ "found": false, "display_name": name }),
        };
        let snapshot = RollbackSnapshot::non_restorable(
            self.command_id(),
            name,
            before_state,
            format!("Uninstallation of '{name}' is irreversible; reinstall from original installer if needed"),
        );

        let msg = self.backend.run_uninstall(name, quiet, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }
}

pub struct ShellShellexToggleAction {
    backend: Arc<dyn ShellBackend>,
    rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellShellexToggleAction {
    fn command_id(&self) -> &'static str {
        "shell_shellex_toggle"
    }
    fn description(&self) -> &'static str {
        "Enable or disable an Explorer shell extension by CLSID"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "clsid": { "type": "string" }, "enable": { "type": "boolean" } },
            "required": ["clsid", "enable"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let clsid = args
            .get("clsid")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'clsid'".to_string()))?;
        let enable = args
            .get("enable")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'enable'".to_string()))?;

        let before = self
            .backend
            .list_shellex()
            .ok()
            .and_then(|list| list.into_iter().find(|s| s.clsid.eq_ignore_ascii_case(clsid)));
        let prev_enabled = before.as_ref().map(|s| !s.disabled).unwrap_or(!enable);
        let before_state = match &before {
            Some(s) => json!({
                "found": true,
                "clsid": s.clsid,
                "extension_name": s.extension_name,
                "disabled": s.disabled,
                "filename": s.filename,
            }),
            None => json!({ "found": false, "clsid": clsid }),
        };
        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            clsid,
            before_state,
            format!("Call shell_shellex_toggle(clsid='{clsid}', enable={prev_enabled}) to restore"),
            true,
        );

        let msg = self.backend.toggle_shellex(clsid, enable, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        validate_rollback_snapshot(self.command_id(), snapshot, true)?;
        let clsid = snapshot
            .before_state
            .get("clsid")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(snapshot.target.as_str());
        let before_disabled = snapshot
            .before_state
            .get("disabled")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.disabled'".to_string()))?;

        let current = self
            .backend
            .list_shellex()?
            .into_iter()
            .find(|s| s.clsid.eq_ignore_ascii_case(clsid))
            .ok_or_else(|| McpToolError::NotFound(format!("shell extension '{clsid}'")))?;

        let drift_detected = current.disabled != before_disabled;
        let enable_target = !before_disabled;
        let plan = if drift_detected {
            vec![format!("toggle_shellex('{clsid}', enable={enable_target})")]
        } else {
            Vec::new()
        };
        let current_state = json!({
            "clsid": current.clsid,
            "extension_name": current.extension_name,
            "disabled": current.disabled,
            "filename": current.filename,
        });
        let msg = if !drift_detected {
            format!("shell extension '{clsid}' already matches captured before_state (disabled={before_disabled})")
        } else {
            self.backend.toggle_shellex(clsid, enable_target, dry_run)?
        };
        Ok(rollback_response(
            self.command_id(),
            snapshot,
            dry_run,
            drift_detected,
            plan,
            msg,
            current_state,
        ))
    }
}

pub struct ShellMenuToggleAction {
    backend: Arc<dyn ShellBackend>,
    rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellMenuToggleAction {
    fn command_id(&self) -> &'static str {
        "shell_menu_toggle"
    }
    fn description(&self) -> &'static str {
        "Enable or disable an Explorer context menu verb"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "menu_key": { "type": "string" }, "enable": { "type": "boolean" } },
            "required": ["menu_key", "enable"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let key = args
            .get("menu_key")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'menu_key'".to_string()))?;
        let enable = args
            .get("enable")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'enable'".to_string()))?;

        let before = self.backend.list_menus().ok().and_then(|list| {
            list.into_iter()
                .find(|m| m.menu_key.eq_ignore_ascii_case(key) || m.registry_key.eq_ignore_ascii_case(key))
        });
        let prev_enabled = before.as_ref().map(|m| !m.disabled).unwrap_or(!enable);
        let before_state = match &before {
            Some(m) => json!({
                "found": true,
                "menu_key": m.menu_key,
                "menu_name": m.menu_name,
                "registry_key": m.registry_key,
                "disabled": m.disabled,
            }),
            None => json!({ "found": false, "menu_key": key }),
        };
        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            key,
            before_state,
            format!("Call shell_menu_toggle(menu_key='{key}', enable={prev_enabled}) to restore"),
            true,
        );

        let msg = self.backend.toggle_menu(key, enable, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        validate_rollback_snapshot(self.command_id(), snapshot, true)?;
        let registry_key = snapshot
            .before_state
            .get("registry_key")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty());
        let menu_key = snapshot
            .before_state
            .get("menu_key")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty());
        let toggle_target = registry_key.or(menu_key).unwrap_or(snapshot.target.as_str());
        let before_disabled = snapshot
            .before_state
            .get("disabled")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.disabled'".to_string()))?;

        let current = self
            .backend
            .list_menus()?
            .into_iter()
            .find(|m| {
                registry_key.is_some_and(|rk| m.registry_key.eq_ignore_ascii_case(rk))
                    || menu_key.is_some_and(|mk| m.menu_key.eq_ignore_ascii_case(mk))
                    || m.menu_key.eq_ignore_ascii_case(toggle_target)
                    || m.registry_key.eq_ignore_ascii_case(toggle_target)
            })
            .ok_or_else(|| McpToolError::NotFound(format!("shell menu '{toggle_target}'")))?;

        let drift_detected = current.disabled != before_disabled;
        let enable_target = !before_disabled;
        let plan = if drift_detected {
            vec![format!("toggle_menu('{toggle_target}', enable={enable_target})")]
        } else {
            Vec::new()
        };
        let current_state = json!({
            "menu_key": current.menu_key,
            "menu_name": current.menu_name,
            "registry_key": current.registry_key,
            "disabled": current.disabled,
        });
        let msg = if !drift_detected {
            format!("shell menu '{toggle_target}' already matches captured before_state (disabled={before_disabled})")
        } else {
            self.backend.toggle_menu(toggle_target, enable_target, dry_run)?
        };
        Ok(rollback_response(
            self.command_id(),
            snapshot,
            dry_run,
            drift_detected,
            plan,
            msg,
            current_state,
        ))
    }
}

pub struct ShellNewToggleAction {
    backend: Arc<dyn ShellBackend>,
    rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellNewToggleAction {
    fn command_id(&self) -> &'static str {
        "shell_menu_new_toggle"
    }
    fn description(&self) -> &'static str {
        "Enable or disable an Explorer 'New' submenu item"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "extension": { "type": "string" }, "enable": { "type": "boolean" } },
            "required": ["extension", "enable"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let ext = args
            .get("extension")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'extension'".to_string()))?;
        let enable = args
            .get("enable")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'enable'".to_string()))?;

        let before = self
            .backend
            .list_menu_new()
            .ok()
            .and_then(|list| list.into_iter().find(|m| m.extension.eq_ignore_ascii_case(ext)));
        let prev_enabled = before.as_ref().map(|m| !m.disabled).unwrap_or(!enable);
        let before_state = match &before {
            Some(m) => json!({
                "found": true,
                "extension": m.extension,
                "file_type": m.file_type,
                "template_type": m.template_type,
                "disabled": m.disabled,
                "registry_key": m.registry_key,
            }),
            None => json!({ "found": false, "extension": ext }),
        };
        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            ext,
            before_state,
            format!("Call shell_menu_new_toggle(extension='{ext}', enable={prev_enabled}) to restore"),
            true,
        );

        let msg = self.backend.toggle_menu_new(ext, enable, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        validate_rollback_snapshot(self.command_id(), snapshot, true)?;
        let ext = snapshot
            .before_state
            .get("extension")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(snapshot.target.as_str());
        let before_disabled = snapshot
            .before_state
            .get("disabled")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.disabled'".to_string()))?;

        let current = self
            .backend
            .list_menu_new()?
            .into_iter()
            .find(|m| m.extension.eq_ignore_ascii_case(ext))
            .ok_or_else(|| McpToolError::NotFound(format!("ShellNew '{ext}'")))?;

        let drift_detected = current.disabled != before_disabled;
        let enable_target = !before_disabled;
        let plan = if drift_detected {
            vec![format!("toggle_menu_new('{ext}', enable={enable_target})")]
        } else {
            Vec::new()
        };
        let current_state = json!({
            "extension": current.extension,
            "file_type": current.file_type,
            "template_type": current.template_type,
            "disabled": current.disabled,
            "registry_key": current.registry_key,
        });
        let msg = if !drift_detected {
            format!("ShellNew '{ext}' already matches captured before_state (disabled={before_disabled})")
        } else {
            self.backend.toggle_menu_new(ext, enable_target, dry_run)?
        };
        Ok(rollback_response(
            self.command_id(),
            snapshot,
            dry_run,
            drift_detected,
            plan,
            msg,
            current_state,
        ))
    }
}

pub struct ShellFiletypesEditAction {
    backend: Arc<dyn ShellBackend>,
    rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellFiletypesEditAction {
    fn command_id(&self) -> &'static str {
        "shell_filetypes_edit"
    }
    fn description(&self) -> &'static str {
        "Update description for a registered file extension"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "extension": { "type": "string" }, "description": { "type": "string" } },
            "required": ["extension", "description"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let ext = args
            .get("extension")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'extension'".to_string()))?;
        let desc = args
            .get("description")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'description'".to_string()))?;

        let before = self
            .backend
            .list_filetypes()
            .ok()
            .and_then(|list| list.into_iter().find(|f| f.extension.eq_ignore_ascii_case(ext)));
        let prev_desc = before.as_ref().map(|f| f.description.as_str()).unwrap_or("");
        let before_state = match &before {
            Some(f) => json!({
                "found": true,
                "extension": f.extension,
                "type_name": f.type_name,
                "description": f.description,
                "mime_type": f.mime_type,
                "open_command": f.open_command,
            }),
            None => json!({ "found": false, "extension": ext }),
        };
        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            ext,
            before_state,
            format!("Call shell_filetypes_edit(extension='{ext}', description='{prev_desc}') to restore"),
            true,
        );

        let msg = self.backend.edit_filetype(ext, desc, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        validate_rollback_snapshot(self.command_id(), snapshot, true)?;
        let ext = snapshot
            .before_state
            .get("extension")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(snapshot.target.as_str());
        let before_desc = snapshot
            .before_state
            .get("description")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.description'".to_string()))?;

        let current = self
            .backend
            .list_filetypes()?
            .into_iter()
            .find(|f| f.extension.eq_ignore_ascii_case(ext))
            .ok_or_else(|| McpToolError::NotFound(format!("file type '{ext}'")))?;

        let drift_detected = current.description != before_desc;
        let plan = if drift_detected {
            vec![format!("edit_filetype('{ext}', '{before_desc}')")]
        } else {
            Vec::new()
        };
        let current_state = json!({
            "extension": current.extension,
            "type_name": current.type_name,
            "description": current.description,
            "mime_type": current.mime_type,
            "open_command": current.open_command,
        });
        let msg = if !drift_detected {
            format!("file type '{ext}' already matches captured before_state description")
        } else {
            self.backend.edit_filetype(ext, before_desc, dry_run)?
        };
        Ok(rollback_response(
            self.command_id(),
            snapshot,
            dry_run,
            drift_detected,
            plan,
            msg,
            current_state,
        ))
    }
}

pub struct ShellOpenwithToggleAction {
    backend: Arc<dyn ShellBackend>,
    rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellOpenwithToggleAction {
    fn command_id(&self) -> &'static str {
        "shell_openwith_toggle"
    }
    fn description(&self) -> &'static str {
        "Enable or disable an application in Explorer's 'Open With' list"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "application_name": { "type": "string" }, "enable": { "type": "boolean" } },
            "required": ["application_name", "enable"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let app = args
            .get("application_name")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'application_name'".to_string()))?;
        let enable = args
            .get("enable")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'enable'".to_string()))?;

        let before = self
            .backend
            .list_openwith()
            .ok()
            .and_then(|list| list.into_iter().find(|o| o.application_name.eq_ignore_ascii_case(app)));
        let prev_enabled = before.as_ref().map(|o| !o.disabled).unwrap_or(!enable);
        let before_state = match &before {
            Some(o) => json!({
                "found": true,
                "application_name": o.application_name,
                "exe_path": o.exe_path,
                "disabled": o.disabled,
                "registry_key": o.registry_key,
            }),
            None => json!({ "found": false, "application_name": app }),
        };
        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            app,
            before_state,
            format!("Call shell_openwith_toggle(application_name='{app}', enable={prev_enabled}) to restore"),
            true,
        );

        let msg = self.backend.toggle_openwith(app, enable, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        validate_rollback_snapshot(self.command_id(), snapshot, true)?;
        let app = snapshot
            .before_state
            .get("application_name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(snapshot.target.as_str());
        let before_disabled = snapshot
            .before_state
            .get("disabled")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.disabled'".to_string()))?;

        let current = self
            .backend
            .list_openwith()?
            .into_iter()
            .find(|o| o.application_name.eq_ignore_ascii_case(app))
            .ok_or_else(|| McpToolError::NotFound(format!("OpenWith app '{app}'")))?;

        let drift_detected = current.disabled != before_disabled;
        let enable_target = !before_disabled;
        let plan = if drift_detected {
            vec![format!("toggle_openwith('{app}', enable={enable_target})")]
        } else {
            Vec::new()
        };
        let current_state = json!({
            "application_name": current.application_name,
            "exe_path": current.exe_path,
            "disabled": current.disabled,
            "registry_key": current.registry_key,
        });
        let msg = if !drift_detected {
            format!("OpenWith app '{app}' already matches captured before_state (disabled={before_disabled})")
        } else {
            self.backend.toggle_openwith(app, enable_target, dry_run)?
        };
        Ok(rollback_response(
            self.command_id(),
            snapshot,
            dry_run,
            drift_detected,
            plan,
            msg,
            current_state,
        ))
    }
}

pub struct ShellComCleanOrphanAction {
    backend: Arc<dyn ShellBackend>,
    rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellComCleanOrphanAction {
    fn command_id(&self) -> &'static str {
        "shell_com_clean_orphan"
    }
    fn description(&self) -> &'static str {
        "Remove an orphaned COM DLL registration whose target DLL no longer exists on disk"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "dll_path": { "type": "string" } },
            "required": ["dll_path"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let dll = args
            .get("dll_path")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'dll_path'".to_string()))?;

        let before = self
            .backend
            .list_com()
            .ok()
            .and_then(|list| list.into_iter().find(|c| c.dll_path.eq_ignore_ascii_case(dll)));
        let before_state = match &before {
            Some(c) => json!({
                "found": true,
                "dll_path": c.dll_path,
                "clsid_count": c.clsid_count,
                "prog_ids": c.prog_ids,
                "type_lib": c.type_lib,
                "arch": c.arch,
            }),
            None => json!({ "found": false, "dll_path": dll }),
        };
        let snapshot = RollbackSnapshot::non_restorable(
            self.command_id(),
            dll,
            before_state,
            format!("Removed orphaned HKCR\\CLSID tree; restore DLL and re-register '{dll}' via regsvr32 if needed"),
        );

        let msg = self.backend.clean_com_orphan(dll, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }
}

pub struct ShellUrlProtoToggleAction {
    backend: Arc<dyn ShellBackend>,
    rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellUrlProtoToggleAction {
    fn command_id(&self) -> &'static str {
        "shell_url_proto_toggle"
    }
    fn description(&self) -> &'static str {
        "Enable or disable a custom URL protocol handler"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "protocol_name": { "type": "string" }, "enable": { "type": "boolean" } },
            "required": ["protocol_name", "enable"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let proto = args
            .get("protocol_name")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'protocol_name'".to_string()))?;
        let enable = args
            .get("enable")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'enable'".to_string()))?;

        let before = self
            .backend
            .list_url_proto()
            .ok()
            .and_then(|list| list.into_iter().find(|u| u.protocol_name.eq_ignore_ascii_case(proto)));
        let prev_enabled = before.as_ref().map(|u| !u.disabled).unwrap_or(!enable);
        let before_state = match &before {
            Some(u) => json!({
                "found": true,
                "protocol_name": u.protocol_name,
                "description": u.description,
                "command_line": u.command_line,
                "disabled": u.disabled,
                "registry_key": u.registry_key,
            }),
            None => json!({ "found": false, "protocol_name": proto }),
        };
        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            proto,
            before_state,
            format!("Call shell_url_proto_toggle(protocol_name='{proto}', enable={prev_enabled}) to restore"),
            true,
        );

        let msg = self.backend.toggle_url_proto(proto, enable, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        validate_rollback_snapshot(self.command_id(), snapshot, true)?;
        let proto = snapshot
            .before_state
            .get("protocol_name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(snapshot.target.as_str());
        let before_disabled = snapshot
            .before_state
            .get("disabled")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.disabled'".to_string()))?;

        let current = self
            .backend
            .list_url_proto()?
            .into_iter()
            .find(|u| u.protocol_name.eq_ignore_ascii_case(proto))
            .ok_or_else(|| McpToolError::NotFound(format!("URL protocol '{proto}'")))?;

        let drift_detected = current.disabled != before_disabled;
        let enable_target = !before_disabled;
        let plan = if drift_detected {
            vec![format!("toggle_url_proto('{proto}', enable={enable_target})")]
        } else {
            Vec::new()
        };
        let current_state = json!({
            "protocol_name": current.protocol_name,
            "description": current.description,
            "command_line": current.command_line,
            "disabled": current.disabled,
            "registry_key": current.registry_key,
        });
        let msg = if !drift_detected {
            format!("URL protocol '{proto}' already matches captured before_state (disabled={before_disabled})")
        } else {
            self.backend.toggle_url_proto(proto, enable_target, dry_run)?
        };
        Ok(rollback_response(
            self.command_id(),
            snapshot,
            dry_run,
            drift_detected,
            plan,
            msg,
            current_state,
        ))
    }
}

pub struct ShellAppcompatSetAction {
    backend: Arc<dyn ShellBackend>,
    rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellAppcompatSetAction {
    fn command_id(&self) -> &'static str {
        "shell_appcompat_set"
    }
    fn description(&self) -> &'static str {
        "Set AppCompatFlags compatibility layers for an executable"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "exe_path": { "type": "string" },
                "layers": { "type": "string" },
                "scope": { "type": "string", "default": "HKCU" }
            },
            "required": ["exe_path", "layers"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let exe = args
            .get("exe_path")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'exe_path'".to_string()))?;
        let layers = args
            .get("layers")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'layers'".to_string()))?;
        let scope = args.get("scope").and_then(Value::as_str).unwrap_or("HKCU");

        let before = self.backend.list_appcompat().ok().and_then(|list| {
            list.into_iter()
                .find(|a| a.exe_path.eq_ignore_ascii_case(exe) && a.scope.eq_ignore_ascii_case(scope))
        });
        let prev_layers = before.as_ref().map(|a| a.layers.as_str()).unwrap_or("");
        let before_state = json!({
            "existed": before.is_some(),
            "exe_path": exe,
            "scope": scope,
            "previous_layers": prev_layers,
        });
        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            format!("{scope}:{exe}"),
            before_state,
            format!("Call shell_appcompat_set(exe_path='{exe}', layers='{prev_layers}', scope='{scope}') to restore"),
            true,
        );

        let msg = self.backend.set_appcompat(exe, layers, scope, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        validate_rollback_snapshot(self.command_id(), snapshot, false)?;
        let existed = snapshot
            .before_state
            .get("existed")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                McpToolError::InvalidParams("snapshot missing boolean 'before_state.existed'".to_string())
            })?;
        let exe_path = snapshot
            .before_state
            .get("exe_path")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.exe_path'".to_string()))?;
        let scope = snapshot
            .before_state
            .get("scope")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.scope'".to_string()))?;
        let prev_layers = if existed {
            Some(
                snapshot
                    .before_state
                    .get("previous_layers")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        McpToolError::InvalidParams(
                            "snapshot missing string 'before_state.previous_layers'".to_string(),
                        )
                    })?,
            )
        } else {
            None
        };

        let current = self
            .backend
            .list_appcompat()?
            .into_iter()
            .find(|a| a.exe_path.eq_ignore_ascii_case(exe_path) && a.scope.eq_ignore_ascii_case(scope));

        let (drift_detected, plan, msg) = if let Some(prev_layers) = prev_layers {
            let drift = current.as_ref().is_none_or(|c| c.layers != prev_layers);
            let plan = if drift {
                vec![format!("set_appcompat('{exe_path}', '{prev_layers}', '{scope}')")]
            } else {
                Vec::new()
            };
            let msg = if !drift {
                format!("AppCompat '{exe_path}' ({scope}) already matches captured previous_layers")
            } else {
                self.backend.set_appcompat(exe_path, prev_layers, scope, dry_run)?
            };
            (drift, plan, msg)
        } else {
            let drift = current.is_some();
            let plan = if drift {
                vec![format!("delete_appcompat('{exe_path}', '{scope}')")]
            } else {
                Vec::new()
            };
            let msg = if !drift {
                format!("AppCompat '{exe_path}' ({scope}) is already absent")
            } else {
                self.backend.delete_appcompat(exe_path, scope, dry_run)?
            };
            (drift, plan, msg)
        };

        let current_state = match &current {
            Some(c) => json!({
                "existed": true,
                "exe_path": c.exe_path,
                "scope": c.scope,
                "layers": c.layers,
            }),
            None => json!({ "existed": false, "exe_path": exe_path, "scope": scope }),
        };

        Ok(rollback_response(
            self.command_id(),
            snapshot,
            dry_run,
            drift_detected,
            plan,
            msg,
            current_state,
        ))
    }
}

pub struct ShellEnvVarsSetAction {
    backend: Arc<dyn ShellBackend>,
    rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellEnvVarsSetAction {
    fn command_id(&self) -> &'static str {
        "shell_env_vars_set"
    }
    fn description(&self) -> &'static str {
        "Set a User or System environment variable"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "scope": { "type": "string", "enum": ["User", "System"] },
                "name": { "type": "string" },
                "value": { "type": "string" }
            },
            "required": ["scope", "name", "value"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let scope = args
            .get("scope")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'scope'".to_string()))?;
        let name = args
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'name'".to_string()))?;
        let val = args
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'value'".to_string()))?;

        let before = self.backend.list_env_vars().ok().and_then(|list| {
            list.into_iter()
                .find(|e| e.scope.eq_ignore_ascii_case(scope) && e.name.eq_ignore_ascii_case(name))
        });
        let prev_val = before.as_ref().map(|e| e.value.as_str()).unwrap_or("");
        let before_state = json!({
            "existed": before.is_some(),
            "scope": scope,
            "name": name,
            "previous_value": prev_val,
            "registry_key": before.as_ref().map(|e| e.registry_key.as_str()).unwrap_or(""),
        });
        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            format!("{scope}:{name}"),
            before_state,
            format!("Call shell_env_vars_set(scope='{scope}', name='{name}', value='{prev_val}') to restore"),
            true,
        );

        let msg = self.backend.set_env_var(scope, name, val, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        validate_rollback_snapshot(self.command_id(), snapshot, false)?;
        let existed = snapshot
            .before_state
            .get("existed")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                McpToolError::InvalidParams("snapshot missing boolean 'before_state.existed'".to_string())
            })?;
        let scope = snapshot
            .before_state
            .get("scope")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.scope'".to_string()))?;
        let name = snapshot
            .before_state
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.name'".to_string()))?;
        let prev_val = if existed {
            Some(
                snapshot
                    .before_state
                    .get("previous_value")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        McpToolError::InvalidParams("snapshot missing string 'before_state.previous_value'".to_string())
                    })?,
            )
        } else {
            None
        };

        let current = self
            .backend
            .list_env_vars()?
            .into_iter()
            .find(|e| e.scope.eq_ignore_ascii_case(scope) && e.name.eq_ignore_ascii_case(name));

        let (drift_detected, plan, msg) = if let Some(prev_val) = prev_val {
            let drift = current.as_ref().is_none_or(|c| c.value != prev_val);
            let plan = if drift {
                vec![format!("set_env_var('{scope}', '{name}', '{prev_val}')")]
            } else {
                Vec::new()
            };
            let msg = if !drift {
                format!("{scope} env var '{name}' already matches captured previous_value")
            } else {
                self.backend.set_env_var(scope, name, prev_val, dry_run)?
            };
            (drift, plan, msg)
        } else {
            let drift = current.is_some();
            let plan = if drift {
                vec![format!("delete_env_var('{scope}', '{name}')")]
            } else {
                Vec::new()
            };
            let msg = if !drift {
                format!("{scope} env var '{name}' is already absent")
            } else {
                self.backend.delete_env_var(scope, name, dry_run)?
            };
            (drift, plan, msg)
        };

        let current_state = match &current {
            Some(c) => json!({
                "existed": true,
                "scope": c.scope,
                "name": c.name,
                "value": c.value,
                "registry_key": c.registry_key,
            }),
            None => json!({ "existed": false, "scope": scope, "name": name }),
        };

        Ok(rollback_response(
            self.command_id(),
            snapshot,
            dry_run,
            drift_detected,
            plan,
            msg,
            current_state,
        ))
    }
}

pub struct ShellDesktopIconsRestoreAction {
    backend: Arc<dyn ShellBackend>,
    rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellDesktopIconsRestoreAction {
    fn command_id(&self) -> &'static str {
        "shell_desktop_icons_restore"
    }
    fn description(&self) -> &'static str {
        "Restore saved desktop icon coordinates via LVM_SETITEMPOSITION (MAKELPARAM)"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "profile": { "type": "string", "default": "Workstation" } },
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let profile = args.get("profile").and_then(Value::as_str).unwrap_or("Workstation");

        let before_icons = self.backend.list_desktop_icons().unwrap_or_default();
        let before_state = json!({
            "icon_count": before_icons.len(),
            "icons": before_icons.iter().map(|i| json!({
                "icon_name": i.icon_name,
                "x": i.x,
                "y": i.y,
                "monitor": i.monitor,
            })).collect::<Vec<_>>(),
        });
        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            profile,
            before_state,
            "Save captured icon coordinates as a desktop profile INI and invoke shell_desktop_icons_restore",
            true,
        );

        let msg = self.backend.restore_desktop_icons(profile, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        validate_rollback_snapshot(self.command_id(), snapshot, false)?;
        let icons_val = snapshot
            .before_state
            .get("icons")
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.icons'".to_string()))?;
        let positions: Vec<DesktopIconPosition> = serde_json::from_value(icons_val.clone())
            .map_err(|e| McpToolError::InvalidParams(format!("invalid 'before_state.icons' payload: {e}")))?;

        let current_icons = self.backend.list_desktop_icons()?;
        let drift_detected = positions.iter().any(|pos| {
            current_icons
                .iter()
                .find(|cur| cur.icon_name.eq_ignore_ascii_case(&pos.icon_name))
                .is_none_or(|cur| cur.x != pos.x || cur.y != pos.y || cur.monitor != pos.monitor)
        });
        let plan = if drift_detected {
            vec![format!("apply_desktop_icons({} icon position(s))", positions.len())]
        } else {
            Vec::new()
        };
        let current_state = json!({
            "icon_count": current_icons.len(),
            "icons": current_icons.iter().map(|i| json!({
                "icon_name": i.icon_name,
                "x": i.x,
                "y": i.y,
                "monitor": i.monitor,
            })).collect::<Vec<_>>(),
        });
        let msg = if positions.is_empty() {
            "no captured desktop icon positions to restore".to_string()
        } else if !drift_detected {
            "desktop icon coordinates already match captured before_state".to_string()
        } else {
            self.backend.apply_desktop_icons(&positions, dry_run)?
        };
        Ok(rollback_response(
            self.command_id(),
            snapshot,
            dry_run,
            drift_detected,
            plan,
            msg,
            current_state,
        ))
    }
}

pub struct ShellPrivacyAuditCleanAction {
    backend: Arc<dyn ShellBackend>,
    rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellPrivacyAuditCleanAction {
    fn command_id(&self) -> &'static str {
        "shell_privacy_audit_clean"
    }
    fn description(&self) -> &'static str {
        "Clean explicitly selected shell privacy categories (requires AllowMutating + confirm_destructive=true)"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "categories": {
                    "type": "array",
                    "items": { "type": "string" }
                }
            },
            "required": ["categories"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let cats: Vec<String> = args
            .get("categories")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        if cats.is_empty() {
            return Err(McpToolError::InvalidParams(
                "missing non-empty 'categories' array".to_string(),
            ));
        }

        let matched_audit: Vec<Value> = self
            .backend
            .audit_privacy()
            .unwrap_or_default()
            .into_iter()
            .filter(|item| cats.iter().any(|c| c.eq_ignore_ascii_case(&item.category)))
            .map(|item| {
                json!({
                    "category": item.category,
                    "location": item.location,
                    "item_count": item.item_count,
                    "total_bytes": item.total_bytes,
                    "sample_entry": item.sample_entry,
                })
            })
            .collect();
        let snapshot = RollbackSnapshot::non_restorable(
            self.command_id(),
            cats.join(","),
            json!({ "categories": cats, "audit_before": matched_audit }),
            "Cleaned shell MRU history and Temp files cannot be automatically restored",
        );

        let msg = self.backend.clean_privacy(&cats, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }
}

#[cfg(test)]
mod tests {
    use guap_mcp::{McpServerRegistry, PolicyMode};

    use super::*;
    use crate::mock::SyntheticShellBackend;
    use crate::parsers::{
        decode_startup_approved, encode_startup_approved, parse_desktop_icons_ini, parse_tray_notify_stream, rot13_str,
        serialize_desktop_icons_ini,
    };

    #[test]
    fn all_19_shell_providers_work_offline() {
        let backend: Arc<dyn ShellBackend> = Arc::new(SyntheticShellBackend::new());
        let providers = all_shell_providers(backend);
        assert_eq!(providers.len(), 19);
        for p in &providers {
            let data = p.query(&TableQuery::default()).unwrap();
            assert!(!data.rows.is_empty(), "provider {} empty", p.tool_id());
        }
    }

    #[test]
    fn startup_approved_tray_rot13_and_desktop_icons_roundtrip() {
        let blob = encode_startup_approved(true, Some(chrono::Utc::now()));
        let decoded = decode_startup_approved(&blob).unwrap();
        assert!(decoded.disabled);
        assert!(decoded.changed_at.is_some());

        let rot = rot13_str(r"C:\Windows\System32\app.exe");
        assert_eq!(rot13_str(&rot), r"C:\Windows\System32\app.exe");

        let tray = parse_tray_notify_stream("IconStreams", &SyntheticShellBackend::synthetic_tray_notify_blob());
        assert_eq!(tray.len(), 1);
        assert_eq!(tray[0].executable, r"C:\Windows\System32\app.exe");
        assert_eq!(tray[0].tip_text, "System Tray Monitor");
        assert_eq!(tray[0].visibility, "Show");

        let icons = parse_desktop_icons_ini(
            "[DesktopIcons]\nProfile=Test\n\n[Icon_0]\nName=MyPC\nX=10\nY=20\nMonitor=Primary\n",
        );
        assert_eq!(icons.len(), 1);
        let ser = serialize_desktop_icons_ini("Test", &icons);
        let round = parse_desktop_icons_ini(&ser);
        assert_eq!(round[0].icon_name, "MyPC");
        assert_eq!(round[0].x, 10);
        assert_eq!(round[0].y, 20);
    }

    #[test]
    fn privacy_audit_and_startup_mutations_enforce_policy_gates() {
        let tmp = tempfile::tempdir().unwrap();
        let tmp_file = tmp.path().join("junk.tmp");
        std::fs::write(&tmp_file, b"temp_bytes").unwrap();

        let backend: Arc<dyn ShellBackend> =
            Arc::new(SyntheticShellBackend::new().with_privacy_temp_dir(tmp.path().to_path_buf()));
        let mut reg = McpServerRegistry::new(PolicyMode::ReadOnlyOnly);
        for p in all_shell_providers(Arc::clone(&backend)) {
            reg.register_table(p);
        }
        for a in all_shell_actions(Arc::clone(&backend)) {
            reg.register_action(a);
        }

        // Denied under ReadOnlyOnly
        let denied = reg
            .dispatch(
                "shell_privacy_audit_clean",
                &json!({ "categories": ["Temp"], "confirm_destructive": true }),
            )
            .unwrap_err();
        assert_eq!(denied.code, -32003);
        assert!(tmp_file.exists());

        // Denied without confirm_destructive
        reg.set_policy(PolicyMode::AllowMutating);
        let unconfirmed = reg
            .dispatch("shell_privacy_audit_clean", &json!({ "categories": ["Temp"] }))
            .unwrap_err();
        assert_eq!(unconfirmed.code, -32003);
        assert!(tmp_file.exists());

        // Dry run preserves file
        let dry = reg
            .dispatch(
                "shell_privacy_audit_clean",
                &json!({ "categories": ["Temp"], "confirm_destructive": true, "dry_run": true }),
            )
            .unwrap();
        assert_eq!(dry["dry_run"], json!(true));
        assert!(tmp_file.exists());

        // Real execution deletes file
        let ok = reg
            .dispatch(
                "shell_privacy_audit_clean",
                &json!({ "categories": ["Temp"], "confirm_destructive": true, "dry_run": false }),
            )
            .unwrap();
        assert_eq!(ok["status"], json!("ok"));
        assert!(!tmp_file.exists());

        // Startup toggle mutation updates provider state
        let _ = reg
            .dispatch(
                "shell_startup_toggle",
                &json!({ "entry_name": "SecurityHealth", "enable": false, "confirm_destructive": true }),
            )
            .unwrap();
        let st = backend.list_startup().unwrap();
        assert!(st.iter().find(|i| i.entry_name == "SecurityHealth").unwrap().disabled);
    }

    #[test]
    fn regression_clean_privacy_validation_and_missing_desktop_profile() {
        use crate::parsers::{resolve_desktop_profile_path, validate_privacy_categories};

        // 1. Unknown privacy categories must be rejected with InvalidArgument
        let err_unknown = validate_privacy_categories(&["UnknownCat".to_string()]).unwrap_err();
        assert!(matches!(err_unknown, sys2rust_core::Sys2RustError::InvalidArgument(_)));
        let err_empty = validate_privacy_categories(&[]).unwrap_err();
        assert!(matches!(err_empty, sys2rust_core::Sys2RustError::InvalidArgument(_)));
        let valid = validate_privacy_categories(&[
            "runmru".to_string(),
            "TypedPaths".to_string(),
            "wordwheelquery".to_string(),
            "TEMP".to_string(),
        ])
        .unwrap();
        assert_eq!(valid, vec!["RunMRU", "TypedPaths", "WordWheelQuery", "Temp"]);

        // 2. Profile path resolution (rejects traversal and external paths)
        let named = resolve_desktop_profile_path("Workstation").unwrap();
        assert!(named.ends_with(std::path::Path::new("desktop_profiles").join("Workstation.ini")));
        assert!(matches!(
            resolve_desktop_profile_path("../outside.ini"),
            Err(sys2rust_core::Sys2RustError::InvalidArgument(_))
        ));

        // 3. LiveWin32ShellBackend checks (safe non-mutating error paths)
        #[cfg(windows)]
        {
            use crate::live_win32::LiveWin32ShellBackend;
            let live = LiveWin32ShellBackend::new(sys2rust_core::Sys2RustConfig::default());

            // Unknown category rejected even in dry_run and live mode
            let clean_err = live.clean_privacy(&["BogusCategory".to_string()], false).unwrap_err();
            assert!(matches!(clean_err, sys2rust_core::Sys2RustError::InvalidArgument(_)));

            // Non-existent desktop icon profile inside desktop_profiles/ returns NotFound
            let restore_err = live
                .restore_desktop_icons("sys2rust_nonexistent_desktop_profile_99999", false)
                .unwrap_err();
            assert!(matches!(restore_err, sys2rust_core::Sys2RustError::NotFound(_)));

            // Path traversal outside desktop_profiles/ returns InvalidArgument
            let trav_err = live.restore_desktop_icons(r"..\outside.ini", false).unwrap_err();
            assert!(matches!(trav_err, sys2rust_core::Sys2RustError::InvalidArgument(_)));
        }
    }

    #[test]
    fn all_14_shell_actions_capture_rollback_snapshots_and_reject_hkcr_hijack() {
        let backend: Arc<dyn ShellBackend> = Arc::new(SyntheticShellBackend::new());
        let store = Arc::new(RollbackStore::in_memory());
        let mut reg = McpServerRegistry::new(PolicyMode::AllowMutating);
        for a in all_shell_actions_with_rollback(Arc::clone(&backend), Arc::clone(&store)) {
            reg.register_action(a);
        }

        // HKCR injection attempt rejected before mutation
        let hijack = reg
            .dispatch(
                "shell_filetypes_edit",
                &json!({
                    "extension": r"exefile\shell\open\command",
                    "description": "pwned",
                    "confirm_destructive": true,
                }),
            )
            .unwrap_err();
        assert_eq!(hijack.code, -32602);
        assert!(store.is_empty().unwrap());

        let cases: Vec<(&str, Value, bool)> = vec![
            (
                "shell_startup_toggle",
                json!({ "entry_name": "SecurityHealth", "enable": false }),
                true,
            ),
            ("shell_startup_delete", json!({ "entry_name": "CustomUpdater" }), true),
            (
                "shell_uninstall_run",
                json!({ "display_name": "Git for Windows", "quiet": true }),
                false,
            ),
            (
                "shell_shellex_toggle",
                json!({ "clsid": "{23170F69-40C1-278A-1000-000100020000}", "enable": false }),
                true,
            ),
            (
                "shell_menu_toggle",
                json!({ "menu_key": "VSCode", "enable": false }),
                true,
            ),
            (
                "shell_menu_new_toggle",
                json!({ "extension": ".txt", "enable": false }),
                true,
            ),
            (
                "shell_filetypes_edit",
                json!({ "extension": ".rs", "description": "Rust File" }),
                true,
            ),
            (
                "shell_openwith_toggle",
                json!({ "application_name": "notepad.exe", "enable": false }),
                true,
            ),
            (
                "shell_com_clean_orphan",
                json!({ "dll_path": r"C:\Missing\orphan_com.dll" }),
                false,
            ),
            (
                "shell_url_proto_toggle",
                json!({ "protocol_name": "customproto", "enable": false }),
                true,
            ),
            (
                "shell_appcompat_set",
                json!({ "exe_path": r"C:\Tools\legacy_app.exe", "layers": "WIN8RTM", "scope": "HKCU" }),
                true,
            ),
            (
                "shell_env_vars_set",
                json!({ "scope": "User", "name": "RUSTUP_HOME", "value": r"C:\rustup" }),
                true,
            ),
            ("shell_desktop_icons_restore", json!({ "profile": "Workstation" }), true),
            ("shell_privacy_audit_clean", json!({ "categories": ["RunMRU"] }), false),
        ];
        assert_eq!(cases.len(), 14);

        for (action_id, mut args, expect_restorable) in cases {
            args["confirm_destructive"] = json!(true);
            args["dry_run"] = json!(false);
            let res = reg.dispatch(action_id, &args).unwrap();
            assert_eq!(res["status"], json!("ok"), "action {action_id} failed");
            assert_eq!(res["rollback_snapshot"]["action"], json!(action_id));
            assert_eq!(res["rollback_snapshot"]["restorable"], json!(expect_restorable));
        }
        assert_eq!(store.len().unwrap(), 14);
    }

    #[test]
    fn shell_actions_roundtrip_rollback_and_non_restorable_rejections() {
        use crate::backend::DesktopIconItem;
        use chrono::Utc;

        let moved_icons = vec![
            DesktopIconItem {
                icon_name: "Recycle Bin".to_string(),
                x: 500,
                y: 500,
                monitor: "Primary".to_string(),
                profile_name: "Workstation".to_string(),
                saved_at: Utc::now(),
            },
            DesktopIconItem {
                icon_name: "sys2rust".to_string(),
                x: 600,
                y: 600,
                monitor: "Primary".to_string(),
                profile_name: "Workstation".to_string(),
                saved_at: Utc::now(),
            },
        ];
        let tmp = tempfile::tempdir().unwrap();
        let tmp_file = tmp.path().join("clean_me.tmp");
        std::fs::write(&tmp_file, b"tmp").unwrap();

        let backend: Arc<dyn ShellBackend> = Arc::new(
            SyntheticShellBackend::new()
                .with_desktop_profile("Workstation", moved_icons)
                .with_privacy_temp_dir(tmp.path().to_path_buf()),
        );
        let store = Arc::new(RollbackStore::in_memory());
        let mut reg = McpServerRegistry::new(PolicyMode::AllowMutating);
        for a in all_shell_actions_with_rollback(Arc::clone(&backend), Arc::clone(&store)) {
            reg.register_action(a);
        }

        // Verify supports_rollback() classification: 11 restorable, 3 irreversible
        let actions = all_shell_actions(Arc::clone(&backend));
        let restorable_ids = [
            "shell_startup_toggle",
            "shell_startup_delete",
            "shell_shellex_toggle",
            "shell_menu_toggle",
            "shell_menu_new_toggle",
            "shell_filetypes_edit",
            "shell_openwith_toggle",
            "shell_url_proto_toggle",
            "shell_appcompat_set",
            "shell_env_vars_set",
            "shell_desktop_icons_restore",
        ];
        for id in restorable_ids {
            assert!(
                actions
                    .iter()
                    .find(|a| a.command_id() == id)
                    .unwrap()
                    .supports_rollback(),
                "{id} must support rollback"
            );
        }
        for id in [
            "shell_uninstall_run",
            "shell_com_clean_orphan",
            "shell_privacy_audit_clean",
        ] {
            assert!(
                !actions
                    .iter()
                    .find(|a| a.command_id() == id)
                    .unwrap()
                    .supports_rollback(),
                "{id} must NOT support rollback"
            );
        }

        let exec_call = |reg: &McpServerRegistry, id: i64, name: &str, mut args: Value| {
            args["confirm_destructive"] = json!(true);
            args["dry_run"] = json!(false);
            let resp = reg
                .handle_jsonrpc_request(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": args }
                }))
                .unwrap();
            assert!(resp.get("error").is_none(), "{name} failed: {resp}");
            let text = resp["result"]["content"][0]["text"].as_str().unwrap();
            let parsed: Value = serde_json::from_str(text).unwrap();
            parsed["rollback_snapshot"].clone()
        };
        let rb_call = |reg: &McpServerRegistry, id: i64, snap: Value, dry_run: bool| {
            reg.handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "guap/rollback",
                "params": { "snapshot": snap, "confirm_destructive": true, "dry_run": dry_run }
            }))
            .unwrap()
        };
        let assert_roundtrip = |reg: &McpServerRegistry, id_base: i64, snap: Value| {
            let dry = rb_call(reg, id_base, snap.clone(), true);
            assert!(dry.get("error").is_none(), "dry rollback failed: {dry}");
            assert_eq!(dry["result"]["structuredContent"]["dry_run"], json!(true));
            assert_eq!(dry["result"]["structuredContent"]["drift_detected"], json!(true));
            let live = rb_call(reg, id_base + 1, snap, false);
            assert!(live.get("error").is_none(), "live rollback failed: {live}");
            assert_eq!(live["result"]["structuredContent"]["dry_run"], json!(false));
            assert_eq!(live["result"]["structuredContent"]["drift_detected"], json!(true));
        };

        // 1. shell_startup_toggle
        let s1 = exec_call(
            &reg,
            10,
            "shell_startup_toggle",
            json!({ "entry_name": "SecurityHealth", "enable": false }),
        );
        assert!(
            backend
                .list_startup()
                .unwrap()
                .iter()
                .find(|i| i.entry_name == "SecurityHealth")
                .unwrap()
                .disabled
        );
        assert_roundtrip(&reg, 100, s1);
        assert!(
            !backend
                .list_startup()
                .unwrap()
                .iter()
                .find(|i| i.entry_name == "SecurityHealth")
                .unwrap()
                .disabled
        );

        // 2. shell_startup_delete (CustomUpdater was disabled=true under HKCU)
        let s2 = exec_call(
            &reg,
            11,
            "shell_startup_delete",
            json!({ "entry_name": "CustomUpdater" }),
        );
        assert!(
            backend
                .list_startup()
                .unwrap()
                .iter()
                .all(|i| i.entry_name != "CustomUpdater")
        );
        assert_roundtrip(&reg, 110, s2);
        let restored_up = backend
            .list_startup()
            .unwrap()
            .into_iter()
            .find(|i| i.entry_name == "CustomUpdater")
            .unwrap();
        assert_eq!(restored_up.command_line, r"C:\Tools\updater.exe --tray");
        assert!(restored_up.disabled);

        // 3. shell_shellex_toggle
        let s3 = exec_call(
            &reg,
            12,
            "shell_shellex_toggle",
            json!({ "clsid": "{23170F69-40C1-278A-1000-000100020000}", "enable": false }),
        );
        assert!(backend.list_shellex().unwrap()[0].disabled);
        assert_roundtrip(&reg, 120, s3);
        assert!(!backend.list_shellex().unwrap()[0].disabled);

        // 4. shell_menu_toggle
        let s4 = exec_call(
            &reg,
            13,
            "shell_menu_toggle",
            json!({ "menu_key": "VSCode", "enable": false }),
        );
        assert!(backend.list_menus().unwrap()[0].disabled);
        assert_roundtrip(&reg, 130, s4);
        assert!(!backend.list_menus().unwrap()[0].disabled);

        // 5. shell_menu_new_toggle
        let s5 = exec_call(
            &reg,
            14,
            "shell_menu_new_toggle",
            json!({ "extension": ".txt", "enable": false }),
        );
        assert!(backend.list_menu_new().unwrap()[0].disabled);
        assert_roundtrip(&reg, 140, s5);
        assert!(!backend.list_menu_new().unwrap()[0].disabled);

        // 6. shell_filetypes_edit
        let s6 = exec_call(
            &reg,
            15,
            "shell_filetypes_edit",
            json!({ "extension": ".rs", "description": "Changed" }),
        );
        assert_eq!(backend.list_filetypes().unwrap()[0].description, "Changed");
        assert_roundtrip(&reg, 150, s6);
        assert_eq!(backend.list_filetypes().unwrap()[0].description, "Rust Source File");

        // 7. shell_openwith_toggle
        let s7 = exec_call(
            &reg,
            16,
            "shell_openwith_toggle",
            json!({ "application_name": "notepad.exe", "enable": false }),
        );
        assert!(backend.list_openwith().unwrap()[0].disabled);
        assert_roundtrip(&reg, 160, s7);
        assert!(!backend.list_openwith().unwrap()[0].disabled);

        // 8. shell_url_proto_toggle
        let s8 = exec_call(
            &reg,
            17,
            "shell_url_proto_toggle",
            json!({ "protocol_name": "customproto", "enable": false }),
        );
        assert!(backend.list_url_proto().unwrap()[0].disabled);
        assert_roundtrip(&reg, 170, s8);
        assert!(!backend.list_url_proto().unwrap()[0].disabled);

        // 9a. shell_appcompat_set (existed=true)
        let s9a = exec_call(
            &reg,
            18,
            "shell_appcompat_set",
            json!({ "exe_path": r"C:\Tools\legacy_app.exe", "layers": "WIN8RTM", "scope": "HKCU" }),
        );
        assert_eq!(s9a["before_state"]["existed"], json!(true));
        assert_eq!(
            backend
                .list_appcompat()
                .unwrap()
                .into_iter()
                .find(|a| a.exe_path == r"C:\Tools\legacy_app.exe" && a.scope == "HKCU")
                .unwrap()
                .layers,
            "WIN8RTM"
        );
        assert_roundtrip(&reg, 180, s9a);
        assert_eq!(
            backend
                .list_appcompat()
                .unwrap()
                .into_iter()
                .find(|a| a.exe_path == r"C:\Tools\legacy_app.exe" && a.scope == "HKCU")
                .unwrap()
                .layers,
            "WIN8RTM RUNASADMIN"
        );

        // 9b. shell_appcompat_set (existed=false -> deleted on rollback!)
        let s9b = exec_call(
            &reg,
            19,
            "shell_appcompat_set",
            json!({ "exe_path": r"C:\Tools\new_app.exe", "layers": "HIGHDPIAWARE", "scope": "HKCU" }),
        );
        assert_eq!(s9b["before_state"]["existed"], json!(false));
        assert!(
            backend
                .list_appcompat()
                .unwrap()
                .iter()
                .any(|a| a.exe_path == r"C:\Tools\new_app.exe")
        );
        assert_roundtrip(&reg, 190, s9b);
        assert!(
            backend
                .list_appcompat()
                .unwrap()
                .iter()
                .all(|a| a.exe_path != r"C:\Tools\new_app.exe")
        );

        // 10a. shell_env_vars_set (existed=true)
        let s10a = exec_call(
            &reg,
            20,
            "shell_env_vars_set",
            json!({ "scope": "User", "name": "RUSTUP_HOME", "value": r"C:\rustup" }),
        );
        assert_eq!(s10a["before_state"]["existed"], json!(true));
        assert_roundtrip(&reg, 200, s10a);
        assert_eq!(
            backend
                .list_env_vars()
                .unwrap()
                .into_iter()
                .find(|e| e.name == "RUSTUP_HOME" && e.scope == "User")
                .unwrap()
                .value,
            r"%USERPROFILE%\.rustup"
        );

        // 10b. shell_env_vars_set (existed=false -> deleted on rollback!)
        let s10b = exec_call(
            &reg,
            21,
            "shell_env_vars_set",
            json!({ "scope": "User", "name": "NEW_TEST_VAR", "value": "test_val" }),
        );
        assert_eq!(s10b["before_state"]["existed"], json!(false));
        assert!(
            backend
                .list_env_vars()
                .unwrap()
                .iter()
                .any(|e| e.name == "NEW_TEST_VAR")
        );
        assert_roundtrip(&reg, 210, s10b);
        assert!(
            backend
                .list_env_vars()
                .unwrap()
                .iter()
                .all(|e| e.name != "NEW_TEST_VAR")
        );

        // 11. shell_desktop_icons_restore
        let s11 = exec_call(
            &reg,
            22,
            "shell_desktop_icons_restore",
            json!({ "profile": "Workstation" }),
        );
        assert_eq!(backend.list_desktop_icons().unwrap()[0].x, 500);
        assert_eq!(backend.list_desktop_icons().unwrap()[1].y, 600);
        assert_roundtrip(&reg, 220, s11);
        let icons_restored = backend.list_desktop_icons().unwrap();
        assert_eq!(icons_restored[0].x, 24);
        assert_eq!(icons_restored[0].y, 24);
        assert_eq!(icons_restored[1].x, 24);
        assert_eq!(icons_restored[1].y, 120);

        // Non-restorable rejections (-32602)
        for (idx, (name, args)) in [
            (
                "shell_uninstall_run",
                json!({ "display_name": "Git for Windows", "quiet": true }),
            ),
            (
                "shell_com_clean_orphan",
                json!({ "dll_path": r"C:\Missing\orphan_com.dll" }),
            ),
            ("shell_privacy_audit_clean", json!({ "categories": ["RunMRU"] })),
        ]
        .into_iter()
        .enumerate()
        {
            let nr_snap = exec_call(&reg, 300 + idx as i64, name, args);
            assert_eq!(nr_snap["restorable"], json!(false));
            let err = rb_call(&reg, 400 + idx as i64, nr_snap, false);
            assert_eq!(err["error"]["code"], json!(-32602), "expected -32602 for {name}");
        }

        // Direct ActionCommand::rollback rejection on found=false
        let startup_toggle = actions
            .iter()
            .find(|a| a.command_id() == "shell_startup_toggle")
            .unwrap();
        let nf_snap = RollbackSnapshot::new(
            "shell_startup_toggle",
            "MissingEntry",
            json!({ "found": false, "entry_name": "MissingEntry" }),
            "n/a",
            true,
        );
        assert!(matches!(
            startup_toggle.rollback(&nf_snap, false),
            Err(McpToolError::InvalidParams(_))
        ));
    }

    #[test]
    fn shell_rollback_rejects_malformed_before_state_without_mutating() {
        let backend: Arc<dyn ShellBackend> = Arc::new(SyntheticShellBackend::new());
        let actions = all_shell_actions(Arc::clone(&backend));

        // 1. shell_appcompat_set: mutate first, then verify malformed before_state rejects and preserves state
        backend
            .set_appcompat(r"C:\Tools\legacy_app.exe", "WIN8RTM", "HKCU", false)
            .unwrap();
        let appcompat_action = actions
            .iter()
            .find(|a| a.command_id() == "shell_appcompat_set")
            .unwrap();

        let appcompat_cases = [
            // Missing previous_layers when existed == true
            json!({
                "existed": true,
                "exe_path": r"C:\Tools\legacy_app.exe",
                "scope": "HKCU",
            }),
            // Non-string previous_layers when existed == true
            json!({
                "existed": true,
                "exe_path": r"C:\Tools\legacy_app.exe",
                "scope": "HKCU",
                "previous_layers": 123,
            }),
            // Missing existed
            json!({
                "exe_path": r"C:\Tools\legacy_app.exe",
                "scope": "HKCU",
                "previous_layers": "WIN8RTM RUNASADMIN",
            }),
            // Missing scope
            json!({
                "existed": true,
                "exe_path": r"C:\Tools\legacy_app.exe",
                "previous_layers": "WIN8RTM RUNASADMIN",
            }),
        ];
        for bad_state in appcompat_cases {
            let snap = RollbackSnapshot::new(
                "shell_appcompat_set",
                r"HKCU:C:\Tools\legacy_app.exe",
                bad_state,
                "n/a",
                true,
            );
            for dry in [true, false] {
                assert!(matches!(
                    appcompat_action.rollback(&snap, dry),
                    Err(McpToolError::InvalidParams(_))
                ));
            }
            let current = backend
                .list_appcompat()
                .unwrap()
                .into_iter()
                .find(|a| a.exe_path == r"C:\Tools\legacy_app.exe" && a.scope == "HKCU")
                .unwrap();
            assert_eq!(current.layers, "WIN8RTM");
        }

        // 2. shell_env_vars_set: mutate first, then verify malformed before_state rejects and preserves state
        backend.set_env_var("User", "RUSTUP_HOME", r"C:\rustup", false).unwrap();
        let env_action = actions.iter().find(|a| a.command_id() == "shell_env_vars_set").unwrap();

        let env_cases = [
            // Missing previous_value when existed == true
            json!({
                "existed": true,
                "scope": "User",
                "name": "RUSTUP_HOME",
            }),
            // Non-string previous_value when existed == true
            json!({
                "existed": true,
                "scope": "User",
                "name": "RUSTUP_HOME",
                "previous_value": null,
            }),
            // Missing existed
            json!({
                "scope": "User",
                "name": "RUSTUP_HOME",
                "previous_value": r"%USERPROFILE%\.rustup",
            }),
        ];
        for bad_state in env_cases {
            let snap = RollbackSnapshot::new("shell_env_vars_set", "User:RUSTUP_HOME", bad_state, "n/a", true);
            for dry in [true, false] {
                assert!(matches!(
                    env_action.rollback(&snap, dry),
                    Err(McpToolError::InvalidParams(_))
                ));
            }
            let current = backend
                .list_env_vars()
                .unwrap()
                .into_iter()
                .find(|e| e.scope == "User" && e.name == "RUSTUP_HOME")
                .unwrap();
            assert_eq!(current.value, r"C:\rustup");
        }

        // 3. shell_startup_delete: delete first, then verify missing disabled rejects without recreating
        backend.delete_startup("CustomUpdater", false).unwrap();
        let startup_delete_action = actions
            .iter()
            .find(|a| a.command_id() == "shell_startup_delete")
            .unwrap();
        let bad_startup_snap = RollbackSnapshot::new(
            "shell_startup_delete",
            "CustomUpdater",
            json!({
                "found": true,
                "entry_name": "CustomUpdater",
                "location": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "command_line": r"C:\Tools\updater.exe --tray",
            }),
            "n/a",
            true,
        );
        assert!(matches!(
            startup_delete_action.rollback(&bad_startup_snap, false),
            Err(McpToolError::InvalidParams(_))
        ));
        assert!(
            backend
                .list_startup()
                .unwrap()
                .iter()
                .all(|s| s.entry_name != "CustomUpdater")
        );
    }
}
