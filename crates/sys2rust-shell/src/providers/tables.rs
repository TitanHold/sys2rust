use std::sync::Arc;

use guap_table::{
    CellValue, ColumnDef, ColumnType, Row, TableData, TableError, TableProvider, TableQuery, TableSchema, apply_query,
};
use serde_json::json;

use crate::backend::ShellBackend;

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
