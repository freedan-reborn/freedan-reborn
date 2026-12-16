//! Manifest: the per-target build-tool list from `dependencies.yaml`.

use serde::Deserialize;
use std::collections::BTreeMap;

pub const MANIFEST_YAML: &str = include_str!("../dependencies.yaml");

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct License {
    pub spdx: String,
    pub url: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Package {
    /// Downloaded, digest-checked, expanded into the app data folder.
    Archive {
        version: String,
        url: String,
        sha256: String,
        size: u64,
        asset: String,
        format: ArchiveFormat,
        strip_components: usize,
        verify: Vec<String>,
        license: License,
    },
    /// Installed by the operating system's own installer; we detect and open it.
    Guided {
        detect: Vec<String>,
        install: Vec<String>,
        license: License,
        #[serde(default)]
        note: String,
    },
    /// Source the framework builds itself; nothing to install.
    Source {
        version: String,
        url: String,
        sha256: String,
        size: u64,
        license: License,
    },
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
pub enum ArchiveFormat {
    #[serde(rename = "zip")]
    Zip,
    #[serde(rename = "tar.gz")]
    TarGz,
    #[serde(rename = "tar.xz")]
    TarXz,
}

/// A manifest entry: either a package or a reference to a shared one (`sdl3`).
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum Entry {
    Reference { r#ref: String },
    Package(Package),
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct Manifest {
    pub schema: u32,
    /// Shared packages, referred to from targets by name.
    #[serde(default)]
    pub sdl3: Option<Package>,
    #[serde(flatten)]
    pub targets: BTreeMap<String, BTreeMap<String, Entry>>,
}

pub const TARGETS: [&str; 6] = [
    "linux-x64",
    "linux-arm64",
    "windows-x64",
    "windows-arm64",
    "macos-arm64",
    "macos-x64",
];

impl Manifest {
    pub fn parse(yaml: &str) -> Result<Manifest, String> {
        serde_yaml::from_str(yaml).map_err(|e| format!("dependencies.yaml: {e}"))
    }

    pub fn embedded() -> Result<Manifest, String> {
        Manifest::parse(MANIFEST_YAML)
    }

    /// Packages for one target, with shared references resolved.
    pub fn for_target(&self, target: &str) -> Result<BTreeMap<String, Package>, String> {
        let tools = self
            .targets
            .get(target)
            .ok_or_else(|| format!("no packages for target {target}"))?;
        let mut out = BTreeMap::new();
        for (name, entry) in tools {
            let pkg = match entry {
                Entry::Package(p) => p.clone(),
                Entry::Reference { r#ref } if r#ref == "sdl3" => self
                    .sdl3
                    .clone()
                    .ok_or_else(|| "reference to sdl3 but no sdl3 entry".to_string())?,
                Entry::Reference { r#ref } => {
                    return Err(format!("{target}/{name}: unknown reference {}", r#ref))
                }
            };
            out.insert(name.clone(), pkg);
        }
        Ok(out)
    }
}

/// The target this binary runs on, in manifest spelling.
pub fn current_target() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Some("linux-x64"),
        ("linux", "aarch64") => Some("linux-arm64"),
        ("windows", "x86_64") => Some("windows-x64"),
        ("windows", "aarch64") => Some("windows-arm64"),
        ("macos", "aarch64") => Some("macos-arm64"),
        ("macos", "x86_64") => Some("macos-x64"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_target_parses_with_its_tools() {
        let m = Manifest::embedded().expect("manifest parses");
        assert_eq!(m.schema, 1);
        for t in TARGETS {
            let pkgs = m.for_target(t).unwrap_or_else(|e| panic!("{t}: {e}"));
            for tool in ["cmake", "ninja", "ccache", "python", "sdl3"] {
                assert!(pkgs.contains_key(tool), "{t} is missing {tool}");
            }
        }
    }

    #[test]
    fn linux_and_windows_ship_a_compiler_and_macos_is_guided() {
        let m = Manifest::embedded().unwrap();
        for t in ["linux-x64", "linux-arm64"] {
            assert!(matches!(m.for_target(t).unwrap()["llvm"], Package::Archive { .. }));
        }
        for t in ["windows-x64", "windows-arm64"] {
            assert!(matches!(m.for_target(t).unwrap()["llvm-mingw"], Package::Archive { .. }));
        }
        for t in ["macos-arm64", "macos-x64"] {
            let pkgs = m.for_target(t).unwrap();
            assert!(!pkgs.contains_key("llvm"), "{t} must not download LLVM");
            match &pkgs["clang"] {
                Package::Guided { detect, install, .. } => {
                    assert_eq!(detect, &["xcrun", "--find", "clang"]);
                    assert_eq!(install, &["xcode-select", "--install"]);
                }
                other => panic!("{t}: clang should be guided, got {other:?}"),
            }
        }
    }

    #[test]
    fn every_archive_carries_a_digest_and_license() {
        let m = Manifest::embedded().unwrap();
        for t in TARGETS {
            for (name, pkg) in m.for_target(t).unwrap() {
                match pkg {
                    Package::Archive { sha256, license, .. } | Package::Source { sha256, license, .. } => {
                        assert_eq!(sha256.len(), 64, "{t}/{name} digest");
                        assert!(!license.url.is_empty(), "{t}/{name} license url");
                    }
                    Package::Guided { license, .. } => assert!(!license.url.is_empty()),
                }
            }
        }
    }

    #[test]
    fn unknown_target_is_an_error() {
        assert!(Manifest::embedded().unwrap().for_target("plan9-x64").is_err());
    }
}
