//! The per-package step machine: check -> license -> fetch -> install -> verify -> done.
//!
//! Nothing here touches the network or spawns processes directly. The `Host`
//! trait does that, so the sequencing and every failure path can be tested
//! with a fake host.

use crate::archive::{expand, sha256_file};
use crate::manifest::{License, Package};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Check,
    License,
    Fetch,
    Install,
    Verify,
    Done,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Started,
    Finished,
    /// Cannot continue until the user accepts this license.
    NeedsConsent(License),
    /// A system installer is open; the user finishes it, then we re-check.
    NeedsUser { install: Vec<String>, note: String },
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub package: String,
    pub step: Step,
    pub status: Status,
}

/// Side effects the machine needs. The real host runs processes and HTTP;
/// tests supply their own.
pub trait Host {
    /// Run `program args...`. True when it exits successfully.
    fn run(&mut self, program: &Path, args: &[String]) -> bool;
    /// Stream `url` into `dest`, reporting bytes received.
    fn download(&mut self, url: &str, dest: &Path, progress: &mut dyn FnMut(u64)) -> Result<(), String>;
    /// True when a system tool is present (`detect` ran successfully).
    fn detect(&mut self, detect: &[String]) -> bool;
    /// Open a system installer for the user to finish.
    fn open_installer(&mut self, install: &[String]) -> Result<(), String>;
}

/// Accepted licenses, by URL. Persisted by the caller between runs.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Consent {
    accepted: BTreeSet<String>,
}

impl Consent {
    pub fn accept(&mut self, license: &License) {
        self.accepted.insert(license.url.clone());
    }
    pub fn accepted(&self, license: &License) -> bool {
        self.accepted.contains(&license.url)
    }
}

/// One package being installed under `tools_root`.
pub struct Job<'a> {
    pub name: &'a str,
    pub pkg: &'a Package,
    pub tools_root: &'a Path,
}

const MARKER: &str = ".quiver-installed";

impl<'a> Job<'a> {
    pub fn install_dir(&self) -> PathBuf {
        self.tools_root.join(self.name)
    }

    fn cache_path(&self, asset: &str) -> PathBuf {
        self.tools_root.join("downloads").join(asset)
    }

    /// Run steps until the package is done, blocked on the user, or failed.
    pub fn run(&self, host: &mut dyn Host, consent: &Consent, events: &mut Vec<Event>) -> Step {
        let mut step = Step::Check;
        loop {
            let outcome = match self.pkg {
                Package::Archive { .. } => self.archive_step(step, host, consent, events),
                Package::Guided { .. } => self.guided_step(step, host, consent, events),
                Package::Source { .. } => Ok(Step::Done),
            };
            match outcome {
                Ok(Step::Done) => {
                    events.push(self.event(Step::Done, Status::Finished));
                    return Step::Done;
                }
                Ok(next) => step = next,
                Err(status) => {
                    let blocked = matches!(status, Status::NeedsConsent(_) | Status::NeedsUser { .. });
                    events.push(self.event(step, status));
                    return if blocked { step } else { Step::Done };
                }
            }
        }
    }

    fn event(&self, step: Step, status: Status) -> Event {
        Event { package: self.name.to_string(), step, status }
    }

    fn archive_step(
        &self,
        step: Step,
        host: &mut dyn Host,
        consent: &Consent,
        events: &mut Vec<Event>,
    ) -> Result<Step, Status> {
        let Package::Archive { url, sha256, asset, format, strip_components, verify, license, .. } = self.pkg
        else {
            unreachable!("archive_step on a non-archive package")
        };
        match step {
            Step::Check => {
                events.push(self.event(Step::Check, Status::Started));
                if self.installed_and_verified(host, sha256, verify) {
                    return Ok(Step::Done);
                }
                Ok(Step::License)
            }
            Step::License => {
                if consent.accepted(license) {
                    Ok(Step::Fetch)
                } else {
                    Err(Status::NeedsConsent(license.clone()))
                }
            }
            Step::Fetch => {
                events.push(self.event(Step::Fetch, Status::Started));
                let cache = self.cache_path(asset);
                if cache.exists() && sha256_file(&cache).ok().as_deref() == Some(sha256.as_str()) {
                    return Ok(Step::Install);
                }
                let part = cache.with_extension("part");
                if let Some(dir) = cache.parent() {
                    fs::create_dir_all(dir).map_err(|e| Status::Failed(format!("create cache: {e}")))?;
                }
                host.download(url, &part, &mut |_| {}).map_err(Status::Failed)?;
                let got = sha256_file(&part).map_err(|e| Status::Failed(format!("read download: {e}")))?;
                if got != *sha256 {
                    let _ = fs::remove_file(&part);
                    return Err(Status::Failed(format!("sha256 mismatch for {asset}: got {got}")));
                }
                fs::rename(&part, &cache).map_err(|e| Status::Failed(format!("save download: {e}")))?;
                Ok(Step::Install)
            }
            Step::Install => {
                events.push(self.event(Step::Install, Status::Started));
                let dir = self.install_dir();
                if dir.exists() {
                    fs::remove_dir_all(&dir).map_err(|e| Status::Failed(format!("clear install dir: {e}")))?;
                }
                expand(&self.cache_path(asset), *format, &dir, *strip_components)
                    .map_err(|e| Status::Failed(format!("expand {asset}: {e}")))?;
                fs::write(dir.join(MARKER), sha256).map_err(|e| Status::Failed(format!("marker: {e}")))?;
                Ok(Step::Verify)
            }
            Step::Verify => {
                events.push(self.event(Step::Verify, Status::Started));
                if self.run_verify(host, verify) {
                    Ok(Step::Done)
                } else {
                    Err(Status::Failed(format!("{} did not run", self.name)))
                }
            }
            Step::Done => Ok(Step::Done),
        }
    }

    fn guided_step(
        &self,
        step: Step,
        host: &mut dyn Host,
        consent: &Consent,
        events: &mut Vec<Event>,
    ) -> Result<Step, Status> {
        let Package::Guided { detect, install, license, note } = self.pkg else {
            unreachable!("guided_step on a non-guided package")
        };
        match step {
            Step::Check => {
                events.push(self.event(Step::Check, Status::Started));
                if host.detect(detect) {
                    Ok(Step::Done)
                } else {
                    Ok(Step::License)
                }
            }
            Step::License => {
                if consent.accepted(license) {
                    Ok(Step::Install)
                } else {
                    Err(Status::NeedsConsent(license.clone()))
                }
            }
            Step::Install => {
                events.push(self.event(Step::Install, Status::Started));
                host.open_installer(install).map_err(Status::Failed)?;
                Err(Status::NeedsUser { install: install.clone(), note: note.clone() })
            }
            Step::Verify => {
                if host.detect(detect) {
                    Ok(Step::Done)
                } else {
                    Err(Status::NeedsUser { install: install.clone(), note: note.clone() })
                }
            }
            Step::Fetch | Step::Done => Ok(Step::Done),
        }
    }

    fn installed_and_verified(&self, host: &mut dyn Host, sha256: &str, verify: &[String]) -> bool {
        let marker = fs::read_to_string(self.install_dir().join(MARKER)).unwrap_or_default();
        marker.trim() == sha256 && self.run_verify(host, verify)
    }

    fn run_verify(&self, host: &mut dyn Host, verify: &[String]) -> bool {
        let Some((exe, args)) = verify.split_first() else { return false };
        let program = exe_path(&self.install_dir().join(exe));
        host.run(&program, args)
    }
}

/// Windows executables carry an `.exe` suffix on disk.
pub fn exe_path(path: &Path) -> PathBuf {
    if cfg!(windows) && path.extension().is_none() {
        path.with_extension("exe")
    } else {
        path.to_path_buf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{ArchiveFormat, License};
    use std::cell::RefCell;
    use std::io::Write;
    use std::rc::Rc;

    struct FakeHost {
        archive: PathBuf,
        fetches: Rc<RefCell<u32>>,
        run_ok: bool,
        detected: bool,
        opened: Rc<RefCell<Vec<Vec<String>>>>,
    }

    impl Host for FakeHost {
        fn run(&mut self, _program: &Path, _args: &[String]) -> bool {
            self.run_ok
        }
        fn download(&mut self, _url: &str, dest: &Path, progress: &mut dyn FnMut(u64)) -> Result<(), String> {
            *self.fetches.borrow_mut() += 1;
            let bytes = fs::read(&self.archive).map_err(|e| e.to_string())?;
            progress(bytes.len() as u64);
            fs::write(dest, bytes).map_err(|e| e.to_string())?;
            Ok(())
        }
        fn detect(&mut self, _detect: &[String]) -> bool {
            self.detected
        }
        fn open_installer(&mut self, install: &[String]) -> Result<(), String> {
            self.opened.borrow_mut().push(install.to_vec());
            Ok(())
        }
    }

    fn host(archive: PathBuf) -> FakeHost {
        FakeHost {
            archive,
            fetches: Rc::new(RefCell::new(0)),
            run_ok: true,
            detected: false,
            opened: Rc::new(RefCell::new(Vec::new())),
        }
    }

    fn zip_with_tool(dir: &Path) -> (PathBuf, String) {
        let path = dir.join("tool.zip");
        let file = fs::File::create(&path).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        let opts: zip::write::SimpleFileOptions = Default::default();
        zip.start_file("root/bin/tool", opts).unwrap();
        zip.write_all(b"tool").unwrap();
        zip.finish().unwrap();
        let sha = sha256_file(&path).unwrap();
        (path, sha)
    }

    fn archive_pkg(sha: &str) -> Package {
        Package::Archive {
            version: "1".into(),
            url: "https://example.invalid/tool.zip".into(),
            sha256: sha.into(),
            size: 0,
            asset: "tool.zip".into(),
            format: ArchiveFormat::Zip,
            strip_components: 1,
            verify: vec!["bin/tool".into(), "--version".into()],
            license: License { spdx: "MIT".into(), url: "https://example.invalid/LICENSE".into() },
        }
    }

    #[test]
    fn archive_needs_consent_before_any_download() {
        let dir = tempfile::tempdir().unwrap();
        let (archive, sha) = zip_with_tool(dir.path());
        let pkg = archive_pkg(&sha);
        let job = Job { name: "tool", pkg: &pkg, tools_root: &dir.path().join("tools") };
        let mut h = host(archive);
        let fetches = h.fetches.clone();
        let mut events = Vec::new();
        let stop = job.run(&mut h, &Consent::default(), &mut events);
        assert_eq!(stop, Step::License);
        assert_eq!(*fetches.borrow(), 0, "no download before the license is accepted");
        assert!(matches!(events.last().unwrap().status, Status::NeedsConsent(_)));
    }

    #[test]
    fn archive_installs_in_order_after_consent() {
        let dir = tempfile::tempdir().unwrap();
        let (archive, sha) = zip_with_tool(dir.path());
        let pkg = archive_pkg(&sha);
        let root = dir.path().join("tools");
        let job = Job { name: "tool", pkg: &pkg, tools_root: &root };
        let mut h = host(archive);
        let mut consent = Consent::default();
        if let Package::Archive { license, .. } = &pkg {
            consent.accept(license);
        }
        let mut events = Vec::new();
        assert_eq!(job.run(&mut h, &consent, &mut events), Step::Done);
        let steps: Vec<Step> = events.iter().filter(|e| e.status == Status::Started).map(|e| e.step).collect();
        assert_eq!(steps, vec![Step::Check, Step::Fetch, Step::Install, Step::Verify]);
        assert_eq!(fs::read(root.join("tool/bin/tool")).unwrap(), b"tool");
    }

    #[test]
    fn digest_mismatch_fails_and_installs_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (archive, _) = zip_with_tool(dir.path());
        let pkg = archive_pkg(&"0".repeat(64));
        let root = dir.path().join("tools");
        let job = Job { name: "tool", pkg: &pkg, tools_root: &root };
        let mut h = host(archive);
        let mut consent = Consent::default();
        if let Package::Archive { license, .. } = &pkg {
            consent.accept(license);
        }
        let mut events = Vec::new();
        assert_eq!(job.run(&mut h, &consent, &mut events), Step::Done);
        assert!(matches!(&events.last().unwrap().status, Status::Failed(m) if m.contains("mismatch")));
        assert!(!root.join("tool").exists());
    }

    #[test]
    fn an_installed_package_is_skipped_on_the_next_run() {
        let dir = tempfile::tempdir().unwrap();
        let (archive, sha) = zip_with_tool(dir.path());
        let pkg = archive_pkg(&sha);
        let root = dir.path().join("tools");
        let job = Job { name: "tool", pkg: &pkg, tools_root: &root };
        let mut consent = Consent::default();
        if let Package::Archive { license, .. } = &pkg {
            consent.accept(license);
        }
        let mut first = host(archive.clone());
        assert_eq!(job.run(&mut first, &consent, &mut Vec::new()), Step::Done);

        let mut second = host(archive);
        let fetches = second.fetches.clone();
        let mut events = Vec::new();
        // No consent needed the second time: the check passes first.
        assert_eq!(job.run(&mut second, &Consent::default(), &mut events), Step::Done);
        assert_eq!(*fetches.borrow(), 0, "an installed package is not downloaded again");
    }

    #[test]
    fn a_tool_that_will_not_run_fails_verification() {
        let dir = tempfile::tempdir().unwrap();
        let (archive, sha) = zip_with_tool(dir.path());
        let pkg = archive_pkg(&sha);
        let root = dir.path().join("tools");
        let job = Job { name: "tool", pkg: &pkg, tools_root: &root };
        let mut h = host(archive);
        h.run_ok = false;
        let mut consent = Consent::default();
        if let Package::Archive { license, .. } = &pkg {
            consent.accept(license);
        }
        let mut events = Vec::new();
        assert_eq!(job.run(&mut h, &consent, &mut events), Step::Done);
        assert!(matches!(&events.last().unwrap().status, Status::Failed(m) if m.contains("did not run")));
    }

    #[test]
    fn guided_package_waits_for_the_user_then_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = Package::Guided {
            detect: vec!["xcrun".into(), "--find".into(), "clang".into()],
            install: vec!["xcode-select".into(), "--install".into()],
            license: License { spdx: "Apple-SLA".into(), url: "https://www.apple.com/legal/sla/".into() },
            note: "Apple installer".into(),
        };
        let job = Job { name: "clang", pkg: &pkg, tools_root: dir.path() };
        let mut h = host(PathBuf::new());
        let opened = h.opened.clone();
        let mut consent = Consent::default();
        if let Package::Guided { license, .. } = &pkg {
            consent.accept(license);
        }
        let mut events = Vec::new();
        // Not installed: the installer opens and the job reports it is waiting.
        assert_eq!(job.run(&mut h, &consent, &mut events), Step::Install);
        assert_eq!(opened.borrow().len(), 1);
        assert!(matches!(events.last().unwrap().status, Status::NeedsUser { .. }));
        // The user finishes the installer; the next run sees it and completes.
        h.detected = true;
        let mut events = Vec::new();
        assert_eq!(job.run(&mut h, &consent, &mut events), Step::Done);
    }

    #[test]
    fn source_packages_have_nothing_to_install() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = Package::Source {
            version: "3.4.10".into(),
            url: "https://example.invalid/SDL.tar.gz".into(),
            sha256: "0".repeat(64),
            size: 0,
            license: License { spdx: "Zlib".into(), url: "https://example.invalid/L".into() },
        };
        let job = Job { name: "sdl3", pkg: &pkg, tools_root: dir.path() };
        let mut events = Vec::new();
        assert_eq!(job.run(&mut host(PathBuf::new()), &Consent::default(), &mut events), Step::Done);
    }
}
