//! Profile-encrypted, atomic local files. Descriptors and ciphertext are
//! bound by the same protected frame. A failed replacement retains the old file.
use super::*;
const DAMAGED: &str = "ENCRYPTED_OBJECT_UNREADABLE";
const MAX: usize = 16 * 1024 * 1024;
const CHUNK: usize = 512 * 1024;

// Development defaults count the protected frames on disk, not just
// plaintext. Leave room for another 16 MiB file with framing and encoding.
// A profile has four dream-sized shares. No existing file is evicted.
#[derive(Clone, Copy)]
struct Limits {
    dream: u64,
    profile: u64,
    reserve: u64,
}
const LIMITS: Limits = Limits {
    dream: 256 * 1024 * 1024,
    profile: 1024 * 1024 * 1024,
    reserve: 32 * 1024 * 1024,
};

struct Paths<'a> {
    owner: &'a str,
    old_key: &'a str,
    legacy: std::path::PathBuf,
    scoped: std::path::PathBuf,
}
impl<'a> Paths<'a> {
    fn for_key(vault: &Vault, key: &'a str) -> Result<Self> {
        let (owner, old_key) = key.split_once('-').ok_or(INVALID)?;
        if [owner, old_key]
            .iter()
            .any(|s| s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(INVALID);
        }
        let paths = Self {
            owner,
            old_key,
            legacy: vault.file(&format!("attachment-{old_key}"))?,
            scoped: vault.db.dir.join(format!("attachment-{key}")),
        };
        if paths.scoped.is_symlink() || paths.legacy.is_symlink() {
            return Err(DAMAGED);
        }
        Ok(paths)
    }
    fn current(&self) -> Result<&std::path::Path> {
        if self.scoped.try_exists().map_err(|_| STORAGE)? {
            Ok(&self.scoped)
        } else {
            Ok(&self.legacy)
        }
    }
}

// Called under records.lock. Counting directory entries needs no decryptions
// and no mutable side index. Legacy objects count against the profile until
// their first replacement identifies the owner. Other profiles are separate.
struct Remaining {
    quota: u64,
    staging: u64,
}
impl Remaining {
    fn measure(db: &Store, paths: &Paths<'_>, limits: Limits) -> Result<Self> {
        let disk = fs2::statvfs(&db.dir).map_err(|_| STORAGE)?;
        let unit = disk.allocation_granularity().max(1);
        let mut dream = 0u64;
        let mut profile = 0u64;
        let mut old = 0;
        let current = paths.current()?;
        for entry in fs::read_dir(&db.dir).map_err(|_| STORAGE)? {
            let entry = entry.map_err(|_| STORAGE)?;
            let name = entry.file_name();
            let Some(name) = name.to_str().and_then(|v| v.strip_prefix("attachment-")) else {
                continue;
            };
            let info = entry.metadata().map_err(|_| STORAGE)?;
            if !info.is_file() {
                return Err(DAMAGED);
            }
            let bytes = info.len().div_ceil(unit).saturating_mul(unit);
            if entry.path() == current {
                old = bytes;
                continue;
            }
            profile = profile.saturating_add(bytes);
            if name
                .split_once('-')
                .is_some_and(|(owner, _)| owner == paths.owner)
            {
                dream = dream.saturating_add(bytes);
            }
        }
        // Always allow a net reduction, even after a limit is lowered.
        // Atomic replacement still needs space for the entire temporary file.
        let available = disk.available_space();
        let quota = limits
            .dream
            .saturating_sub(dream)
            .min(limits.profile.saturating_sub(profile))
            .max(old);
        let staging = available
            .saturating_sub(limits.reserve)
            .max(available.min(old.saturating_sub(1)));
        Ok(Self {
            quota: quota / unit * unit,
            staging: staging / unit * unit,
        })
    }

    fn charge(&mut self, bytes: u64) -> Result<()> {
        self.quota = self.quota.checked_sub(bytes).ok_or("LOCAL_QUOTA")?;
        self.staging = self.staging.checked_sub(bytes).ok_or("LOCAL_DISK_SPACE")?;
        Ok(())
    }
}

fn read_frame(db: &Store, src: &mut File) -> Result<Value> {
    let mut n = [0; 4];
    src.read_exact(&mut n).map_err(|_| DAMAGED)?;
    let size = u32::from_be_bytes(n) as usize;
    if !(1..=1_500_000).contains(&size) {
        return Err(DAMAGED);
    }
    let mut data = vec![0; size];
    src.read_exact(&mut data).map_err(|_| DAMAGED)?;
    db.decode(&data).map_err(|_| DAMAGED)
}
fn write_frame(db: &Store, out: &mut File, v: &Value, remaining: &mut Remaining) -> Result<()> {
    let bytes = serde_json::to_vec(v).map_err(|_| INVALID)?;
    let sealed = db.seal(&bytes).map_err(|_| STORAGE)?;
    if sealed.len() > 1_500_000 {
        return Err(STORAGE);
    }
    remaining.charge(4 + sealed.len() as u64)?;
    out.write_all(&(sealed.len() as u32).to_be_bytes())
        .and_then(|_| out.write_all(&sealed))
        .map_err(|_| STORAGE)
}
impl Vault {
    pub(super) fn read_folder_file(&self, k: &str) -> Result<(Value, Vec<u8>)> {
        let paths = Paths::for_key(self, k)?;
        let mut file = File::open(paths.current()?).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                "NOT_FOUND"
            } else {
                STORAGE
            }
        })?;
        let mut header = read_frame(&self.db, &mut file)?;
        let size = header["size"].as_u64().ok_or(DAMAGED)?;
        if (header["key"] != k && header["key"] != paths.old_key)
            || header["scope"] != self.db.label
            || header["version"] != 1
            || !(1..=MAX as u64).contains(&size)
        {
            return Err(DAMAGED);
        }
        let size = size as usize;
        let mut data = Vec::with_capacity(size);
        while data.len() < size {
            let encoded = read_frame(&self.db, &mut file)?;
            let chunk = URL_SAFE_NO_PAD
                .decode(encoded.as_str().ok_or(DAMAGED)?)
                .map_err(|_| DAMAGED)?;
            if chunk.len() != CHUNK.min(size - data.len()) {
                return Err(DAMAGED);
            }
            data.extend_from_slice(&chunk);
        }
        if file.read(&mut [0]).map_err(|_| DAMAGED)? != 0 || header["hash"] != sha(&data) {
            return Err(DAMAGED);
        }
        Ok((header["meta"].take(), data))
    }
    pub(super) fn replace_folder_file(
        &self,
        k: &str,
        previous: Option<&str>,
        next: Option<(&Value, &[u8])>,
    ) -> Result<()> {
        self.replace_with_limits(k, previous, next, LIMITS)
    }

    fn replace_with_limits(
        &self,
        k: &str,
        previous: Option<&str>,
        next: Option<(&Value, &[u8])>,
        limits: Limits,
    ) -> Result<()> {
        let _guard = self.db.lock("records.lock", false).map_err(|_| STORAGE)?;
        let paths = Paths::for_key(self, k)?;
        match self.read_folder_file(k) {
            Ok((meta, _)) if previous.is_some() && meta["revision"].as_str() == previous => (),
            Err("NOT_FOUND") if previous.is_none() => (),
            Err(reason) if reason != "NOT_FOUND" => return Err(reason),
            _ => return Err("LOCAL_WRITE_CONFLICT"),
        }
        let Some((meta, data)) = next else {
            return fs::remove_file(paths.current()?).map_err(|_| STORAGE);
        };
        if !(1..=MAX).contains(&data.len()) {
            return Err("OBJECT_LIMIT");
        }
        let mut remaining = Remaining::measure(&self.db, &paths, limits)?;
        let temp = self.db.dir.join(format!("{}.new", Uuid::new_v4()));
        let mut file = File::create_new(&temp).map_err(|_| STORAGE)?;
        let result = (|| {
            write_frame(
                &self.db,
                &mut file,
                &json!({"version":1,"scope":self.db.label,"key":k,"meta":meta,"size":data.len(),"hash":sha(data)}),
                &mut remaining,
            )?;
            for chunk in data.chunks(CHUNK) {
                write_frame(
                    &self.db,
                    &mut file,
                    &json!(URL_SAFE_NO_PAD.encode(chunk)),
                    &mut remaining,
                )?
            }
            file.sync_all().map_err(|_| STORAGE)?;
            drop(file);
            // Adopt a legacy file only once the new frames are ready. It
            // remains readable under its new name even if publication fails.
            if previous.is_some() && paths.current()? == paths.legacy {
                fs::rename(&paths.legacy, &paths.scoped).map_err(|_| STORAGE)?;
            }
            fs::rename(&temp, &paths.scoped).map_err(|_| STORAGE)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> Vault {
        vault_with_id(Uuid::new_v4())
    }

    fn vault_with_id(id: Uuid) -> Vault {
        Vault {
            db: Store {
                dir: std::env::temp_dir().join(format!("ddh-attachments-{id}")),
                label: sha(id.as_bytes()),
            },
            user: "test-reader".into(),
            instance: "test-hotel".into(),
        }
    }

    fn id(dream: &str, object: &str) -> String {
        format!("{}-{}", sha(dream.as_bytes()), sha(object.as_bytes()))
    }

    fn cleanup(vault: &Vault) {
        let dir = &vault.db.dir;
        assert!(dir.starts_with(std::env::temp_dir()));
        assert!(
            dir.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("ddh-attachments-")
        );
        fs::remove_file(dir.join("records.lock")).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn attachment_survives_writer_process_exit() {
        const WRITER: &str = "DDH_TEST_ATTACHMENT_WRITER";
        let writer = std::env::var(WRITER).ok();
        let id_seed = writer
            .as_deref()
            .map(|s| Uuid::parse_str(s).unwrap())
            .unwrap_or_else(Uuid::new_v4);
        let vault = vault_with_id(id_seed);
        let key = id("restart", "note");
        let meta = json!({"revision": "persisted", "value": {}});
        let body = b"synthetic offline attachment";
        if writer.is_some() {
            assert!(!vault.db.dir.exists());
            vault
                .replace_folder_file(&key, None, Some((&meta, body)))
                .unwrap();
            return;
        }

        // The parent owns no open file handles or cached counters from the writer.
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "profiles::offline::attachments::tests::attachment_survives_writer_process_exit",
            ])
            .env(WRITER, id_seed.to_string())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(vault.read_folder_file(&key).unwrap(), (meta, body.to_vec()));
        vault
            .replace_folder_file(&key, Some("persisted"), None)
            .unwrap();
        cleanup(&vault);
    }

    #[test]
    fn protected_frames_obey_net_dream_profile_and_temporary_space_budgets() {
        let vault = vault();
        let a = id("one", "first");
        let b = id("one", "second");
        let c = id("two", "third");
        let d = id("three", "fourth");
        let data = vec![1; 128 * 1024];
        let meta1 = json!({"revision": "first", "value": {}});
        let meta2 = json!({"revision": "newer", "value": {}});
        let first = Some((&meta1, data.as_slice()));
        vault.replace_folder_file(&a, None, first).unwrap();
        let used = fs::metadata(Paths::for_key(&vault, &a).unwrap().scoped)
            .unwrap()
            .len();
        assert!(used > data.len() as u64);
        let unit = fs2::allocation_granularity(&vault.db.dir).unwrap().max(1);
        let one = used.div_ceil(unit) * unit;
        let limits = Limits {
            dream: one,
            profile: one * 2,
            reserve: 0,
        };
        let replace = vec![2; data.len()];
        vault
            .replace_with_limits(&a, Some("first"), Some((&meta2, &replace)), limits)
            .unwrap();
        assert_eq!(
            vault.replace_with_limits(&b, None, first, limits),
            Err("LOCAL_QUOTA")
        );
        let full = Limits {
            reserve: u64::MAX,
            ..limits
        };
        assert_eq!(
            vault.replace_with_limits(&c, None, first, full),
            Err("LOCAL_DISK_SPACE")
        );
        vault.replace_with_limits(&c, None, first, limits).unwrap();
        assert_eq!(
            vault.replace_with_limits(&d, None, first, limits),
            Err("LOCAL_QUOTA")
        );
        let oversized = vec![3; data.len() * 2];
        assert_eq!(
            vault.replace_with_limits(&a, Some("newer"), Some((&meta1, &oversized)), limits),
            Err("LOCAL_QUOTA")
        );
        assert!(fs::read_dir(&vault.db.dir).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".new")
        }));
        // Recreate the handle with no mutable counters or retained file descriptors.
        let reopened = vault.clone();
        drop(vault);
        assert_eq!(reopened.read_folder_file(&a).unwrap(), (meta2, replace));
        reopened
            .replace_with_limits(&a, Some("newer"), None, full)
            .unwrap();
        reopened
            .replace_with_limits(&b, None, first, limits)
            .unwrap();
        let reduced = Limits {
            dream: 1,
            profile: 1,
            reserve: u64::MAX,
        };
        reopened
            .replace_with_limits(&c, Some("first"), Some((&meta1, b"small")), reduced)
            .unwrap();
        assert_eq!(reopened.read_folder_file(&c).unwrap().1, b"small");
        for k in [&b, &c] {
            reopened
                .replace_with_limits(k, Some("first"), None, reduced)
                .unwrap();
        }
        cleanup(&reopened);
    }

    #[test]
    fn existing_unprefixed_attachment_survives_quota_failure_and_moves_on_success() {
        let vault = vault();
        let key = id("one", "old object");
        let paths = Paths::for_key(&vault, &key).unwrap();
        let data = b"older bytes";
        let before = json!({"revision": "old", "value": {}});
        fs::create_dir_all(&vault.db.dir).unwrap();
        let mut file = File::create_new(&paths.legacy).unwrap();
        let mut remaining = Remaining {
            quota: u64::MAX,
            staging: u64::MAX,
        };
        write_frame(
            &vault.db,
            &mut file,
            &json!({
                "version":1, "scope":vault.db.label, "key":paths.old_key, "meta":before,
                "size":data.len(), "hash":sha(data),
            }),
            &mut remaining,
        )
        .unwrap();
        write_frame(
            &vault.db,
            &mut file,
            &json!(URL_SAFE_NO_PAD.encode(data)),
            &mut remaining,
        )
        .unwrap();
        drop(file);
        let after = json!({"revision": "updated", "value": {}});
        let larger = vec![3; 128 * 1024];
        let limited = Limits {
            dream: 1,
            profile: 1,
            reserve: 0,
        };
        assert_eq!(
            vault.replace_with_limits(&key, Some("old"), Some((&after, &larger)), limited),
            Err("LOCAL_QUOTA")
        );
        assert!(paths.legacy.exists());
        assert_eq!(
            vault.read_folder_file(&key).unwrap(),
            (before, data.to_vec())
        );
        vault
            .replace_folder_file(&key, Some("old"), Some((&after, &larger)))
            .unwrap();
        assert!(!paths.legacy.exists());
        assert_eq!(vault.read_folder_file(&key).unwrap(), (after, larger));
        vault
            .replace_folder_file(&key, Some("updated"), None)
            .unwrap();
        assert_eq!(vault.read_folder_file(&key), Err("NOT_FOUND"));
        cleanup(&vault);
    }
}
