//! Profile-encrypted, atomic local files. Descriptors and ciphertext are
//! bound by the same protected frame. A failed replacement retains the old file.
use super::*;
const DAMAGED: &str = "ENCRYPTED_OBJECT_UNREADABLE";
const MAX: usize = 16 * 1024 * 1024;
const CHUNK: usize = 512 * 1024;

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
fn write_frame(db: &Store, out: &mut File, v: &Value) -> Result<()> {
    let bytes = serde_json::to_vec(v).map_err(|_| INVALID)?;
    let sealed = db.seal(&bytes).map_err(|_| STORAGE)?;
    if sealed.len() > 1_500_000 {
        return Err(STORAGE);
    }
    out.write_all(&(sealed.len() as u32).to_be_bytes())
        .and_then(|_| out.write_all(&sealed))
        .map_err(|_| STORAGE)
}
impl Vault {
    pub(super) fn read_folder_file(&self, k: &str) -> Result<(Value, Vec<u8>)> {
        let path = self.file(&format!("attachment-{k}"))?;
        if path.is_symlink() {
            return Err(DAMAGED);
        }
        let mut file = File::open(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                "NOT_FOUND"
            } else {
                STORAGE
            }
        })?;
        let mut header = read_frame(&self.db, &mut file)?;
        let size = header["size"].as_u64().ok_or(DAMAGED)?;
        if header["key"] != k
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
        let _guard = self.db.lock("records.lock", false).map_err(|_| STORAGE)?;
        let path = self.file(&format!("attachment-{k}"))?;
        match self.read_folder_file(k) {
            Ok((meta, _)) if previous.is_some() && meta["revision"].as_str() == previous => (),
            Err("NOT_FOUND") if previous.is_none() => (),
            Err(reason) if reason != "NOT_FOUND" => return Err(reason),
            _ => return Err("LOCAL_WRITE_CONFLICT"),
        }
        let Some((meta, data)) = next else {
            return fs::remove_file(path).map_err(|_| STORAGE);
        };
        if !(1..=MAX).contains(&data.len()) {
            return Err("OBJECT_LIMIT");
        }
        fs::create_dir_all(&self.db.dir).map_err(|_| STORAGE)?;
        let temp = self.db.dir.join(format!("{}.new", Uuid::new_v4()));
        let mut file = File::create_new(&temp).map_err(|_| STORAGE)?;
        let result = (|| {
            write_frame(
                &self.db,
                &mut file,
                &json!({"version":1,"scope":self.db.label,"key":k,"meta":meta,"size":data.len(),"hash":sha(data)}),
            )?;
            for chunk in data.chunks(CHUNK) {
                write_frame(&self.db, &mut file, &json!(URL_SAFE_NO_PAD.encode(chunk)))?
            }
            file.sync_all().map_err(|_| STORAGE)?;
            drop(file);
            fs::rename(&temp, &path).map_err(|_| STORAGE)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result
    }
}
