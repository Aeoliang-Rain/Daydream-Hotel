//! The signed index contains ciphertext IDs only. Private names and digests use
//! an encrypted manifest. IDs can be reused across independent exports of the
//! same instance with the same recovery material.
use super::*;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use sha2::{Digest, Sha256};
const DOMAIN: &str = "daydream/transfer/index/1\n";
const FORMAT: &str = "daydream.transfer/1";
pub const LIMIT: usize = 64 * 1024 * 1024;
const MAX_CATALOG: usize = 256 * 1024 * 1024;
const BLOCK: usize = 1024 * 1024;
const OVERHEAD: usize = 12 + 16 + 5;
const MAX_TOTAL: u64 = 2 * 1024 * 1024 * 1024 * 1024;
const MAX_BLOCKS: usize = 700_000;

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Index {
    pub format: String,
    pub instance: Uuid,
    pub package: Uuid,
    pub started: u64,
    pub version: String,
    pub revision: String,
    pub channel: String,
    pub checkpoints: u64,
    pub oldest: Option<String>,
    pub newest: Option<String>,
    pub blocks: BTreeMap<String, usize>,
    pub catalog: Vec<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub index: Index,
    pub signature: String,
}
impl Index {
    fn new(instance: Uuid) -> Self {
        Self {
            format: FORMAT.into(),
            instance,
            package: Uuid::new_v4(),
            started: now(),
            version: VERSION.into(),
            revision: BUILD.into(),
            channel: CHANNEL.into(),
            checkpoints: 0,
            oldest: None,
            newest: None,
            blocks: BTreeMap::new(),
            catalog: Vec::new(),
        }
    }
    pub fn summary(&self) -> Value {
        json!({"instance":self.instance,"package":self.package,"started":self.started,
   "channel":self.channel,"version":self.version,"revision":self.revision,
   "checkpoints":self.checkpoints,"oldest":self.oldest,"newest":self.newest,
   "bytes":self.blocks.values().map(|v|*v as u64).sum::<u64>(),"blocks":self.blocks.len()})
    }
}
impl Signed {
    pub fn parse(raw: &[u8], authority: &[u8]) -> Result<Self> {
        let s: Self = decode(raw)?;
        let i = &s.index;
        require(
            i.format == FORMAT
                && i.blocks.len() <= MAX_BLOCKS
                && !i.catalog.is_empty()
                && i.catalog.len() <= MAX_CATALOG / BLOCK
                && i.catalog.iter().all(|id| i.blocks.contains_key(id))
                && i.blocks
                    .iter()
                    .all(|(id, n)| valid_hash(id) && (OVERHEAD + 1..=OVERHEAD + BLOCK).contains(n)),
            BAD,
        )?;
        verify(DOMAIN, i, &s.signature, authority)?;
        Ok(s)
    }
}
#[derive(Clone, Copy)]
enum Source {
    General,
    Object,
}

// Compressed media and encrypted objects rarely benefit from another zlib
// pass. Look across the whole object: a few incompressible slices would
// miss files with long compressible runs in the gaps. Only use the existing
// stored frame for a near-uniform byte distribution *and* few repeated
// triples. This affects compression only; integrity checks are unconditional.
fn unlikely_to_shrink(raw: &[u8]) -> bool {
    if raw.len() < 128 * 1024 {
        return false;
    }
    let mut histogram = [0_u32; 256];
    let mut suffixes = vec![0_u16; 1 << 16];
    let mut repeats = 0;
    let budget = raw.len() / 200;
    for b in &raw[..2] {
        histogram[*b as usize] += 1;
    }
    for span in raw.windows(3) {
        let prefix = u16::from_le_bytes([span[0], span[1]]) as usize;
        let suffix = u16::from(span[2]) + 1;
        histogram[span[2] as usize] += 1;
        repeats += usize::from(suffixes[prefix] == suffix);
        if repeats >= budget {
            return false;
        }
        suffixes[prefix] = suffix;
    }
    // Require the mean squared relative deviation from uniform byte
    // frequencies to stay below 1/128 (256 bins × 128).
    let mean = (raw.len() / 256) as u32;
    histogram
        .iter()
        .map(|n| u64::from(n.abs_diff(mean)).pow(2))
        .sum::<u64>()
        <= (raw.len() as u64).pow(2) / (256 * 128)
}

fn encode_block(raw: &[u8], source: Source) -> Result<Vec<u8>> {
    use flate2::{Compression, write::ZlibEncoder};
    require(!raw.is_empty() && raw.len() <= BLOCK, BAD)?;
    let compressed = if matches!(source, Source::Object) && unlikely_to_shrink(raw) {
        None
    } else {
        let mut zlib = ZlibEncoder::new(Vec::new(), Compression::fast());
        zlib.write_all(raw).map_err(|_| BAD)?;
        Some(zlib.finish().map_err(|_| BAD)?).filter(|bytes| bytes.len() < raw.len())
    };
    let payload = compressed.as_deref().unwrap_or(raw);
    let mut encoded = Vec::with_capacity(5 + payload.len());
    encoded.push(u8::from(compressed.is_some()));
    encoded.extend((raw.len() as u32).to_be_bytes());
    encoded.extend_from_slice(payload);
    Ok(encoded)
}

fn decode_block(raw: &[u8]) -> Result<Vec<u8>> {
    use flate2::{Decompress, FlushDecompress, Status};
    require((6..=5 + BLOCK).contains(&raw.len()), BAD)?;
    let size = u32::from_be_bytes(raw[1..5].try_into().map_err(|_| BAD)?) as usize;
    require((1..=BLOCK).contains(&size), BAD)?;
    let data = &raw[5..];
    match raw[0] {
        0 if data.len() == size => Ok(data.to_vec()),
        1 if data.len() < size => {
            let mut decoded = vec![0; size + 1];
            let mut decoder = Decompress::new(true);
            let status = decoder
                .decompress(data, &mut decoded, FlushDecompress::Finish)
                .map_err(|_| BAD)?;
            require(
                status == Status::StreamEnd
                    && decoder.total_in() == data.len() as u64
                    && decoder.total_out() == size as u64,
                BAD,
            )?;
            decoded.truncate(size);
            Ok(decoded)
        }
        _ => Err(BAD),
    }
}
struct Cipher {
    instance: Uuid,
    key: LessSafeKey,
}
impl Cipher {
    fn new(instance: Uuid, key: &[u8]) -> Result<Self> {
        let key = UnboundKey::new(&CHACHA20_POLY1305, key).map_err(|_| "INVALID_KEY")?;
        Ok(Self {
            instance,
            key: LessSafeKey::new(key),
        })
    }
    fn encrypt(&self, raw: &[u8], source: Source) -> Result<Vec<u8>> {
        require(!raw.is_empty() && raw.len() <= BLOCK, BAD)?;
        let nonce = random::<12>()?;
        let mut v = encode_block(raw, source)?;
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(self.instance.as_bytes()),
                &mut v,
            )
            .map_err(|_| BAD)?;
        v.extend(nonce);
        Ok(v)
    }
    fn decrypt(&self, mut raw: Vec<u8>) -> Result<Vec<u8>> {
        require((OVERHEAD + 1..=OVERHEAD + BLOCK).contains(&raw.len()), BAD)?;
        let n = raw.len() - 12;
        let nonce = Nonce::try_assume_unique_for_key(&raw[n..]).map_err(|_| BAD)?;
        raw.truncate(n);
        let count = self
            .key
            .open_in_place(nonce, Aad::from(self.instance.as_bytes()), &mut raw)
            .map_err(|_| "BLOCK_AUTH_FAILED")?
            .len();
        raw.truncate(count);
        decode_block(&raw)
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Part {
    pub blocks: Vec<String>,
    pub size: u64,
    pub sha256: String,
    pub executable: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub package: Uuid,
    pub files: BTreeMap<String, Part>,
    pub metadata: Value,
}
fn good_name(key: &str) -> bool {
    key.len() <= 4096
        && key.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part.len() <= 255
                && !part.ends_with([' ', '.'])
                && !part.chars().any(|c| {
                    c.is_control() || matches!(c, '\\' | ':' | '|' | '?' | '*' | '<' | '>' | '"')
                })
        })
}
pub struct Package {
    pub index: Index,
    pub manifest: Manifest,
    blocks: PathBuf,
    cipher: Cipher,
}
pub fn ciphertext(root: &Path, index: &Index, id: &str) -> Result<Vec<u8>> {
    let n = index.blocks.get(id).ok_or(BAD)?;
    let data = read_file(&root.join(id), *n, false)?;
    require(data.len() == *n && digest(&data) == id, INTEGRITY)?;
    Ok(data)
}
// Keep the verification pass before any target mutation. Large parts may
// read and authenticate several blocks at a time, but the digest and writes
// must consume the original order. Each worker owns at most one decoded
// block, and dropping the receivers on failure releases all waiting workers.
fn ordered_read<T: Sync, U: Send>(
    ids: &[T],
    load: impl Fn(&T) -> Result<U> + Sync,
    mut consume: impl FnMut(U) -> Result<()>,
) -> Result<()> {
    // A 16 MiB asset has 16 blocks. Spread its file opens across the
    // same bounded lanes as a large file, with at least four reads per
    // worker to amortize thread startup. Small parts stay inline.
    let readers = (ids.len() / 4).clamp(1, 4);
    if readers == 1 {
        for id in ids {
            consume(load(id)?)?;
        }
        return Ok(());
    }
    std::thread::scope(|scope| {
        let mut lanes = Vec::with_capacity(readers);
        for lane in 0..readers {
            let (sender, receiver) = std::sync::mpsc::sync_channel(0);
            lanes.push(receiver);
            let load = &load;
            std::thread::Builder::new()
                .spawn_scoped(scope, move || {
                    for id in ids.iter().skip(lane).step_by(readers) {
                        let data = load(id);
                        let stop = data.is_err();
                        if sender.send(data).is_err() || stop {
                            return;
                        }
                    }
                })
                .map_err(|_| IO)?;
        }
        for n in 0..ids.len() {
            consume(lanes[n % readers].recv().map_err(|_| IO)??)?;
        }
        Ok(())
    })
}

impl Package {
    pub fn open(root: &Path, instance: Uuid, authority: &[u8], key: &[u8]) -> Result<Self> {
        let root = directory(root)?;
        let index = Signed::parse(
            &read_file(&root.join("index.json"), LIMIT, false)?,
            authority,
        )?
        .index;
        require(index.instance == instance, "WRONG_INSTANCE")?;
        let blocks = directory(&root.join("blocks"))?;
        let cipher = Cipher::new(index.instance, key)?;
        let mut meta = Vec::new();
        for id in &index.catalog {
            meta.extend(cipher.decrypt(ciphertext(&blocks, &index, id)?)?);
        }
        let manifest: Manifest = decode(&meta)?;
        require(
            manifest.package == index.package && !manifest.files.is_empty(),
            BAD,
        )?;
        let mut seen = index.catalog.iter().collect::<BTreeSet<_>>();
        let mut total = 0u64;
        for (name, part) in &manifest.files {
            require(
                good_name(name) && valid_hash(&part.sha256) && part.blocks.len() <= MAX_BLOCKS,
                BAD,
            )?;
            require(
                part.size.div_ceil(BLOCK as u64) == part.blocks.len() as u64,
                INTEGRITY,
            )?;
            total = total
                .checked_add(part.size)
                .filter(|n| *n <= MAX_TOTAL)
                .ok_or("ARCHIVE_LIMIT")?;
            for id in &part.blocks {
                require(index.blocks.contains_key(id), BAD)?;
                seen.insert(id);
            }
        }
        require(seen.len() == index.blocks.len(), BAD)?;
        Ok(Self {
            index,
            manifest,
            blocks,
            cipher,
        })
    }
    pub fn read(&self, id: &str) -> Result<Vec<u8>> {
        self.cipher
            .decrypt(ciphertext(&self.blocks, &self.index, id)?)
    }
    pub fn part(&self, name: &str) -> Result<&Part> {
        self.manifest.files.get(name).ok_or(BAD)
    }
    pub fn small(&self, name: &str, max: usize) -> Result<Vec<u8>> {
        let entry = self.part(name)?;
        require(entry.size <= max as u64, BAD)?;
        if let [id] = entry.blocks.as_slice() {
            let data = self.read(id)?;
            require(
                data.len() as u64 == entry.size && digest(&data) == entry.sha256,
                INTEGRITY,
            )?;
            return Ok(data);
        }
        let mut raw = Vec::new();
        for id in &entry.blocks {
            let chunk = self.read(id)?;
            require(raw.len() + chunk.len() <= max, BAD)?;
            raw.extend(chunk);
        }
        require(
            raw.len() as u64 == entry.size && digest(&raw) == entry.sha256,
            INTEGRITY,
        )?;
        Ok(raw)
    }
    fn read_part(
        &self,
        part: &Part,
        check: &(dyn Fn() -> Result<()> + Sync),
        mut output: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let mut hash = Sha256::new();
        let mut remaining = part.size;
        ordered_read(
            &part.blocks,
            |id| {
                check()?;
                self.read(id)
            },
            |data| {
                require(data.len() as u64 == remaining.min(BLOCK as u64), INTEGRITY)?;
                remaining -= data.len() as u64;
                hash.update(&data);
                output(&data)
            },
        )?;
        require(
            remaining == 0 && format!("{:x}", hash.finalize()) == part.sha256,
            INTEGRITY,
        )
    }
    pub fn verify_all(&self, check: &(dyn Fn() -> Result<()> + Sync)) -> Result<()> {
        // Attachment chunks are separate one-block parts. Group them for
        // verification, without nesting parallel readers on larger files.
        let verify = |part: &Part| self.read_part(part, check, |_| Ok(()));
        let flush = |parts: &[&Part]| ordered_read(parts, |part| verify(part), Ok);
        let mut parts = Vec::new();
        for part in self.manifest.files.values() {
            if part.blocks.len() == 1 {
                parts.push(part);
                if parts.len() < 2048 {
                    continue;
                }
            }
            flush(&parts)?;
            parts.clear();
            if part.blocks.len() != 1 {
                verify(part)?;
            }
        }
        flush(&parts)?;
        check()
    }
    pub fn restore_asset(
        &self,
        name: &str,
        root: &Path,
        check: &(dyn Fn() -> Result<()> + Sync),
    ) -> Result<()> {
        let relative = name.strip_prefix("assets/").ok_or(BAD)?;
        let path = root.join(relative);
        fs::create_dir_all(path.parent().ok_or(IO)?).map_err(|_| IO)?;
        require(directory(path.parent().ok_or(IO)?)?.starts_with(root), IO)?;
        let mut f = create_file(&path)?;
        let part = self.part(name)?;
        self.read_part(part, check, |data| {
            check()?;
            f.write_all(data).map_err(|_| IO)
        })?;
        #[cfg(unix)]
        if part.executable {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o700))
                .map_err(|_| IO)?;
        }
        f.sync_all().map_err(|_| IO)
    }
}
pub struct Stream {
    data: Vec<u8>,
    count: u64,
    hash: Sha256,
    blocks: Vec<String>,
}
impl Stream {
    pub fn new() -> Self {
        Self {
            data: Vec::new(),
            count: 0,
            hash: Sha256::new(),
            blocks: vec![],
        }
    }
    pub fn push(&mut self, out: &mut Writer<'_>, mut data: &[u8]) -> Result<()> {
        self.hash.update(data);
        self.count += data.len() as u64;
        while !data.is_empty() {
            let n = data.len().min(BLOCK - self.data.len());
            self.data.extend(&data[..n]);
            data = &data[n..];
            if self.data.len() == BLOCK {
                self.blocks.push(out.block(&self.data, Source::General)?);
                self.data.clear();
            }
        }
        Ok(())
    }
    pub fn finish(mut self, out: &mut Writer<'_>, name: &str, executable: bool) -> Result<String> {
        if !self.data.is_empty() {
            // Native storage objects fit a single block. Never skip the
            // compression pass for assets, metadata or database COPY data.
            let source = if self.blocks.is_empty() && name.starts_with("objects/") {
                Source::Object
            } else {
                Source::General
            };
            self.blocks.push(out.block(&self.data, source)?);
        }
        let sha256 = format!("{:x}", self.hash.finalize());
        let part = Part {
            blocks: self.blocks,
            size: self.count,
            sha256: sha256.clone(),
            executable,
        };
        require(
            good_name(name) && out.files.insert(name.into(), part).is_none(),
            BAD,
        )?;
        Ok(sha256)
    }
}

// Only reclaim files we created in a new, private export. Incoming restore
// blocks belong to the resumable transport and are intentionally unrelated.
#[derive(PartialEq, Eq)]
struct Created {
    birth: Option<std::time::SystemTime>,
    #[cfg(unix)]
    inode: (u64, u64),
}
impl Created {
    fn from(meta: &fs::Metadata) -> Result<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            require(meta.file_attributes() & 0x400 == 0, IO)?;
        }
        let birth = meta.created().ok();
        #[cfg(not(unix))]
        require(birth.is_some(), IO)?;
        Ok(Self {
            birth,
            #[cfg(unix)]
            inode: (meta.dev(), meta.ino()),
        })
    }
    fn dir(path: &Path) -> Result<Self> {
        let meta = path.symlink_metadata().map_err(|_| IO)?;
        require(meta.is_dir(), IO)?;
        Self::from(&meta)
    }
}
struct ExportGuard {
    root: PathBuf,
    blocks: PathBuf,
    folder_id: Created,
    blocks_id: Created,
    files: Vec<(String, Created)>,
    #[cfg(not(unix))]
    pending_hash: Option<String>,
    published: bool,
}
impl ExportGuard {
    fn create(root: &Path) -> Result<Self> {
        create_dir(root)?;
        let root = directory(root)?;
        let folder_id = Created::dir(&root)?;
        let blocks = root.join("blocks");
        create_dir(&blocks)?;
        let blocks_id = Created::dir(&blocks)?;
        Ok(Self {
            root,
            blocks,
            folder_id,
            blocks_id,
            files: Vec::new(),
            #[cfg(not(unix))]
            pending_hash: None,
            published: false,
        })
    }
    fn path(&self, name: &str) -> PathBuf {
        if name == "pending" {
            self.root.join(name)
        } else {
            self.blocks.join(name)
        }
    }
    fn save(&mut self, name: &str, data: &[u8]) -> Result<()> {
        require(name == "pending" || valid_hash(name), IO)?;
        let mut f = create_file(&self.path(name))?;
        let id = Created::from(&f.metadata().map_err(|_| IO)?)?;
        self.files.push((name.to_string(), id));
        #[cfg(not(unix))]
        if name == "pending" {
            self.pending_hash = Some(digest(data));
        }
        f.write_all(data).and_then(|_| f.sync_all()).map_err(|_| IO)
    }
    fn unpublished(&self) -> Result<()> {
        require(
            Created::dir(&self.root)? == self.folder_id
                && Created::dir(&self.blocks)? == self.blocks_id,
            IO,
        )?;
        require(
            matches!(self.root.join("index.json").symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound),
            IO,
        )?;
        Ok(())
    }
    fn cleanup(&self) -> Result<()> {
        self.unpublished()?;
        for (name, id) in &self.files {
            let p = self.path(name);
            require(Created::from(&check_file(&p, true)?)? == *id, IO)?;
            // Windows can reuse a creation time on replacement. Also check
            // ciphertext identity there. Truncated files require manual review.
            #[cfg(not(unix))]
            {
                let (hash, limit) = if name == "pending" {
                    (self.pending_hash.as_deref().ok_or(IO)?, LIMIT)
                } else {
                    (name.as_str(), BLOCK + OVERHEAD)
                };
                require(digest(&read_file(&p, limit, true)?) == hash, IO)?;
            }
            fs::remove_file(p).map_err(|_| IO)?;
        }
        fs::remove_dir(&self.blocks).map_err(|_| IO)?;
        fs::remove_dir(&self.root).map_err(|_| IO)
    }
}
impl Drop for ExportGuard {
    fn drop(&mut self) {
        if !self.published && self.cleanup().is_err() {
            eprintln!("INCOMPLETE_EXPORT_REQUIRES_REVIEW");
        }
    }
}

pub struct Writer<'a> {
    pub index: Index,
    files: BTreeMap<String, Part>,
    export: ExportGuard,
    cipher: Cipher,
    check: &'a dyn Fn() -> Result<()>,
    previous: Option<Package>,
    lookup: BTreeMap<String, String>,
    reused: u64,
}
impl<'a> Writer<'a> {
    pub fn create(
        root: &Path,
        instance: Uuid,
        key: &[u8],
        check: &'a dyn Fn() -> Result<()>,
        previous: Option<Package>,
    ) -> Result<Self> {
        check()?;
        require(root.is_absolute(), CONFIG)?;
        let export = ExportGuard::create(root)?;
        let mut lookup = BTreeMap::new();
        if let Some(p) = &previous {
            require(p.index.instance == instance, "WRONG_INSTANCE")?;
            for id in p.index.blocks.keys() {
                check()?;
                lookup.insert(digest(&p.read(id)?), id.clone());
            }
        }
        Ok(Self {
            export,
            cipher: Cipher::new(instance, key)?,
            check,
            index: Index::new(instance),
            files: BTreeMap::new(),
            previous,
            lookup,
            reused: 0,
        })
    }
    fn block(&mut self, raw: &[u8], source: Source) -> Result<String> {
        (self.check)()?;
        let hash = digest(raw);
        let (id, sealed) = if let Some(id) = self.lookup.get(&hash) {
            if self.index.blocks.contains_key(id) {
                return Ok(id.clone());
            }
            let prior = self.previous.as_ref().ok_or(BAD)?;
            let v = ciphertext(&prior.blocks, &prior.index, id)?;
            require(self.cipher.decrypt(v.clone())? == raw, INTEGRITY)?;
            self.reused += v.len() as u64;
            (id.clone(), v)
        } else {
            let v = self.cipher.encrypt(raw, source)?;
            (digest(&v), v)
        };
        require(self.index.blocks.len() < MAX_BLOCKS, "ARCHIVE_LIMIT")?;
        let path = self.export.blocks.join(&id);
        self.export.save(&id, &sealed)?;
        require(
            digest(&read_file(&path, sealed.len(), false)?) == id,
            INTEGRITY,
        )?;
        self.index.blocks.insert(id.clone(), sealed.len());
        self.lookup.insert(hash, id.clone());
        Ok(id)
    }
    pub fn file_digest(&self, name: &str) -> Option<&str> {
        self.files.get(name).map(|f| f.sha256.as_str())
    }
    pub fn add(&mut self, name: &str, data: &[u8]) -> Result<String> {
        let mut stream = Stream::new();
        stream.push(self, data)?;
        stream.finish(self, name, false)
    }
    pub fn asset(&mut self, name: &str, path: &Path) -> Result<String> {
        let meta = check_file(path, false)?;
        let mut f = File::open(path).map_err(|_| IO)?;
        let mut stream = Stream::new();
        let mut buf = vec![0; BLOCK];
        loop {
            let n = f.read(&mut buf).map_err(|_| IO)?;
            if n == 0 {
                break;
            }
            stream.push(self, &buf[..n])?;
        }
        let after = check_file(path, false)?;
        require(
            meta.len() == stream.count
                && after.len() == meta.len()
                && meta.modified().ok() == after.modified().ok(),
            "ASSET_CHANGED",
        )?;
        #[cfg(unix)]
        let executable = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o111 != 0
        };
        #[cfg(not(unix))]
        let executable = false;
        stream.finish(self, name, executable)
    }
    pub fn finish(mut self, metadata: Value, signer: &Ed25519KeyPair) -> Result<Value> {
        let manifest = Manifest {
            package: self.index.package,
            files: std::mem::take(&mut self.files),
            metadata,
        };
        let total = manifest
            .files
            .values()
            .try_fold(0u64, |n, f| n.checked_add(f.size))
            .ok_or(BAD)?;
        require(total <= MAX_TOTAL, "ARCHIVE_LIMIT")?;
        let data = bytes(&manifest)?;
        require(data.len() <= MAX_CATALOG, "ARCHIVE_LIMIT")?;
        for raw in data.chunks(BLOCK) {
            let id = self.block(raw, Source::General)?;
            self.index.catalog.push(id);
        }
        sync_dir(&self.export.blocks)?;
        let signature = sign(DOMAIN, &self.index, signer)?;
        let mut summary = self.index.summary();
        summary["reusedBytes"] = json!(self.reused);
        let encoded = bytes(&Signed {
            index: self.index,
            signature,
        })?;
        require(encoded.len() <= LIMIT, "ARCHIVE_LIMIT")?;
        self.export.save("pending", &encoded)?;
        (self.check)()?;
        self.export.unpublished()?;
        fs::rename(
            self.export.root.join("pending"),
            self.export.root.join("index.json"),
        )
        .map_err(|_| IO)?;
        self.export.published = true;
        sync_dir(&self.export.root)?;
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn output() -> PathBuf {
        std::env::temp_dir().join(format!("daydream-export-{}", Uuid::new_v4()))
    }
    #[test]
    fn parallel_parts_are_ordered_and_early_errors_release_workers() {
        let ids = (0..71).map(|i| i.to_string()).collect::<Vec<_>>();
        let mut next = 0;
        ordered_read(
            &ids,
            |id| Ok(id.as_bytes().to_vec()),
            |data| {
                assert_eq!(data, ids[next].as_bytes());
                next += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(next, ids.len());
        let mut accepted = 0;
        let read = ordered_read(
            &ids,
            |id| {
                if id == "8" {
                    return Err(INTEGRITY);
                }
                Ok(vec![1])
            },
            |_| {
                accepted += 1;
                Ok(())
            },
        );
        assert_eq!(read, Err(INTEGRITY));
        assert_eq!(accepted, 8);
        let stopped = ordered_read(&ids, |_| Ok(vec![1]), |_| Err(FORBIDDEN));
        assert_eq!(stopped, Err(FORBIDDEN));
    }
    #[test]
    fn medium_parts_use_bounded_ordered_reads_and_small_parts_stay_inline() {
        use std::collections::HashSet;
        let caller = std::thread::current().id();
        for len in [1, 7, 8, 15, 16, 17, 64] {
            let ids: Vec<_> = (0..len).collect();
            let mut seen = HashSet::new();
            let mut output = Vec::new();
            ordered_read(
                &ids,
                |&id| Ok((std::thread::current().id(), id)),
                |(worker, id)| {
                    assert_eq!(std::thread::current().id(), caller);
                    seen.insert(worker);
                    output.push(id);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(output, ids);
            if len < 8 {
                assert_eq!(seen, HashSet::from([caller]));
            } else {
                assert!((2..=4).contains(&seen.len()));
            }
        }
    }
    #[test]
    fn batched_single_block_verification_checks_each_member_and_abort() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let dir = output();
        let instance = Uuid::new_v4();
        let key = random::<32>().unwrap();
        let signer = Ed25519KeyPair::from_seed_unchecked(&random::<32>().unwrap()).unwrap();
        let mut writer = Writer::create(&dir, instance, &key, &|| Ok(()), None).unwrap();
        let object = sample_object(512 * 1024);
        for n in 0u32..70 {
            writer
                .add(&format!("objects/{n:02}"), &n.to_be_bytes())
                .unwrap();
        }
        writer.add("objects/70", &object).unwrap();
        writer.finish(serde_json::json!({}), &signer).unwrap();
        let p = Package::open(&dir, instance, signer.public_key().as_ref(), &key).unwrap();
        assert_eq!(p.small("objects/70", object.len()).unwrap(), object);
        let checks = AtomicUsize::new(0);
        p.verify_all(&|| {
            checks.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .unwrap();
        assert_eq!(checks.load(Ordering::SeqCst), 72);
        assert_eq!(p.small("objects/12", 4).unwrap(), 12u32.to_be_bytes());
        assert_eq!(p.small("objects/12", 3), Err(BAD));
        checks.store(0, Ordering::SeqCst);
        let revoked =
            p.verify_all(&|| require(checks.fetch_add(1, Ordering::SeqCst) < 7, FORBIDDEN));
        assert_eq!(revoked, Err(FORBIDDEN));
        assert!(checks.load(Ordering::SeqCst) < 71);
        let tail = &p.part("objects/70").unwrap().blocks[0];
        let block = p.blocks.join(tail);
        let mut bytes = fs::read(&block).unwrap();
        bytes[0] ^= 1;
        fs::write(&block, bytes).unwrap();
        assert_eq!(p.verify_all(&|| Ok(())), Err(INTEGRITY));
        for id in p.index.blocks.keys() {
            fs::remove_file(p.blocks.join(id)).unwrap();
        }
        fs::remove_file(dir.join("index.json")).unwrap();
        fs::remove_dir(p.blocks).unwrap();
        fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn rejected_before_publish_removes_only_new_export() {
        let dest = output();
        let dir = output();
        let instance = Uuid::new_v4();
        let key = random::<32>().unwrap();
        let signer = Ed25519KeyPair::from_seed_unchecked(&random::<32>().unwrap()).unwrap();
        let mut baseline = Writer::create(&dir, instance, &key, &|| Ok(()), None).unwrap();
        baseline.add("example", b"preserve").unwrap();
        baseline.finish(serde_json::json!({}), &signer).unwrap();
        let reopen = || Package::open(&dir, instance, signer.public_key().as_ref(), &key).unwrap();
        let check = || {
            require(
                !dest.join("pending").exists(),
                "TRANSFER_DISABLED_OR_EXPIRED",
            )
        };
        let mut current = Writer::create(&dest, instance, &key, &check, Some(reopen())).unwrap();
        current.add("example", b"preserve").unwrap();
        current.add("more", b"new").unwrap();
        assert!(current.reused > 0);
        assert_eq!(
            current.finish(serde_json::json!({}), &signer).unwrap_err(),
            "TRANSFER_DISABLED_OR_EXPIRED"
        );
        assert!(!dest.exists());
        assert_eq!(reopen().small("example", 64).unwrap(), b"preserve");
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn cancellation_never_reclaims_published_or_foreign_content() {
        let dest = output();
        let mut pending = ExportGuard::create(&dest).unwrap();
        let id = digest(b"own");
        pending.save(&id, b"own").unwrap();
        save(&dest.join("index.json"), b"external").unwrap();
        assert!(pending.unpublished().is_err());
        drop(pending);
        assert_eq!(fs::read(dest.join("index.json")).unwrap(), b"external");
        assert_eq!(fs::read(dest.join("blocks").join(id)).unwrap(), b"own");
        fs::remove_dir_all(dest).unwrap();
    }
    #[test]
    fn cancellation_leaves_foreign_and_replaced_files_intact() {
        let dest = output();
        let mut pending = ExportGuard::create(&dest).unwrap();
        let n = digest(b"created");
        let p = pending.path(&n);
        pending.save(&n, b"created").unwrap();
        let renamed = dest.join("foreign");
        fs::rename(&p, &renamed).unwrap();
        save(&p, b"other").unwrap();
        drop(pending);
        assert_eq!(fs::read(p).unwrap(), b"other");
        assert_eq!(fs::read(renamed).unwrap(), b"created");
        fs::remove_dir_all(dest).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn cancellation_rejects_redirected_parent() {
        let dest = output();
        let mut pending = ExportGuard::create(&dest).unwrap();
        let id = digest(b"original");
        pending.save(&id, b"original").unwrap();
        let saved = dest.join("unchanged");
        fs::rename(&pending.blocks, &saved).unwrap();
        std::os::unix::fs::symlink(&saved, &pending.blocks).unwrap();
        drop(pending);
        assert_eq!(fs::read(saved.join(id)).unwrap(), b"original");
        fs::remove_dir_all(dest).unwrap();
    }

    fn sample_object(len: usize) -> Vec<u8> {
        // Reproducible synthetic file bytes, never used as a key or nonce.
        let mut state = 0xd312_0fb4_d4e1_629a_u64;
        (0..len.div_ceil(8))
            .flat_map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()
            })
            .take(len)
            .collect()
    }
    #[test]
    fn stored_object_frames_still_require_authenticated_content() {
        let source = sample_object(512 * 1024);
        assert!(unlikely_to_shrink(&source));
        assert!(!unlikely_to_shrink(&source[..128 * 1024 - 1]));
        let encoded = encode_block(&source, Source::Object).unwrap();
        assert_eq!(encoded[0], 0);
        assert_eq!(decode_block(&encoded).unwrap(), source);
        let cipher = Cipher::new(Uuid::new_v4(), &random::<32>().unwrap()).unwrap();
        let mut encrypted = cipher.encrypt(&source, Source::Object).unwrap();
        assert_eq!(cipher.decrypt(encrypted.clone()).unwrap(), source);
        encrypted[1024] ^= 1;
        assert!(cipher.decrypt(encrypted).is_err());
    }
    #[test]
    fn compressible_objects_keep_the_general_encoder() {
        let mut mixed = sample_object(512 * 1024);
        mixed[31_000..89_000].fill(0);
        let mut repeated = sample_object(512 * 1024);
        repeated.copy_within(1832..16023, 16391);
        let skewed = sample_object(512 * 1024)
            .into_iter()
            .map(|b| b & 127)
            .collect();
        for data in [vec![42; 512 * 1024], mixed, repeated, skewed] {
            assert!(!unlikely_to_shrink(&data));
            let encoded = encode_block(&data, Source::Object).unwrap();
            assert_eq!(encoded[0], 1);
            assert_eq!(encode_block(&data, Source::General).unwrap(), encoded);
            assert_eq!(decode_block(&encoded).unwrap(), data);
        }
    }

    #[test]
    fn compressed_frame_validation() {
        let mut encoded = encode_block(&vec![1; BLOCK], Source::General).unwrap();
        assert_eq!(encoded[0], 1);
        assert_eq!(decode_block(&encoded).unwrap().len(), BLOCK);
        let n = encoded.len();
        encoded.push(0);
        assert!(decode_block(&encoded).is_err());
        encoded.truncate(n);
        encoded[1..5].copy_from_slice(&((BLOCK - 1) as u32).to_be_bytes());
        assert!(decode_block(&encoded).is_err());
        encoded[1..5].copy_from_slice(&(u32::MAX).to_be_bytes());
        assert!(decode_block(&encoded).is_err());
        assert!(decode_block(&[0, 0, 0, 0, 2, 1]).is_err());
        assert_eq!(
            decode_block(&encode_block(b"ok", Source::General).unwrap()).unwrap(),
            b"ok"
        );
    }
    #[test]
    fn authenticate_before_decompression() {
        let key = random::<32>().unwrap();
        let instance = Uuid::new_v4();
        let cipher = Cipher::new(instance, &key).unwrap();
        let msg = vec![7; BLOCK];
        let mut block = cipher.encrypt(&msg, Source::General).unwrap();
        assert_eq!(cipher.decrypt(block.clone()).unwrap(), msg);
        assert!(
            Cipher::new(Uuid::new_v4(), &key)
                .unwrap()
                .decrypt(block.clone())
                .is_err()
        );
        assert!(
            Cipher::new(instance, &random::<32>().unwrap())
                .unwrap()
                .decrypt(block.clone())
                .is_err()
        );
        block[0] ^= 1;
        assert!(cipher.decrypt(block).is_err());
    }
    #[test]
    fn traversal_and_unsafe_asset_names() {
        for name in [
            "/etc", "../x", "a/../b", "a/./b", "x:y", "a\\b", "a//b", "a/b ", "a/b.",
        ] {
            assert!(!good_name(name));
        }
        assert!(good_name("assets/legal/旅者协议.md"));
    }
}
