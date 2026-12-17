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
fn encode_block(raw: &[u8]) -> Result<Vec<u8>> {
    use flate2::{Compression, write::ZlibEncoder};
    require(!raw.is_empty() && raw.len() <= BLOCK, BAD)?;
    let mut zlib = ZlibEncoder::new(Vec::new(), Compression::fast());
    zlib.write_all(raw).map_err(|_| BAD)?;
    let compressed = zlib.finish().map_err(|_| BAD)?;
    let use_zlib = compressed.len() < raw.len();
    let mut encoded = Vec::with_capacity(5 + compressed.len().min(raw.len()));
    encoded.push(u8::from(use_zlib));
    encoded.extend((raw.len() as u32).to_be_bytes());
    encoded.extend_from_slice(if use_zlib { &compressed } else { raw });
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
    fn encrypt(&self, raw: &[u8]) -> Result<Vec<u8>> {
        require(!raw.is_empty() && raw.len() <= BLOCK, BAD)?;
        let nonce = random::<12>()?;
        let mut v = encode_block(raw)?;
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
        let mut raw = Vec::new();
        for id in &entry.blocks {
            let chunk = self.read(id)?;
            require(raw.len() + chunk.len() <= max, BAD)?;
            raw.extend(chunk);
        }
        require(digest(&raw) == entry.sha256, INTEGRITY)?;
        Ok(raw)
    }
    pub fn verify_all(&self, check: &dyn Fn() -> Result<()>) -> Result<()> {
        for part in self.manifest.files.values() {
            let mut h = Sha256::new();
            let mut remaining = part.size;
            for id in &part.blocks {
                check()?;
                let chunk = self.read(id)?;
                require(chunk.len() as u64 == remaining.min(BLOCK as u64), INTEGRITY)?;
                remaining -= chunk.len() as u64;
                h.update(chunk);
            }
            require(format!("{:x}", h.finalize()) == part.sha256, INTEGRITY)?;
        }
        Ok(())
    }
    pub fn restore_asset(
        &self,
        name: &str,
        root: &Path,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        let relative = name.strip_prefix("assets/").ok_or(BAD)?;
        let path = root.join(relative);
        fs::create_dir_all(path.parent().ok_or(IO)?).map_err(|_| IO)?;
        require(directory(path.parent().ok_or(IO)?)?.starts_with(root), IO)?;
        let mut f = create_file(&path)?;
        let part = self.part(name)?;
        let mut hash = Sha256::new();
        for id in &part.blocks {
            check()?;
            let v = self.read(id)?;
            hash.update(&v);
            f.write_all(&v).map_err(|_| IO)?;
        }
        require(format!("{:x}", hash.finalize()) == part.sha256, INTEGRITY)?;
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
                self.blocks.push(out.block(&self.data)?);
                self.data.clear();
            }
        }
        Ok(())
    }
    pub fn finish(mut self, out: &mut Writer<'_>, name: &str, executable: bool) -> Result<String> {
        if !self.data.is_empty() {
            self.blocks.push(out.block(&self.data)?);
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

pub struct Writer<'a> {
    pub index: Index,
    files: BTreeMap<String, Part>,
    root: PathBuf,
    blocks: PathBuf,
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
        create_dir(root)?;
        let root = directory(root)?;
        let blocks = root.join("blocks");
        create_dir(&blocks)?;
        let mut lookup = BTreeMap::new();
        if let Some(p) = &previous {
            require(p.index.instance == instance, "WRONG_INSTANCE")?;
            for id in p.index.blocks.keys() {
                check()?;
                lookup.insert(digest(&p.read(id)?), id.clone());
            }
        }
        Ok(Self {
            root,
            blocks,
            cipher: Cipher::new(instance, key)?,
            check,
            index: Index::new(instance),
            files: BTreeMap::new(),
            previous,
            lookup,
            reused: 0,
        })
    }
    fn block(&mut self, raw: &[u8]) -> Result<String> {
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
            let v = self.cipher.encrypt(raw)?;
            (digest(&v), v)
        };
        require(self.index.blocks.len() < MAX_BLOCKS, "ARCHIVE_LIMIT")?;
        let path = self.blocks.join(&id);
        save(&path, &sealed)?;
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
            let id = self.block(raw)?;
            self.index.catalog.push(id);
        }
        sync_dir(&self.blocks)?;
        let signature = sign(DOMAIN, &self.index, signer)?;
        let mut summary = self.index.summary();
        summary["reusedBytes"] = json!(self.reused);
        let encoded = bytes(&Signed {
            index: self.index,
            signature,
        })?;
        require(encoded.len() <= LIMIT, "ARCHIVE_LIMIT")?;
        let tmp = self.root.join("pending");
        save(&tmp, &encoded)?;
        (self.check)()?;
        fs::rename(tmp, self.root.join("index.json")).map_err(|_| IO)?;
        sync_dir(&self.root)?;
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compressed_frame_validation() {
        let mut encoded = encode_block(&vec![1; BLOCK]).unwrap();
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
        assert_eq!(decode_block(&encode_block(b"ok").unwrap()).unwrap(), b"ok");
    }
    #[test]
    fn authenticate_before_decompression() {
        let key = random::<32>().unwrap();
        let instance = Uuid::new_v4();
        let cipher = Cipher::new(instance, &key).unwrap();
        let msg = vec![7; BLOCK];
        let mut block = cipher.encrypt(&msg).unwrap();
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
