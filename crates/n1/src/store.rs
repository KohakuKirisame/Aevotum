use crate::{
    R,
    state::{self, Block, View},
};
use aevotum_sdk::{
    client::n1::{self, Hash, Query},
    core::Digest,
    policy::{Registry, execution::ExecutionState},
};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

pub const MAX_SNAPSHOT: usize = 32 * 1024 * 1024;
pub const MAX_HEIGHT: u64 = 65_536;
const PREFIX: &[u8; 8] = b"AEVN1S01";
const HEADER: usize = 8 + 48 + 8 + 32;
const REPLAY_STRIDE: u64 = 64;
pub fn bounded(path: &Path, limit: usize) -> R<Vec<u8>> {
    let f = File::open(path)?;
    if !f.metadata()?.is_file() || f.metadata()?.len() > limit as u64 {
        return Err("FILE_LIMIT".into());
    }
    let mut bytes = Vec::new();
    f.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err("FILE_LIMIT".into());
    }
    Ok(bytes)
}
fn atomic(path: &Path, data: &[u8]) -> R<()> {
    let dir = path.parent().ok_or("INVALID_STORE")?;
    let mut f = NamedTempFile::new_in(dir)?;
    f.write_all(data)?;
    f.as_file().sync_all()?;
    f.persist(path)?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}
struct Pending {
    height: u64,
    txs: Block,
    state: ExecutionState,
    view: View,
}
pub struct Store {
    dir: PathBuf,
    pub genesis: ExecutionState,
    pub id: Digest,
    pub state: ExecutionState,
    registry: Registry,
    history: Vec<Block>,
    checkpoints: BTreeMap<u64, ExecutionState>,
    size: usize,
    pub root: Hash,
    last: Option<View>,
    pending: Option<Pending>,
}
impl Store {
    pub fn open(dir: &Path, genesis: ExecutionState, id: Digest) -> R<Self> {
        fs::create_dir_all(dir)?;
        let mut s = Self::empty(dir, genesis, id)?;
        match bounded(&s.file(), MAX_SNAPSHOT) {
            Ok(raw) => {
                s = s.replay(&raw, None)?;
            }
            Err(e)
                if e.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) => {}
            Err(e) => return Err(e),
        }
        Ok(s)
    }
    fn empty(dir: &Path, g: ExecutionState, id: Digest) -> R<Self> {
        let root = n1::hash(
            b"genesis",
            &[id.as_bytes(), g.summary()?.execution_digest.as_bytes()],
        );
        Ok(Self {
            dir: dir.into(),
            genesis: g.clone(),
            state: g,
            id,
            registry: Registry::n0_v1()?,
            history: vec![],
            checkpoints: BTreeMap::new(),
            size: HEADER,
            root,
            last: None,
            pending: None,
        })
    }
    fn file(&self) -> PathBuf {
        self.dir.join("committed.n1snapshot")
    }
    pub fn height(&self) -> u64 {
        self.state.ledger().height()
    }
    fn proposed_size(&self, txs: &Block) -> usize {
        self.size + 4 + txs.iter().map(|t| 4 + t.len()).sum::<usize>()
    }
    pub fn check(&self, tx: Vec<u8>) -> R<String> {
        let (intent, w) = state::split_tx(&tx)?;
        let next = self
            .state
            .execute(
                aevotum_sdk::policy::execution::Command::AdvanceHeight((self.height() + 1).into()),
                &self.registry,
            )?
            .next;
        let s = next.execute(
            aevotum_sdk::policy::execution::Command::Submit(
                aevotum_sdk::policy::execution::Submission::capture(intent, w),
            ),
            &self.registry,
        )?;
        Ok(state::code(&s.receipt.outcome).into())
    }
    pub fn finalize(&mut self, h: u64, txs: Block) -> R<(Hash, Vec<String>)> {
        if self.pending.is_some() || h > MAX_HEIGHT || self.proposed_size(&txs) > MAX_SNAPSHOT {
            return Err("STORE_LIMIT_OR_PENDING".into());
        }
        let (state, v) = state::apply(&self.state, h, &txs, &self.registry)?;
        let result = (v.root, v.codes.clone());
        self.pending = Some(Pending {
            height: h,
            txs,
            state,
            view: v,
        });
        Ok(result)
    }
    pub fn commit(&mut self) -> R<()> {
        let p = self.pending.as_ref().ok_or("NO_FINALIZED_BLOCK")?;
        let size = self.proposed_size(&p.txs);
        let buf = encode(
            self.id,
            p.height,
            p.view.root,
            self.history.iter().chain(std::iter::once(&p.txs)),
            size,
        );
        atomic(&self.file(), &buf)?;
        let p = self.pending.take().ok_or("NO_FINALIZED_BLOCK")?;
        self.size = size;
        self.history.push(p.txs);
        self.root = p.view.root;
        self.last = Some(p.view);
        self.state = p.state;
        self.index_state();
        Ok(())
    }
    // Shorten proof queries for older heights without trusting imported state.
    // These indexes are rebuilt from checked transitions during restart or state sync.
    fn index_state(&mut self) {
        if self.height().is_multiple_of(REPLAY_STRIDE) {
            self.checkpoints.insert(self.height(), self.state.clone());
        }
    }
    pub fn snapshot(&self) -> Vec<u8> {
        encode(
            self.id,
            self.height(),
            self.root,
            self.history.iter(),
            self.size,
        )
    }
    fn replay(&self, raw: &[u8], expected: Option<(u64, Hash)>) -> R<Self> {
        if raw.len() > MAX_SNAPSHOT
            || raw.len() < HEADER
            || &raw[..8] != PREFIX
            || &raw[8..56] != self.id.as_bytes()
        {
            return Err("SNAPSHOT_FORMAT_OR_GENESIS".into());
        }
        let h = u64::from_be_bytes(raw[56..64].try_into()?);
        let root: Hash = raw[64..96].try_into()?;
        if h > MAX_HEIGHT || expected.is_some_and(|e| e != (h, root)) {
            return Err("SNAPSHOT_CHECKPOINT".into());
        }
        let mut input = &raw[HEADER..];
        let mut blocks = Vec::new();
        // Validate every length and the complete envelope before executing any signature.
        for _ in 0..h {
            let n = number(&mut input)?;
            if n > state::MAX_TXS {
                return Err("SNAPSHOT_BLOCK".into());
            }
            let mut b = Vec::with_capacity(n);
            for _ in 0..n {
                let len = number(&mut input)?;
                if len > state::MAX_TX {
                    return Err("SNAPSHOT_TX".into());
                }
                let (tx, rest) = input.split_at_checked(len).ok_or("TRUNCATED")?;
                input = rest;
                b.push(tx.to_vec());
            }
            state::check_block(&b)?;
            blocks.push(b);
        }
        if !input.is_empty() {
            return Err("SNAPSHOT_TRAILING".into());
        }
        let mut restored = Self::empty(&self.dir, self.genesis.clone(), self.id)?;
        for (i, txs) in blocks.iter().enumerate() {
            let (s, v) = state::apply(&restored.state, i as u64 + 1, txs, &restored.registry)?;
            restored.root = v.root;
            restored.last = Some(v);
            restored.state = s;
            restored.index_state();
        }
        if restored.root != root {
            return Err("SNAPSHOT_ROOT".into());
        }
        restored.history = blocks;
        restored.size = raw.len();
        Ok(restored)
    }
    pub fn restore(&mut self, raw: &[u8], h: u64, root: Hash) -> R<()> {
        if self.height() != 0 || self.pending.is_some() || h == 0 {
            return Err("RESTORE_REQUIRES_FRESH_STORE".into());
        }
        let restored = self.replay(raw, Some((h, root)))?;
        atomic(&self.file(), raw)?;
        *self = restored;
        Ok(())
    }
    pub fn query(&self, h: u64, q: &Query) -> R<Vec<u8>> {
        if h == 0 || h > self.height() {
            return Err("HEIGHT_UNAVAILABLE".into());
        }
        if let Some(v) = &self.last
            && v.height == h
        {
            return v.proof(q);
        }
        let (start, mut state) = self
            .checkpoints
            .range(..h)
            .next_back()
            .map(|(i, s)| (*i, s.clone()))
            .unwrap_or((0, self.genesis.clone()));
        for (i, txs) in self
            .history
            .iter()
            .enumerate()
            .take(h as usize)
            .skip(start as usize)
        {
            let height = i as u64 + 1;
            let (next, view) = state::apply(&state, height, txs, &self.registry)?;
            if height == h {
                return view.proof(q);
            }
            state = next;
        }
        Err("HEIGHT_UNAVAILABLE".into())
    }
}
fn number(input: &mut &[u8]) -> R<usize> {
    let (b, rest) = input.split_at_checked(4).ok_or("TRUNCATED")?;
    *input = rest;
    Ok(u32::from_be_bytes(b.try_into()?) as usize)
}
fn encode<'a>(
    id: Digest,
    height: u64,
    root: Hash,
    history: impl Iterator<Item = &'a Block>,
    size: usize,
) -> Vec<u8> {
    let mut b = Vec::with_capacity(size);
    b.extend(PREFIX);
    b.extend(id.as_bytes());
    b.extend(height.to_be_bytes());
    b.extend(root);
    for txs in history {
        b.extend((txs.len() as u32).to_be_bytes());
        for t in txs {
            b.extend((t.len() as u32).to_be_bytes());
            b.extend(t);
        }
    }
    b
}
