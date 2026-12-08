use crate::{R, tree::Tree};
use aevotum_sdk::{
    client::n1::{self, Hash, Query, Receipt},
    core::*,
    policy::{
        self, Registry,
        execution::{self, Command, ExecutionState, Outcome, Submission},
    },
};
use std::sync::Arc;

pub const MAX_TX: usize = n1::transaction::MAX_BYTES;
pub const MAX_BLOCK: usize = 2 * 1024 * 1024;
pub const MAX_TXS: usize = 16;
pub type Block = Vec<Vec<u8>>;

pub fn genesis(carrier: &[u8], witnesses: &[u8]) -> R<(ExecutionState, Digest)> {
    let intent = decode_intent(carrier)?;
    let Payload::Create(create) = &intent.intent().payload else {
        return Err("BOOTSTRAP_CREATE_REQUIRED".into());
    };
    let g = GenesisConfig {
        chain_id: intent.intent().context.chain_id,
        bootstrap: (**create).clone(),
    };
    let id = genesis_digest(&g)?;
    if intent.intent().context.genesis_digest != id {
        return Err("WRONG_GENESIS".into());
    }
    let v = policy::verify_genesis(&g, id, &decode_witnesses(witnesses)?, MAX_WITNESSES)?;
    Ok((ExecutionState::from_genesis(&v, &Registry::n0_v1()?)?, id))
}
pub fn split_tx(tx: &[u8]) -> R<(&[u8], &[u8])> {
    n1::transaction::split(tx).map_err(|_| "INVALID_TX_FRAME".into())
}
pub fn check_block(txs: &Block) -> R<()> {
    if txs.len() > MAX_TXS || txs.iter().map(Vec::len).sum::<usize>() > MAX_BLOCK {
        return Err("BLOCK_BUDGET".into());
    }
    for t in txs {
        split_tx(t)?;
    }
    Ok(())
}
fn state_tree(s: &ExecutionState) -> R<Tree> {
    let l = s.ledger();
    let c = l.chain();
    let mut t = Tree::default();
    let mut meta = b"N1M1".to_vec();
    meta.extend(c.chain_id);
    meta.extend(c.genesis_digest.as_bytes());
    meta.extend(c.registry_version.to_be_bytes());
    meta.extend(c.registry_digest.as_bytes());
    meta.extend(l.height().to_be_bytes());
    meta.extend(l.fee_pool().to_be_bytes());
    t.set(Query::Meta.key(), meta);
    for (id, a) in l.accounts() {
        t.set(
            Query::Account(*id.as_bytes()).key(),
            execution::encode_account_projection(id, a)?,
        );
    }
    Ok(t)
}
pub fn code(o: &Outcome) -> &'static str {
    match o {
        Outcome::Accepted { .. } => "OK",
        Outcome::Rejected(e) => e.code(),
        Outcome::BudgetExceeded => "HEIGHT_BUDGET_EXCEEDED",
    }
}
pub struct View {
    pub height: u64,
    pub root: Hash,
    state: Arc<Tree>,
    results: Tree,
    steps: Vec<(Arc<Tree>, Arc<Tree>)>,
    pub codes: Vec<String>,
}
impl View {
    pub fn proof(&self, q: &Query) -> R<Vec<u8>> {
        let mut out = n1::MAGIC.to_vec();
        out.extend(self.height.to_be_bytes());
        out.extend(self.state.root());
        out.extend(self.results.root());
        let k = q.key();
        match q {
            Query::Meta | Query::Account(_) => self.state.proof(&k, &mut out),
            Query::Receipt(_) => self.results.proof(&k, &mut out),
            Query::Before(i, id) | Query::After(i, id) => {
                let (pre, post) = self.steps.get(*i as usize).ok_or("NO_SUCH_OPERATION")?;
                self.results.proof(&k, &mut out);
                let tree = if matches!(q, Query::Before(..)) {
                    pre
                } else {
                    post
                };
                tree.proof(&Query::Account(*id).key(), &mut out);
            }
        }
        Ok(out)
    }
}
pub fn apply(
    current: &ExecutionState,
    height: u64,
    txs: &Block,
    registry: &Registry,
) -> R<(ExecutionState, View)> {
    check_block(txs)?;
    if current.ledger().height().checked_add(1) != Some(height) {
        return Err("HEIGHT_SEQUENCE".into());
    }
    let step = current.execute(Command::AdvanceHeight(height.into()), registry)?;
    if !step.receipt.outcome.accepted() {
        return Err("HEIGHT_REJECTED".into());
    }
    let mut s = step.next;
    let mut tree = Arc::new(state_tree(&s)?);
    let mut results = Tree::default();
    let mut steps = Vec::new();
    let mut codes = Vec::new();
    for (i, tx) in txs.iter().enumerate() {
        let (intent, wits) = split_tx(tx)?;
        let step = s.execute(Command::Submit(Submission::capture(intent, wits)), registry)?;
        let c = code(&step.receipt.outcome);
        let post = if step.receipt.outcome.accepted() {
            Arc::new(state_tree(&step.next)?)
        } else {
            tree.clone()
        };
        let r = Receipt {
            index: i as u32,
            transaction: n1::hash(b"tx", &[tx]),
            intent: n1::hash(b"intent", &[intent]),
            witnesses: n1::hash(b"witnesses", &[wits]),
            before: tree.root(),
            after: post.root(),
            event: *step.receipt.digest.as_bytes(),
            code: c.into(),
        };
        results.set(Query::Receipt(i as u32).key(), r.encode());
        steps.push((tree, post.clone()));
        tree = post;
        s = step.next;
        codes.push(c.to_string());
    }
    // Commits the entire ordered execution prefix, including the budgets consumed by failures.
    results.set(
        vec![b'x'],
        s.summary()?.execution_digest.as_bytes().to_vec(),
    );
    let root = n1::app_hash(height, &tree.root(), &results.root());
    Ok((
        s,
        View {
            height,
            root,
            state: tree,
            results,
            steps,
            codes,
        },
    ))
}
