//! Native N1 application worker and bounded offline application-proof entry point.
mod state;
mod store;
#[cfg(test)]
mod tests;
mod tree;

use aevotum_sdk::{
    client::n1::{self, Hash, Query},
    core::{Digest, MAX_INTENT_BYTES, MAX_OPERATION_BYTES, decode_lower_hex},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, Read, Write},
    path::Path,
};
type R<T> = Result<T, Box<dyn std::error::Error>>;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Info,
    Check {
        tx: String,
    },
    Finalize {
        height: u64,
        txs: Vec<String>,
    },
    Commit,
    Query {
        height: u64,
        key: String,
    },
    Snapshot,
    Restore {
        height: u64,
        root: String,
        data: String,
    },
}
fn unhex(s: &str, limit: usize) -> R<Vec<u8>> {
    if s.len() > limit * 2 || !s.is_ascii() {
        return Err("HEX_LIMIT".into());
    }
    Ok(hex::decode(s)?)
}
fn handle(s: &mut store::Store, r: Request) -> R<Value> {
    Ok(match r {
        Request::Info => {
            json!({"height":s.height(),"root":hex::encode(s.root),"genesis":s.id.to_string(),"chain":hex::encode(s.genesis.ledger().chain().chain_id)})
        }
        Request::Check { tx } => json!({"code":s.check(unhex(&tx,state::MAX_TX)?)?}),
        Request::Finalize { height, txs } => {
            if txs.len() > state::MAX_TXS
                || txs.iter().map(String::len).sum::<usize>() > state::MAX_BLOCK * 2
            {
                return Err("BLOCK_BUDGET".into());
            }
            let (h, c) = s.finalize(
                height,
                txs.iter()
                    .map(|t| unhex(t, state::MAX_TX))
                    .collect::<R<_>>()?,
            )?;
            json!({"root":hex::encode(h),"codes":c})
        }
        Request::Commit => {
            s.commit()?;
            json!({})
        }
        Request::Query { height, key } => {
            json!({"data":hex::encode(s.query(height,&Query::parse(&key)?)?)})
        }
        Request::Snapshot => {
            json!({"data":hex::encode(s.snapshot()),"height":s.height(),"root":hex::encode(s.root)})
        }
        Request::Restore { height, root, data } => {
            let root = decode_lower_hex(&root).ok_or("BAD_ROOT")?;
            s.restore(&unhex(&data, store::MAX_SNAPSHOT)?, height, root)?;
            json!({})
        }
    })
}
fn bootstrap(dir: &Path) -> R<(aevotum_policy::execution::ExecutionState, Digest)> {
    state::genesis(
        &store::bounded(&dir.join("bootstrap.cbor"), MAX_INTENT_BYTES)?,
        &store::bounded(&dir.join("genesis-witnesses.cbor"), MAX_OPERATION_BYTES)?,
    )
}
fn worker(home: &Path, source: &Path, anchor: &str) -> R<()> {
    let (g, id) = bootstrap(source)?;
    if id.to_string() != anchor {
        return Err("WRONG_GENESIS".into());
    }
    let mut store = store::Store::open(home, g, id)?;
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut line = Vec::new();
    let max = (store::MAX_SNAPSHOT * 2 + 1024) as u64;
    loop {
        line.clear();
        if (&mut input).take(max + 1).read_until(b'\n', &mut line)? == 0 {
            break;
        }
        if line.len() as u64 > max || line.last() != Some(&b'\n') {
            return Err("FRAME_LIMIT".into());
        }
        let result = serde_json::from_slice::<Request>(&line)
            .map_err(Into::into)
            .and_then(|r| handle(&mut store, r));
        let answer = match result {
            Ok(data) => json!({"ok":data}),
            Err(e) => json!({"error":e.to_string()}),
        };
        serde_json::to_writer(&mut output, &answer)?;
        output.write_all(b"\n")?;
        output.flush()?;
    }
    Ok(())
}
fn display_account(bytes: &[u8]) -> R<Value> {
    let a = n1::account::Account::decode(bytes)?;
    let pending=a.pending.as_ref().map(|p|json!({"begin":p.begin.to_string(),"old_epoch":p.old_epoch.to_string(),"sequence":p.sequence.to_string(),"target":p.target.to_string(),"next_payment":p.next_payment.to_string(),"next_recovery":p.next_recovery.to_string(),"start":p.start.to_string(),"ready":p.ready.to_string(),"fee":p.fee.to_string()}));
    Ok(
        json!({"subject":a.subject.to_string(),"epoch":a.epoch.to_string(),"payment_nonce":a.payment_nonce.to_string(),"recovery_sequence":a.recovery_sequence.to_string(),"status":if pending.is_some(){2}else{1},"payment_policy":a.payment_policy.to_string(),"recovery_commitment":a.recovery_commitment.to_string(),"balance":a.balance.to_string(),"reserved_fee":a.reserved_fee.to_string(),"last_authority_event":a.last_authority_event.to_string(),"pending":pending}),
    )
}
fn verify(header: u64, root: Hash, h: u64, q: Query, path: &Path) -> R<()> {
    let raw = store::bounded(path, n1::MAX_PROOF)?;
    let v = n1::verify(header, &root, h, &q, &raw)?;
    let decoded = match (&q, v) {
        (_, None) => Value::Null,
        (Query::Receipt(index), Some(b)) => {
            let r = n1::Receipt::decode(b)?;
            if r.index != *index {
                return Err("RECEIPT_INDEX".into());
            }
            json!({"index":index,"transaction":hex::encode(r.transaction),"intent":hex::encode(r.intent),"witnesses":hex::encode(r.witnesses),"before":hex::encode(r.before),"after":hex::encode(r.after),"code":r.code,"event":hex::encode(r.event)})
        }
        (Query::Meta, Some(b)) => {
            let m = n1::account::Meta::decode(b)?;
            if m.height != h {
                return Err("META_HEIGHT".into());
            }
            json!({"chain":hex::encode(m.chain.chain_id),"genesis":m.chain.genesis_digest.to_string(),"height":m.height.to_string(),"fee_pool":m.fee_pool.to_string()})
        }
        (_, Some(b)) => display_account(b)?,
    };
    println!(
        "{}",
        json!({"profile":"n1-application-proof-v1","app_state_height":h.to_string(),"root_header_height":header.to_string(),"app_hash":hex::encode(root),"present":v.is_some(),"value":decoded})
    );
    Ok(())
}
fn run() -> R<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd,d] if cmd=="genesis"=>{let (g,id)=bootstrap(Path::new(d))?;let chain=&g.ledger().chain().chain_id;println!("{}",json!({"genesis":id.to_string(),"app_hash":hex::encode(n1::hash(b"genesis",&[id.as_bytes(),g.summary()?.execution_digest.as_bytes()])),"chain":hex::encode(chain),"chain_id":format!("aevotum-n1-{}",hex::encode(&chain[..16]))}));Ok(())}
        [cmd,home,src,anchor] if cmd=="worker"=>worker(Path::new(home),Path::new(src),anchor),
        [cmd,header,root,h,q,p] if cmd=="verify"=>verify(header.parse()?,decode_lower_hex(root).ok_or("BAD_ROOT")?,h.parse()?,Query::parse(q)?,Path::new(p)),
        [cmd,p] if cmd=="tx-id"=>{let bytes=store::bounded(Path::new(p),state::MAX_TX)?;state::split_tx(&bytes)?;println!("{}",hex::encode(n1::hash(b"tx",&[&bytes])));Ok(())}
        _=>Err("usage: aevotum-n1 genesis DIR | worker STORE INPUTS GENESIS | verify HEADER_HEIGHT APPHASH STATE_HEIGHT QUERY PROOF_FILE | tx-id TRANSACTION".into())
    }
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(2);
    }
}
