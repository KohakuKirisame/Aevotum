use aevotum_sdk::client::n1::{self, DEPTH, Hash};
use std::collections::BTreeMap;

#[derive(Clone, Default)]
pub struct Tree {
    nodes: BTreeMap<(u16, Hash), Hash>,
    values: BTreeMap<Vec<u8>, Vec<u8>>,
}
fn prefix(mut h: Hash, depth: usize) -> Hash {
    if depth < DEPTH {
        let byte = depth / 8;
        h[byte] &= !(0xff >> (depth % 8));
        h[byte + 1..].fill(0);
    }
    h
}
impl Tree {
    pub fn set(&mut self, key: Vec<u8>, value: Vec<u8>) {
        let addr = n1::path(&key);
        let mut cur = n1::leaf(&key, &value);
        self.values.insert(key, value);
        self.nodes.insert((DEPTH as u16, addr), cur);
        for d in (0..DEPTH).rev() {
            let sibling = self.sibling(addr, d);
            cur = if n1::bit(&addr, d) {
                n1::branch(&sibling, &cur)
            } else {
                n1::branch(&cur, &sibling)
            };
            self.nodes.insert((d as u16, prefix(addr, d)), cur);
        }
    }
    fn sibling(&self, addr: Hash, d: usize) -> Hash {
        let mut other = prefix(addr, d + 1);
        other[d / 8] ^= 0x80 >> (d % 8);
        self.nodes
            .get(&((d + 1) as u16, other))
            .copied()
            .unwrap_or_else(|| n1::empty(d + 1))
    }
    pub fn root(&self) -> Hash {
        self.nodes
            .get(&(0, [0; 32]))
            .copied()
            .unwrap_or_else(|| n1::empty(0))
    }
    pub fn proof(&self, key: &[u8], out: &mut Vec<u8>) {
        out.push(key.len() as u8);
        out.extend(key);
        if let Some(value) = self.values.get(key) {
            out.extend((value.len() as u32).to_be_bytes());
            out.extend(value);
        } else {
            out.extend(u32::MAX.to_be_bytes());
        }
        let addr = n1::path(key);
        for d in 0..DEPTH {
            out.extend(self.sibling(addr, d));
        }
    }
}
