//! RFC 9162 section 2.1 Merkle tree hash, inclusion proofs and consistency proofs.
//!
//! Leaves and interior nodes are hashed apart (0x00 and 0x01 prefixes), so a node
//! can never be passed off as a leaf. The same construction is used by Certificate
//! Transparency, Sigstore Rekor and the KYA-OS audit assurance profile.

use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

pub fn leaf_hash(data: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(data);
    h.finalize().into()
}

pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Largest power of two strictly smaller than `n` (n >= 2).
fn split(n: usize) -> usize {
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// Merkle tree hash over already leaf-hashed entries.
// ponytail: recomputes subtrees on every call, O(n) per root and O(n log n) per
// proof; cache interior nodes if logs grow past ~10^6 entries per agent.
pub fn root_of(hashes: &[Hash]) -> Hash {
    match hashes.len() {
        0 => Sha256::digest(b"").into(),
        1 => hashes[0],
        n => {
            let k = split(n);
            node_hash(&root_of(&hashes[..k]), &root_of(&hashes[k..]))
        }
    }
}

/// Append a leaf hash to a compact range: the roots of the perfect subtrees of a
/// tree of `size` leaves, largest first (`size.count_ones()` hashes). O(log n),
/// so a long log can be checkpointed on every write without rehashing it.
pub fn frontier_push(frontier: &mut Vec<Hash>, size: u64, leaf: Hash) {
    frontier.push(leaf);
    let mut s = size;
    while s & 1 == 1 {
        let right = frontier.pop().expect("frontier shorter than size");
        let left = frontier.pop().expect("frontier shorter than size");
        frontier.push(node_hash(&left, &right));
        s >>= 1;
    }
}

/// RFC 9162 root of the tree whose compact range is `frontier`.
pub fn frontier_root(frontier: &[Hash]) -> Hash {
    match frontier.split_last() {
        None => Sha256::digest(b"").into(),
        Some((last, rest)) => rest.iter().rev().fold(*last, |acc, h| node_hash(h, &acc)),
    }
}

pub fn leaf_hashes(leaves: &[Vec<u8>]) -> Vec<Hash> {
    leaves.iter().map(|l| leaf_hash(l)).collect()
}

fn path(m: usize, d: &[Hash]) -> Vec<Hash> {
    let n = d.len();
    if n <= 1 {
        return Vec::new();
    }
    let k = split(n);
    let (mut p, sibling) = if m < k {
        (path(m, &d[..k]), root_of(&d[k..]))
    } else {
        (path(m - k, &d[k..]), root_of(&d[..k]))
    };
    p.push(sibling);
    p
}

/// Audit path for leaf `index` (RFC 9162 2.1.3.1).
pub fn inclusion_proof(hashes: &[Hash], index: usize) -> Option<Vec<Hash>> {
    (index < hashes.len()).then(|| path(index, hashes))
}

/// RFC 9162 2.1.3.2.
pub fn verify_inclusion(leaf: &Hash, index: u64, size: u64, proof: &[Hash], root: &Hash) -> bool {
    if index >= size {
        return false;
    }
    let (mut fnode, mut snode, mut r) = (index, size - 1, *leaf);
    for p in proof {
        if snode == 0 {
            return false;
        }
        if fnode & 1 == 1 || fnode == snode {
            r = node_hash(p, &r);
            while fnode & 1 == 0 && fnode != 0 {
                fnode >>= 1;
                snode >>= 1;
            }
        } else {
            r = node_hash(&r, p);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    snode == 0 && r == *root
}

fn subproof(m: usize, d: &[Hash], complete: bool) -> Vec<Hash> {
    let n = d.len();
    if m == n {
        return if complete {
            Vec::new()
        } else {
            vec![root_of(d)]
        };
    }
    let k = split(n);
    let (mut p, sibling) = if m <= k {
        (subproof(m, &d[..k], complete), root_of(&d[k..]))
    } else {
        (subproof(m - k, &d[k..], false), root_of(&d[..k]))
    };
    p.push(sibling);
    p
}

/// Proof that the first `old_size` leaves are a prefix of `hashes` (RFC 9162 2.1.4.1).
pub fn consistency_proof(hashes: &[Hash], old_size: usize) -> Option<Vec<Hash>> {
    (old_size >= 1 && old_size <= hashes.len()).then(|| subproof(old_size, hashes, true))
}

/// RFC 9162 2.1.4.2.
pub fn verify_consistency(
    old_size: u64,
    new_size: u64,
    old_root: &Hash,
    new_root: &Hash,
    proof: &[Hash],
) -> bool {
    if old_size == 0 || old_size > new_size {
        return false;
    }
    if old_size == new_size {
        return proof.is_empty() && old_root == new_root;
    }
    let mut chain: Vec<Hash> = Vec::with_capacity(proof.len() + 1);
    if old_size.is_power_of_two() {
        chain.push(*old_root);
    }
    chain.extend_from_slice(proof);
    let Some((first, rest)) = chain.split_first() else {
        return false;
    };
    let (mut fnode, mut snode) = (old_size - 1, new_size - 1);
    while fnode & 1 == 1 {
        fnode >>= 1;
        snode >>= 1;
    }
    let (mut fr, mut sr) = (*first, *first);
    for c in rest {
        if snode == 0 {
            return false;
        }
        if fnode & 1 == 1 || fnode == snode {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            while fnode & 1 == 0 && fnode != 0 {
                fnode >>= 1;
                snode >>= 1;
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    fr == *old_root && sr == *new_root && snode == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    // Certificate Transparency / Trillian reference leaves and roots for sizes 0..=8.
    const LEAVES: [&str; 8] = [
        "",
        "00",
        "10",
        "2021",
        "3031",
        "40414243",
        "5051525354555657",
        "606162636465666768696a6b6c6d6e6f",
    ];
    const ROOTS: [&str; 9] = [
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
        "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
        "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
        "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
        "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
    ];

    fn vectors() -> Vec<Hash> {
        LEAVES
            .iter()
            .map(|l| leaf_hash(&hex::decode(l).unwrap()))
            .collect()
    }

    #[test]
    fn reference_roots() {
        let h = vectors();
        for (n, want) in ROOTS.iter().enumerate() {
            assert_eq!(hex::encode(root_of(&h[..n])), *want, "size {n}");
        }
    }

    #[test]
    fn every_inclusion_and_consistency_proof_round_trips() {
        let h: Vec<Hash> = (0u32..40).map(|i| leaf_hash(&i.to_be_bytes())).collect();
        for n in 1..=h.len() {
            let root = root_of(&h[..n]);
            for i in 0..n {
                let p = inclusion_proof(&h[..n], i).unwrap();
                assert!(verify_inclusion(&h[i], i as u64, n as u64, &p, &root));
                assert!(!verify_inclusion(
                    &leaf_hash(b"other"),
                    i as u64,
                    n as u64,
                    &p,
                    &root
                ));
            }
            for m in 1..=n {
                let p = consistency_proof(&h[..n], m).unwrap();
                let old = root_of(&h[..m]);
                assert!(
                    verify_consistency(m as u64, n as u64, &old, &root, &p),
                    "{m}->{n}"
                );
                if m < n {
                    // A rewritten last old entry breaks consistency.
                    let mut forged = h[..m].to_vec();
                    forged[m - 1] = leaf_hash(b"forged");
                    assert!(!verify_consistency(
                        m as u64,
                        n as u64,
                        &root_of(&forged),
                        &root,
                        &p
                    ));
                }
            }
        }
    }

    #[test]
    fn frontier_matches_full_root() {
        let h: Vec<Hash> = (0u32..70).map(|i| leaf_hash(&i.to_be_bytes())).collect();
        let mut f = Vec::new();
        assert_eq!(frontier_root(&f), root_of(&[]));
        for (n, leaf) in h.iter().enumerate() {
            frontier_push(&mut f, n as u64, *leaf);
            assert_eq!(f.len() as u32, (n as u64 + 1).count_ones());
            assert_eq!(frontier_root(&f), root_of(&h[..=n]), "size {}", n + 1);
        }
    }

    #[test]
    fn rejects_out_of_range() {
        let h = vectors();
        let root = root_of(&h);
        assert!(inclusion_proof(&h, 8).is_none());
        assert!(consistency_proof(&h, 0).is_none());
        assert!(consistency_proof(&h, 9).is_none());
        assert!(!verify_inclusion(&h[0], 8, 8, &[], &root));
        assert!(!verify_inclusion(&h[0], 0, 8, &[h[1]; 10], &root));
        assert!(!verify_consistency(0, 8, &root, &root, &[]));
        assert!(!verify_consistency(9, 8, &root, &root, &[]));
        assert!(!verify_consistency(8, 8, &root, &root, &[root]));
        assert!(!verify_consistency(3, 8, &root, &root, &[]));
        assert!(!verify_consistency(3, 8, &root, &root, &[root; 12]));
    }
}
