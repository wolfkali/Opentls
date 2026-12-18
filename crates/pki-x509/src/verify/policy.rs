//! Certificate policy evaluation (RFC 5280 §6.1.2 (a), (d), (e), (f),
//! (h)–(j), §6.1.3 (d)–(f), §6.1.4 (a)–(b), (h)–(j), §6.1.5):
//! `valid_policy_tree`, mappings (`policyMappings`), `policyConstraints`,
//! `inhibitAnyPolicy`, user policies.
//!
//! ## Contract (OpenSSL 4.0, `crypto/x509/pcy_*.c`, documented port)
//!
//! The verdict (`X509_V_ERR_NO_EXPLICIT_POLICY`,
//! `X509_V_ERR_INVALID_POLICY_EXTENSION`) and the authority and user policy
//! sets (printed by `openssl verify` on failure) match OpenSSL 4.0,
//! including node order, which depends on the sorts done by lookups in
//! OpenSSL stacks (`sk_find` sorts before searching). A malformed policy
//! extension, a duplicate policy, `anyPolicy` in a mapping or a negative
//! constraint make the chain invalid.
//!
//! ## Guarantees
//!
//! - Bounded size: at most [`NODES_MAX`] nodes (protection against
//!   exponential tree growth, CVE-2023-0464); beyond that, internal error
//!   (`X509_V_ERR_OUT_OF_MEM`, like OpenSSL).
//! - Zero panics: index arena, no unbounded access.

use core::cmp::Ordering;

use formats_store::der::Reader;

use crate::X509;
use crate::extension::{
    PolicyConstraints, PolicyInformation, inhibit_any_policy, oids, policy_mappings,
};
use crate::verify::VerifyFlags;

/// Maximum number of nodes (`OPENSSL_POLICY_TREE_NODES_MAX`).
pub const NODES_MAX: usize = 1000;

/// DER content of the `anyPolicy` OID (2.5.29.32.0).
const ANY_POLICY: [u8; 4] = [0x55, 0x1D, 0x20, 0x00];

/// `POLICY_DATA_FLAG_MAPPED`.
const MAPPED: u8 = 0x1;
/// `POLICY_DATA_FLAG_MAPPED_ANY`.
const MAPPED_ANY: u8 = 0x2;
/// `POLICY_DATA_FLAG_MAP_MASK`.
const MAP_MASK: u8 = 0x3;
/// `POLICY_DATA_FLAG_CRITICAL`.
const CRITICAL: u8 = 0x10;

/// Policy qualifier (OID and DER element of the value).
pub type Qualifier = (Vec<u8>, Vec<u8>);

/// Exposed policy node (`X509_POLICY_NODE`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyNode {
    /// `valid_policy` (DER content of the OID).
    pub policy: Vec<u8>,
    /// Originating `certificatePolicies` extension is critical.
    pub critical: bool,
    /// Qualifiers (`None`: absent).
    pub qualifiers: Option<Vec<Qualifier>>,
}

/// Resulting tree: authority and user policy sets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyTree {
    /// `X509_policy_tree_get0_policies`.
    pub authority: Vec<PolicyNode>,
    /// `X509_policy_tree_get0_user_policies` (`None`: none).
    pub user: Option<Vec<PolicyNode>>,
}

/// Evaluation result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyResult {
    /// Explicit policy required (`X509_STORE_CTX_get_explicit_policy`).
    pub explicit: bool,
    /// Tree (absent if empty or not built).
    pub tree: Option<PolicyTree>,
}

/// Outcome of [`check`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// `X509_PCY_TREE_VALID`.
    Valid(PolicyResult),
    /// `X509_PCY_TREE_FAILURE`: no acceptable policy while an explicit policy
    /// is required (tree never published).
    Failure(PolicyResult),
    /// `X509_PCY_TREE_INVALID`: certificates whose policy extensions are
    /// invalid (by depth).
    Invalid(Vec<bool>),
    /// `X509_PCY_TREE_INTERNAL` (size bound reached).
    Internal,
}

/// `OBJ_cmp`: length, then bytes.
fn obj_cmp(a: &[u8], b: &[u8]) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// `X509_POLICY_DATA`.
#[derive(Clone, Debug)]
struct Data {
    /// `valid_policy`.
    policy: Vec<u8>,
    /// Qualifiers.
    qualifiers: Option<Vec<Qualifier>>,
    /// `expected_policy_set`.
    expected: Vec<Vec<u8>>,
    /// `POLICY_DATA_FLAG_*` flags.
    flags: u8,
}

/// Policy cache of a certificate (`X509_POLICY_CACHE`).
#[derive(Clone, Debug, Default)]
struct Cache {
    /// `anyPolicy` (index into the data arena).
    any: Option<usize>,
    /// Data (indices), in OpenSSL stack order.
    data: Option<Vec<usize>>,
    /// The `data` stack is sorted (`sk_find` sorts it).
    sorted: bool,
    /// `inhibitAnyPolicy`.
    any_skip: Option<u64>,
    /// `requireExplicitPolicy`.
    explicit_skip: Option<u64>,
    /// `inhibitPolicyMapping`.
    map_skip: Option<u64>,
    /// Invalid policy extensions (`EXFLAG_INVALID_POLICY`).
    invalid: bool,
    /// Self-issued certificate (`EXFLAG_SI`).
    self_issued: bool,
}

/// `X509_POLICY_NODE`.
#[derive(Clone, Copy, Debug)]
struct Node {
    /// Data entry.
    data: usize,
    /// Parent.
    parent: Option<usize>,
    /// Number of children.
    nchild: usize,
}

/// `X509_POLICY_LEVEL`.
#[derive(Clone, Debug, Default)]
struct Level {
    /// Index of the certificate in the chain.
    cert: usize,
    /// Nodes (excluding `anyPolicy`), in stack order.
    nodes: Vec<usize>,
    /// `anyPolicy` node.
    any: Option<usize>,
    /// `inhibit_any`.
    inhibit_any: bool,
    /// `inhibit_map`.
    inhibit_map: bool,
}

/// Tree being built.
struct Tree {
    /// Data arena.
    data: Vec<Data>,
    /// Node arena.
    nodes: Vec<Node>,
    /// Nodes created (bound).
    count: usize,
    /// Levels (0: anchor).
    levels: Vec<Level>,
    /// Per-certificate caches of the chain.
    caches: Vec<Cache>,
    /// `auth_policies`.
    auth: Vec<usize>,
    /// `user_policies`.
    user: Option<Vec<usize>>,
    /// `POLICY_FLAG_ANY_POLICY`.
    any_policy_flag: bool,
}

impl Tree {
    /// Adds a data entry to the arena.
    fn add_data(&mut self, d: Data) -> usize {
        self.data.push(d);
        self.data.len() - 1
    }

    /// Policy of a node.
    fn policy_of(&self, node: usize) -> &[u8] {
        self.nodes
            .get(node)
            .and_then(|n| self.data.get(n.data))
            .map_or(&[], |d| d.policy.as_slice())
    }

    /// Flags of a node's data.
    fn flags_of(&self, node: usize) -> u8 {
        self.nodes
            .get(node)
            .and_then(|n| self.data.get(n.data))
            .map_or(0, |d| d.flags)
    }

    /// `ossl_policy_level_add_node`; `None` if the bound is reached.
    fn add_node(
        &mut self,
        level: Option<usize>,
        data: usize,
        parent: Option<usize>,
    ) -> Option<usize> {
        if self.count >= NODES_MAX {
            return None;
        }
        let id = self.nodes.len();
        self.nodes.push(Node {
            data,
            parent,
            nchild: 0,
        });
        if let Some(l) = level {
            let is_any = self.data.get(data).is_some_and(|d| d.policy == ANY_POLICY);
            let lv = self.levels.get_mut(l)?;
            if is_any {
                if lv.any.is_some() {
                    return None;
                }
                lv.any = Some(id);
            } else {
                lv.nodes.push(id);
            }
        }
        self.count += 1;
        if let Some(p) = parent.and_then(|p| self.nodes.get_mut(p)) {
            p.nchild += 1;
        }
        Some(id)
    }

    /// `ossl_policy_node_match`.
    fn node_match(&self, level: usize, node: usize, oid: &[u8]) -> bool {
        let inhibit = self.levels.get(level).is_some_and(|l| l.inhibit_map);
        let Some(d) = self.nodes.get(node).and_then(|n| self.data.get(n.data)) else {
            return false;
        };
        if inhibit || d.flags & MAP_MASK == 0 {
            return d.policy == oid;
        }
        d.expected.iter().any(|e| e == oid)
    }

    /// `ossl_policy_level_find_node`.
    fn find_node(&self, level: usize, parent: usize, oid: &[u8]) -> bool {
        self.levels.get(level).is_some_and(|l| {
            l.nodes.iter().any(|&n| {
                self.nodes
                    .get(n)
                    .is_some_and(|nd| nd.parent == Some(parent))
                    && self.policy_of(n) == oid
            })
        })
    }

    /// `tree_link_matching_nodes`.
    fn link_matching(&mut self, curr: usize, data: usize) -> Option<()> {
        let last = curr - 1;
        let policy = self.data.get(data)?.policy.clone();
        let mut matched = false;
        let last_nodes = self.levels.get(last)?.nodes.clone();
        for node in last_nodes {
            if self.node_match(last, node, &policy) {
                self.add_node(Some(curr), data, Some(node))?;
                matched = true;
            }
        }
        if !matched && let Some(any) = self.levels.get(last)?.any {
            self.add_node(Some(curr), data, Some(any))?;
        }
        Some(())
    }

    /// `tree_add_unmatched`.
    fn add_unmatched(
        &mut self,
        curr: usize,
        cert: usize,
        id: Option<Vec<u8>>,
        node: usize,
    ) -> Option<()> {
        let policy = match id {
            Some(o) => o,
            None => self.policy_of(node).to_vec(),
        };
        let crit = self.flags_of(node) & CRITICAL;
        let any = self.caches.get(cert)?.any?;
        let qualifiers = self.data.get(any)?.qualifiers.clone();
        let d = self.add_data(Data {
            policy,
            qualifiers,
            expected: Vec::new(),
            flags: crit,
        });
        self.add_node(Some(curr), d, Some(node))?;
        Some(())
    }

    /// `tree_link_unmatched`.
    fn link_unmatched(&mut self, curr: usize, cert: usize, node: usize) -> Option<()> {
        let last = curr - 1;
        let inhibit = self.levels.get(last)?.inhibit_map;
        let nd = *self.nodes.get(node)?;
        let d = self.data.get(nd.data)?.clone();
        if inhibit || d.flags & MAPPED == 0 {
            if nd.nchild > 0 {
                return Some(());
            }
            self.add_unmatched(curr, cert, None, node)?;
        } else {
            if nd.nchild == d.expected.len() {
                return Some(());
            }
            for oid in &d.expected {
                if self.find_node(curr, node, oid) {
                    continue;
                }
                self.add_unmatched(curr, cert, Some(oid.clone()), node)?;
            }
        }
        Some(())
    }

    /// `tree_link_any`.
    fn link_any(&mut self, curr: usize, cert: usize) -> Option<()> {
        let last = curr - 1;
        for node in self.levels.get(last)?.nodes.clone() {
            self.link_unmatched(curr, cert, node)?;
        }
        if let Some(last_any) = self.levels.get(last)?.any {
            let any_data = self.caches.get(cert)?.any?;
            self.add_node(Some(curr), any_data, Some(last_any))?;
        }
        Some(())
    }

    /// Removes a node from its level's list and decrements its parent.
    fn drop_node(&mut self, node: usize) {
        if let Some(p) = self.nodes.get(node).and_then(|n| n.parent)
            && let Some(pn) = self.nodes.get_mut(p)
        {
            pn.nchild = pn.nchild.saturating_sub(1);
        }
    }

    /// `tree_prune`: `false` if the tree becomes empty.
    fn prune(&mut self, curr: usize) -> bool {
        if self.levels.get(curr).is_some_and(|l| l.inhibit_map) {
            let nodes = self
                .levels
                .get(curr)
                .map(|l| l.nodes.clone())
                .unwrap_or_default();
            let mut keep = Vec::new();
            for n in nodes {
                if self.flags_of(n) & MAP_MASK != 0 {
                    self.drop_node(n);
                } else {
                    keep.push(n);
                }
            }
            if let Some(l) = self.levels.get_mut(curr) {
                l.nodes = keep;
            }
        }
        let mut lv = curr;
        loop {
            lv -= 1;
            let nodes = self
                .levels
                .get(lv)
                .map(|l| l.nodes.clone())
                .unwrap_or_default();
            let mut keep = Vec::new();
            // Walks from end to start, like OpenSSL: the order of decrements does not
            // affect this level's result.
            for &n in nodes.iter().rev() {
                if self.nodes.get(n).is_some_and(|nd| nd.nchild == 0) {
                    self.drop_node(n);
                } else {
                    keep.push(n);
                }
            }
            keep.reverse();
            let any = self.levels.get(lv).and_then(|l| l.any);
            let drop_any = any.is_some_and(|a| self.nodes.get(a).is_some_and(|nd| nd.nchild == 0));
            if drop_any && let Some(a) = any {
                self.drop_node(a);
            }
            if let Some(l) = self.levels.get_mut(lv) {
                l.nodes = keep;
                if drop_any {
                    l.any = None;
                }
            }
            if lv == 0 {
                return self.levels.first().is_some_and(|l| l.any.is_some());
            }
        }
    }

    /// `tree_add_auth_node`: adds without duplicates; OpenSSL's lookup sorts
    /// the stack first.
    fn add_auth(&self, list: &mut Vec<usize>, node: usize) {
        list.sort_by(|&a, &b| obj_cmp(self.policy_of(a), self.policy_of(b)));
        // The stack comparator is on the OID: a node with the same policy counts
        // as already present.
        let policy = self.policy_of(node);
        if list.iter().any(|&n| self.policy_of(n) == policy) {
            return;
        }
        list.push(node);
    }
}

/// Parsed policy: OID and optional qualifiers.
type ReadPolicy = (Vec<u8>, Option<Vec<Qualifier>>);

/// Lenient parsing of `certificatePolicies`: empty list allowed
/// (`None`: malformed extension).
fn read_policies(value: &[u8]) -> Option<Vec<ReadPolicy>> {
    if value == [0x30, 0x00] {
        return Some(Vec::new());
    }
    let list = PolicyInformation::parse_list(value).ok()?;
    let has_qualifiers = qualifier_presence(value)?;
    Some(
        list.iter()
            .zip(has_qualifiers)
            .map(|(p, present)| {
                let q = present.then(|| {
                    p.qualifiers
                        .iter()
                        .map(|(o, t)| (o.as_bytes().to_vec(), t.raw.to_vec()))
                        .collect()
                });
                (p.policy.as_bytes().to_vec(), q)
            })
            .collect(),
    )
}

/// Presence of the `policyQualifiers` field in each `PolicyInformation`.
fn qualifier_presence(value: &[u8]) -> Option<Vec<bool>> {
    let mut r = Reader::new(value);
    let mut list = r.sequence().ok()?;
    let mut out = Vec::new();
    while !list.is_empty() {
        let mut p = list.sequence().ok()?;
        p.oid().ok()?;
        out.push(!p.is_empty());
    }
    Some(out)
}

/// `policy_cache_new` for a certificate.
fn build_cache(tree: &mut Tree, x: &X509) -> Cache {
    let mut cache = Cache::default();
    let Ok(c) = x.cert() else {
        cache.invalid = true;
        return cache;
    };
    cache.self_issued = crate::display::name_canonical(&c.subject).ok()
        == crate::display::name_canonical(&c.issuer).ok();
    if let Some(e) = c.extension(oids::POLICY_CONSTRAINTS) {
        match PolicyConstraints::parse(e.value) {
            Ok(pc) if pc.require_explicit.is_some() || pc.inhibit_mapping.is_some() => {
                cache.explicit_skip = pc.require_explicit;
                cache.map_skip = pc.inhibit_mapping;
            }
            _ => {
                cache.invalid = true;
                return cache;
            }
        }
    }
    let Some(cp) = c.extension(oids::CERTIFICATE_POLICIES) else {
        return cache;
    };
    let Some(policies) = read_policies(cp.value) else {
        cache.invalid = true;
        return cache;
    };
    if policies.is_empty() {
        return cache;
    }
    let crit = if cp.critical { CRITICAL } else { 0 };
    let mut data: Vec<usize> = Vec::new();
    for (policy, qualifiers) in policies {
        let is_any = policy == ANY_POLICY;
        if is_any {
            if cache.any.is_some() {
                cache.invalid = true;
                return Cache {
                    data: None,
                    ..cache
                };
            }
        } else {
            // `sk_find` sorts the stack before searching.
            data.sort_by(|&a, &b| {
                obj_cmp(
                    tree.data.get(a).map_or(&[][..], |d| &d.policy),
                    tree.data.get(b).map_or(&[][..], |d| &d.policy),
                )
            });
            if data
                .iter()
                .any(|&d| tree.data.get(d).is_some_and(|dd| dd.policy == policy))
            {
                cache.invalid = true;
                return Cache {
                    data: None,
                    ..cache
                };
            }
        }
        let id = tree.add_data(Data {
            policy,
            qualifiers,
            expected: Vec::new(),
            flags: crit,
        });
        if is_any {
            cache.any = Some(id);
        } else {
            data.push(id);
        }
    }
    data.sort_by(|&a, &b| {
        obj_cmp(
            tree.data.get(a).map_or(&[][..], |d| &d.policy),
            tree.data.get(b).map_or(&[][..], |d| &d.policy),
        )
    });
    cache.data = Some(data);
    cache.sorted = true;
    if let Some(e) = c.extension(oids::POLICY_MAPPINGS) {
        let Ok(maps) = policy_mappings(e.value) else {
            cache.invalid = true;
            return cache;
        };
        let maps: Vec<(Vec<u8>, Vec<u8>)> = maps
            .iter()
            .map(|(a, b)| (a.as_bytes().to_vec(), b.as_bytes().to_vec()))
            .collect();
        if maps.is_empty() {
            cache.invalid = true;
            return cache;
        }
        for (issuer_pol, subject_pol) in maps {
            if issuer_pol == ANY_POLICY || subject_pol == ANY_POLICY {
                cache.invalid = true;
                return cache;
            }
            let list = cache.data.get_or_insert_with(Vec::new);
            list.sort_by(|&a, &b| {
                obj_cmp(
                    tree.data.get(a).map_or(&[][..], |d| &d.policy),
                    tree.data.get(b).map_or(&[][..], |d| &d.policy),
                )
            });
            let found = list
                .iter()
                .copied()
                .find(|&d| tree.data.get(d).is_some_and(|dd| dd.policy == issuer_pol));
            let target = match (found, cache.any) {
                (None, None) => continue,
                (None, Some(any)) => {
                    let (aflags, aq) = tree
                        .data
                        .get(any)
                        .map_or((0, None), |d| (d.flags & CRITICAL, d.qualifiers.clone()));
                    let id = tree.add_data(Data {
                        policy: issuer_pol,
                        qualifiers: aq,
                        expected: Vec::new(),
                        flags: aflags | MAPPED_ANY,
                    });
                    if let Some(l) = cache.data.as_mut() {
                        l.push(id);
                    }
                    id
                }
                (Some(d), _) => {
                    if let Some(dd) = tree.data.get_mut(d) {
                        dd.flags |= MAPPED;
                    }
                    d
                }
            };
            if let Some(dd) = tree.data.get_mut(target) {
                dd.expected.push(subject_pol);
            }
        }
    }
    if let Some(e) = c.extension(oids::INHIBIT_ANY_POLICY) {
        match inhibit_any_policy(e.value) {
            Ok(v) => cache.any_skip = Some(v),
            Err(_) => cache.invalid = true,
        }
    }
    cache
}

/// Exposed node.
fn export(tree: &Tree, node: usize) -> Option<PolicyNode> {
    let d = tree.nodes.get(node).and_then(|n| tree.data.get(n.data))?;
    Some(PolicyNode {
        policy: d.policy.clone(),
        critical: d.flags & CRITICAL != 0,
        qualifiers: d.qualifiers.clone(),
    })
}

/// Exposed tree.
fn export_tree(tree: &Tree) -> PolicyTree {
    let authority: Vec<PolicyNode> = tree.auth.iter().filter_map(|&n| export(tree, n)).collect();
    let user = if tree.any_policy_flag {
        Some(authority.clone())
    } else {
        tree.user
            .as_ref()
            .map(|u| u.iter().filter_map(|&n| export(tree, n)).collect())
    };
    PolicyTree { authority, user }
}

/// `X509_policy_check(certs, policy_oids, flags)` on chain `certs` (leaf
/// first, anchor last).
#[must_use]
pub fn check(certs: &[X509], user_policies: &[Vec<u8>], flags: &VerifyFlags) -> Outcome {
    let Some(n) = certs.len().checked_sub(1) else {
        return Outcome::Internal;
    };
    let no_tree = |explicit| PolicyResult {
        explicit,
        tree: None,
    };
    if n == 0 {
        return Outcome::Valid(no_tree(false));
    }
    let mut tree = Tree {
        data: Vec::new(),
        nodes: Vec::new(),
        count: 0,
        levels: Vec::new(),
        caches: Vec::new(),
        auth: Vec::new(),
        user: None,
        any_policy_flag: false,
    };
    // Caches of all certificates except the anchor (index n).
    for x in certs {
        let c = build_cache(&mut tree, x);
        tree.caches.push(c);
    }
    let span = n as u64 + 1;
    let mut explicit_policy: u64 = if flags.explicit_policy { 0 } else { span };
    let mut any_skip: u64 = if flags.inhibit_any { 0 } else { span };
    let mut map_skip: u64 = if flags.inhibit_map { 0 } else { span };
    let mut empty = false;
    let mut i = n;
    while i > 0 && (explicit_policy > 0 || !empty) {
        i -= 1;
        let Some(cache) = tree.caches.get(i) else {
            return Outcome::Internal;
        };
        if cache.invalid {
            let bad = tree
                .caches
                .iter()
                .take(n)
                .map(|c| c.invalid)
                .chain([false])
                .collect();
            return Outcome::Invalid(bad);
        }
        if !empty && cache.data.is_none() {
            empty = true;
        }
        if explicit_policy > 0 {
            if !cache.self_issued {
                explicit_policy -= 1;
            }
            if let Some(s) = cache.explicit_skip
                && s < explicit_policy
            {
                explicit_policy = s;
            }
        }
    }
    let explicit = explicit_policy == 0;
    if empty {
        return if explicit {
            Outcome::Failure(no_tree(true))
        } else {
            Outcome::Valid(no_tree(false))
        };
    }

    // Levels: 0 for the anchor, then from certificate n-1 down to the leaf.
    tree.levels.push(Level::default());
    let any_data = tree.add_data(Data {
        policy: ANY_POLICY.to_vec(),
        qualifiers: None,
        expected: Vec::new(),
        flags: 0,
    });
    if tree.add_node(Some(0), any_data, None).is_none() {
        return Outcome::Internal;
    }
    for i in (0..n).rev() {
        let (has_any, si, c_any, c_map) = match tree.caches.get(i) {
            Some(c) => (c.any.is_some(), c.self_issued, c.any_skip, c.map_skip),
            None => return Outcome::Internal,
        };
        let mut level = Level {
            cert: i,
            inhibit_any: !has_any,
            ..Level::default()
        };
        if any_skip == 0 {
            if !si || i == 0 {
                level.inhibit_any = true;
            }
        } else {
            if !si {
                any_skip -= 1;
            }
            if let Some(s) = c_any
                && s < any_skip
            {
                any_skip = s;
            }
        }
        if map_skip == 0 {
            level.inhibit_map = true;
        } else {
            if !si {
                map_skip -= 1;
            }
            if let Some(s) = c_map
                && s < map_skip
            {
                map_skip = s;
            }
        }
        tree.levels.push(level);
    }

    // `tree_evaluate`.
    for curr in 1..tree.levels.len() {
        let Some(cert) = tree.levels.get(curr).map(|l| l.cert) else {
            return Outcome::Internal;
        };
        let data = tree
            .caches
            .get(cert)
            .and_then(|c| c.data.clone())
            .unwrap_or_default();
        for d in data {
            if tree.link_matching(curr, d).is_none() {
                return Outcome::Internal;
            }
        }
        let inhibit_any = tree.levels.get(curr).is_some_and(|l| l.inhibit_any);
        if !inhibit_any && tree.link_any(curr, cert).is_none() {
            return Outcome::Internal;
        }
        if !tree.prune(curr) {
            return if explicit {
                Outcome::Failure(no_tree(true))
            } else {
                Outcome::Valid(no_tree(false))
            };
        }
    }

    // `tree_calculate_authority_set`.
    let nlevel = tree.levels.len();
    let mut auth = Vec::new();
    let mut extra_nodes = Vec::new();
    let last_any = tree.levels.last().and_then(|l| l.any);
    let to_extra = if let Some(a) = last_any {
        tree.add_auth(&mut auth, a);
        true
    } else {
        false
    };
    let mut curr = 0;
    for _ in 1..nlevel {
        let Some(anyptr) = tree.levels.get(curr).and_then(|l| l.any) else {
            break;
        };
        curr += 1;
        for node in tree
            .levels
            .get(curr)
            .map(|l| l.nodes.clone())
            .unwrap_or_default()
        {
            if tree
                .nodes
                .get(node)
                .is_some_and(|nd| nd.parent == Some(anyptr))
            {
                if to_extra {
                    tree.add_auth(&mut extra_nodes, node);
                } else {
                    tree.add_auth(&mut auth, node);
                }
            }
        }
    }
    // `sk_X509_POLICY_NODE_sort(auth_nodes)`: without `anyPolicy` at the last
    // level, `auth_nodes` is the `auth_policies` stack itself.
    let mut auth_nodes = if to_extra { extra_nodes } else { auth.clone() };
    auth_nodes.sort_by(|&a, &b| obj_cmp(tree.policy_of(a), tree.policy_of(b)));
    tree.auth = if to_extra { auth } else { auth_nodes.clone() };

    // `tree_calculate_user_set`.
    if !user_policies.is_empty() {
        if user_policies.iter().any(|o| *o == ANY_POLICY) {
            tree.any_policy_flag = true;
        } else {
            let any = tree.levels.last().and_then(|l| l.any);
            let mut user = Vec::new();
            for oid in user_policies {
                let found = auth_nodes
                    .iter()
                    .copied()
                    .find(|&n| tree.policy_of(n) == oid.as_slice());
                let node = match found {
                    Some(n) => n,
                    None => {
                        let Some(a) = any else { continue };
                        let crit = tree.flags_of(a) & CRITICAL;
                        let q = tree
                            .nodes
                            .get(a)
                            .and_then(|nd| tree.data.get(nd.data))
                            .and_then(|d| d.qualifiers.clone());
                        let d = tree.add_data(Data {
                            policy: oid.clone(),
                            qualifiers: q,
                            expected: Vec::new(),
                            flags: crit,
                        });
                        let parent = tree.nodes.get(a).and_then(|nd| nd.parent);
                        let Some(n) = tree.add_node(None, d, parent) else {
                            return Outcome::Internal;
                        };
                        n
                    }
                };
                user.push(node);
            }
            tree.user = Some(user);
        }
    }
    let result = PolicyResult {
        explicit,
        tree: Some(export_tree(&tree)),
    };
    if explicit {
        let n_user = result
            .tree
            .as_ref()
            .and_then(|t| t.user.as_ref())
            .map_or(0, Vec::len);
        if n_user == 0 {
            // The tree is only published on success (`*ptree = tree`).
            return Outcome::Failure(no_tree(true));
        }
    }
    Outcome::Valid(result)
}
