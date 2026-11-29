//! The multimap behind the engine's `MultiVariable` (`ARGS` & co.), the
//! `TX` variables and the in-memory collection backend. It iterates in the
//! order of libstdc++'s `std::unordered_multimap<std::string, T, MyHash,
//! MyEqual>`.
//!
//! The engine iterates these containers to resolve collections such as
//! `ARGS` or `TX`, so their iteration order is externally visible (it
//! decides the order in which targets are evaluated, which match is reported,
//! and the order of debug/audit log lines). A Rust `HashMap` would change that
//! order, so this type reproduces libstdc++'s `_Hashtable` exactly: a singly
//! linked node list, buckets that point at the node *before* their first
//! element, the prime rehash policy, and the placement rules for equivalent
//! keys (a new element is placed in front of its equivalents, a new bucket at
//! the front of the list).
//!
//! The hash (`my_hash`) sums `tolower(c)` over the key's `char`s and the
//! equality (`my_equal`) compares with `tolower`. Because `char` is signed
//! on some targets (x86_64) and unsigned on others (aarch64 Linux), the
//! hash of non-ASCII keys follows the target's `c_char`, as it does in a
//! C++ program built for that target.
//!
//! Keys that are permutations of each other, or that differ in a digit,
//! have the same or neighbouring sums, so a request can fill a bucket with
//! thousands of keys; looking a key up by walking its bucket, as libstdc++
//! does, then makes every insertion cost the size of the bucket. So the
//! first insertion that walks more than [`LONG_BUCKET`] elements builds an
//! index, which the container keeps up from then on: a hash table with a
//! seeded hash of the lowercased key, which maps each key to the first of
//! its equivalents, and the list's links back, so that the element before
//! a key's is known without a walk. Insertions, lookups and removals then
//! take constant time whatever the keys, and the containers of ordinary
//! requests, whose buckets are short, do not pay for hashing twice nor for
//! keeping links back. The order is decided by the buckets alone.

use std::hash::{BuildHasher, Hasher, RandomState};
use std::os::raw::c_char;
use std::sync::LazyLock;

use hashbrown::HashTable;

/// libstdc++ `std::__detail::__prime_list` (64-bit), extracted from the
/// system libstdc++.
const PRIME_LIST: [u64; 305] = [
    2,
    3,
    5,
    7,
    11,
    13,
    17,
    19,
    23,
    29,
    31,
    37,
    41,
    43,
    47,
    53,
    59,
    61,
    67,
    71,
    73,
    79,
    83,
    89,
    97,
    103,
    109,
    113,
    127,
    137,
    139,
    149,
    157,
    167,
    179,
    193,
    199,
    211,
    227,
    241,
    257,
    277,
    293,
    313,
    337,
    359,
    383,
    409,
    439,
    467,
    503,
    541,
    577,
    619,
    661,
    709,
    761,
    823,
    887,
    953,
    1031,
    1109,
    1193,
    1289,
    1381,
    1493,
    1613,
    1741,
    1879,
    2029,
    2179,
    2357,
    2549,
    2753,
    2971,
    3209,
    3469,
    3739,
    4027,
    4349,
    4703,
    5087,
    5503,
    5953,
    6427,
    6949,
    7517,
    8123,
    8783,
    9497,
    10273,
    11113,
    12011,
    12983,
    14033,
    15173,
    16411,
    17749,
    19183,
    20753,
    22447,
    24281,
    26267,
    28411,
    30727,
    33223,
    35933,
    38873,
    42043,
    45481,
    49201,
    53201,
    57557,
    62233,
    67307,
    72817,
    78779,
    85229,
    92203,
    99733,
    107897,
    116731,
    126271,
    136607,
    147793,
    159871,
    172933,
    187091,
    202409,
    218971,
    236897,
    256279,
    277261,
    299951,
    324503,
    351061,
    379787,
    410857,
    444487,
    480881,
    520241,
    562841,
    608903,
    658753,
    712697,
    771049,
    834181,
    902483,
    976369,
    1056323,
    1142821,
    1236397,
    1337629,
    1447153,
    1565659,
    1693859,
    1832561,
    1982627,
    2144977,
    2320627,
    2510653,
    2716249,
    2938679,
    3179303,
    3439651,
    3721303,
    4026031,
    4355707,
    4712381,
    5098259,
    5515729,
    5967347,
    6456007,
    6984629,
    7556579,
    8175383,
    8844859,
    9569143,
    10352717,
    11200489,
    12117689,
    13109983,
    14183539,
    15345007,
    16601593,
    17961079,
    19431899,
    21023161,
    22744717,
    24607243,
    26622317,
    28802401,
    31160981,
    33712729,
    36473443,
    39460231,
    42691603,
    46187573,
    49969847,
    54061849,
    58488943,
    63278561,
    68460391,
    74066549,
    80131819,
    86693767,
    93793069,
    101473717,
    109783337,
    118773397,
    128499677,
    139022417,
    150406843,
    162723577,
    176048909,
    190465427,
    206062531,
    222936881,
    241193053,
    260944219,
    282312799,
    305431229,
    330442829,
    357502601,
    386778277,
    418451333,
    452718089,
    489790921,
    529899637,
    573292817,
    620239453,
    671030513,
    725980837,
    785430967,
    849749479,
    919334987,
    994618837,
    1076067617,
    1164186217,
    1259520799,
    1362662261,
    1474249943,
    1594975441,
    1725587117,
    1866894511,
    2019773507,
    2185171673,
    2364114217,
    2557710269,
    2767159799,
    2993761039,
    3238918481,
    3504151727,
    3791104843,
    4101556399,
    4294967291,
    6442450933,
    8589934583,
    12884901857,
    17179869143,
    25769803693,
    34359738337,
    51539607367,
    68719476731,
    103079215087,
    137438953447,
    206158430123,
    274877906899,
    412316860387,
    549755813881,
    824633720731,
    1099511627689,
    1649267441579,
    2199023255531,
    3298534883309,
    4398046511093,
    6597069766607,
    8796093022151,
    13194139533241,
    17592186044399,
    26388279066581,
    35184372088777,
    52776558133177,
    70368744177643,
    105553116266399,
    140737488355213,
    211106232532861,
    281474976710597,
    562949953421231,
    1125899906842597,
    2251799813685119,
    4503599627370449,
    9007199254740881,
    18014398509481951,
    36028797018963913,
    72057594037927931,
    144115188075855859,
    288230376151711717,
    576460752303423433,
    1152921504606846883,
    2305843009213693951,
    4611686018427387847,
    9223372036854775783,
    18446744073709551557,
    18446744073709551557,
];

/// When to grow and to how many buckets: libstdc++'s
/// `_Prime_rehash_policy` with `max_load_factor() == 1.0`.
#[derive(Debug, Clone, Copy, Default)]
struct PrimeRehashPolicy {
    next_resize: usize,
}

impl PrimeRehashPolicy {
    const GROWTH_FACTOR: usize = 2;

    fn next_bkt(&mut self, n: usize) -> usize {
        const FAST_BKT: [u8; 14] = [2, 2, 2, 3, 5, 5, 7, 7, 11, 11, 11, 11, 13, 13];
        if n < FAST_BKT.len() {
            if n == 0 {
                return 1;
            }
            self.next_resize = FAST_BKT[n] as usize;
            return FAST_BKT[n] as usize;
        }
        let n_primes = PRIME_LIST.len() - 1;
        let last_prime = n_primes - 1;
        // std::lower_bound(__prime_list + 6, __last_prime, n)
        let slice = &PRIME_LIST[6..last_prime];
        let idx = 6 + slice.partition_point(|&p| (p as u128) < n as u128);
        if idx == last_prime {
            self.next_resize = usize::MAX;
        } else {
            self.next_resize = PRIME_LIST[idx] as usize;
        }
        PRIME_LIST[idx] as usize
    }

    fn bkt_for_elements(n: usize) -> usize {
        n
    }

    fn need_rehash(&mut self, n_bkt: usize, n_elt: usize, n_ins: usize) -> Option<usize> {
        if n_elt + n_ins > self.next_resize {
            let min_bkts = std::cmp::max(n_elt + n_ins, if self.next_resize != 0 { 0 } else { 11 });
            if min_bkts >= n_bkt {
                return Some(self.next_bkt(std::cmp::max(min_bkts + 1, n_bkt * Self::GROWTH_FACTOR)));
            }
            self.next_resize = n_bkt;
            return None;
        }
        None
    }
}

/// Where a bucket's "before" pointer points.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Before {
    BeforeBegin,
    Node(usize),
}

#[derive(Debug, Clone)]
struct Node<V> {
    key: Vec<u8>,
    value: V,
    hash: usize,
    next: Option<usize>,
}

/// The hash of a key: the sum of its lowercased `char`s (see the module
/// documentation).
fn my_hash(key: &[u8]) -> usize {
    let mut h: usize = 0;
    for &b in key {
        let c = b as c_char;
        // `tolower` in the C locale only changes 'A'..='Z'; negative values
        // (targets with a signed `char`) are returned unchanged.
        let lc: i64 = if b.is_ascii_uppercase() { (b + 32) as i64 } else { c as i64 };
        h = h.wrapping_add(lc as usize);
    }
    h
}

/// Whether two keys are equal, ignoring ASCII case.
#[inline]
fn my_equal(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// A bucket walk longer than this builds the index (see the module
/// documentation).
const LONG_BUCKET: usize = 8;

/// The key of the index's hash, random for each process, so that a client
/// cannot choose keys that collide.
static INDEX_SEED: LazyLock<RandomState> = LazyLock::new(RandomState::new);

/// The hash of a key in the index: that of the lowercased key, consistent
/// with [`my_equal`].
fn index_hash(key: &[u8]) -> u64 {
    let mut hasher = INDEX_SEED.build_hasher();
    let mut buf = [0u8; 64];
    for chunk in key.chunks(buf.len()) {
        let lowercased = &mut buf[..chunk.len()];
        lowercased.copy_from_slice(chunk);
        lowercased.make_ascii_lowercase();
        hasher.write(lowercased);
    }
    hasher.finish()
}

/// The key of node `i` of `nodes`.
fn key_of<V>(nodes: &[Option<Node<V>>], i: usize) -> &[u8] {
    &nodes[i].as_ref().expect("live node").key
}

/// What a container whose buckets have been long keeps to find a key
/// without a walk (see the module documentation).
#[derive(Debug, Clone)]
struct Index {
    /// The first element of each group of equivalent keys, by
    /// [`index_hash`].
    first: HashTable<usize>,
    /// The element before each node in the list (the list's links back),
    /// by node number.
    prev: Vec<Before>,
}

impl Index {
    /// The first element equivalent to `key`.
    fn find<V>(&self, nodes: &[Option<Node<V>>], key: &[u8]) -> Option<usize> {
        self.first.find(index_hash(key), |&i| my_equal(key, key_of(nodes, i))).copied()
    }
}

/// See the module documentation.
#[derive(Debug, Clone)]
pub struct UnorderedMultimap<V> {
    nodes: Vec<Option<Node<V>>>,
    free: Vec<usize>,
    head: Option<usize>,
    /// The buckets; empty until the first insertion (see [`Self::new`]).
    buckets: Vec<Option<Before>>,
    element_count: usize,
    policy: PrimeRehashPolicy,
    /// The `reserve` of [`Self::with_reserve`], done with the first
    /// insertion.
    reserved: usize,
    /// The index, once a bucket has been long.
    index: Option<Index>,
}

impl<V> Default for UnorderedMultimap<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> UnorderedMultimap<V> {
    /// Default constructed container (a single bucket).
    ///
    /// Nothing is allocated until the first insertion, which sets up the
    /// buckets as they would have been from the start (libstdc++ keeps the
    /// single bucket of an empty container inline, too). Lookups and
    /// removals on an empty container do not look at the buckets.
    pub fn new() -> Self {
        UnorderedMultimap {
            nodes: Vec::new(),
            free: Vec::new(),
            head: None,
            buckets: Vec::new(),
            element_count: 0,
            policy: PrimeRehashPolicy::default(),
            reserved: 0,
            index: None,
        }
    }

    /// An empty container with buckets for `n` elements (a default
    /// constructed one followed by `reserve(n)`, done with the first
    /// insertion).
    pub fn with_reserve(n: usize) -> Self {
        UnorderedMultimap { reserved: n, ..Self::new() }
    }

    /// Sets up the buckets of a container that has none yet: the single
    /// bucket of a default constructed one, then its pending `reserve`.
    fn ensure_buckets(&mut self) {
        if self.buckets.is_empty() {
            let n = std::mem::take(&mut self.reserved);
            // What `reserve(n)` does to the single bucket of an empty
            // container (`rehash` of at least one element's worth): set up
            // directly, without the single bucket first.
            let bkt_count = if n > 0 {
                self.policy.next_bkt(std::cmp::max(
                    PrimeRehashPolicy::bkt_for_elements(1),
                    PrimeRehashPolicy::bkt_for_elements(n),
                ))
            } else {
                1
            };
            self.buckets = vec![None; bkt_count];
        }
    }

    fn node(&self, i: usize) -> &Node<V> {
        self.nodes[i].as_ref().expect("live node")
    }

    fn node_mut(&mut self, i: usize) -> &mut Node<V> {
        self.nodes[i].as_mut().expect("live node")
    }

    fn bucket_index(&self, hash: usize) -> usize {
        hash % self.buckets.len()
    }

    fn next_of(&self, b: Before) -> Option<usize> {
        match b {
            Before::BeforeBegin => self.head,
            Before::Node(i) => self.node(i).next,
        }
    }

    /// Makes `next` follow `b` (and `b` precede `next`, with an index).
    fn set_next(&mut self, b: Before, next: Option<usize>) {
        match b {
            Before::BeforeBegin => self.head = next,
            Before::Node(i) => self.node_mut(i).next = next,
        }
        if let (Some(index), Some(n)) = (&mut self.index, next) {
            index.prev[n] = b;
        }
    }

    /// The element before each node in the list, by node number.
    fn links_back(&self) -> Vec<Before> {
        let mut prev = vec![Before::BeforeBegin; self.nodes.len()];
        let mut before = Before::BeforeBegin;
        let mut p = self.head;
        while let Some(i) = p {
            prev[i] = before;
            before = Before::Node(i);
            p = self.node(i).next;
        }
        prev
    }

    /// Links node `idx` right after `b`.
    #[inline]
    fn link_after(&mut self, b: Before, idx: usize) {
        let next = self.next_of(b);
        self.set_next(Before::Node(idx), next);
        self.set_next(b, Some(idx));
    }

    pub fn len(&self) -> usize {
        self.element_count
    }

    pub fn is_empty(&self) -> bool {
        self.element_count == 0
    }

    /// Makes room for `n` elements without exceeding the load factor, as
    /// libstdc++'s `reserve(n)`.
    pub fn reserve(&mut self, n: usize) {
        self.ensure_buckets();
        self.rehash(PrimeRehashPolicy::bkt_for_elements(n));
    }

    /// Rehashes to at least `bkt_count` buckets (and enough for the current
    /// elements), as libstdc++'s `rehash(n)`.
    pub fn rehash(&mut self, bkt_count: usize) {
        self.ensure_buckets();
        let saved = self.policy;
        let bkt_count = std::cmp::max(PrimeRehashPolicy::bkt_for_elements(self.element_count + 1), bkt_count);
        let bkt_count = self.policy.next_bkt(bkt_count);
        if bkt_count != self.buckets.len() {
            self.do_rehash(bkt_count);
        } else {
            self.policy = saved;
        }
    }

    /// Moves the elements into `bkt_count` buckets, keeping the relative
    /// order of equivalent elements (libstdc++'s multi-key `_M_rehash_aux`).
    fn do_rehash(&mut self, bkt_count: usize) {
        let mut new_buckets: Vec<Option<Before>> = vec![None; bkt_count];
        let mut p = self.head;
        self.head = None;
        let mut bbegin_bkt = 0usize;
        let mut prev_bkt = 0usize;
        let mut prev_p: Option<usize> = None;
        let mut check_bucket = false;
        while let Some(pi) = p {
            let next = self.node(pi).next;
            let bkt = self.node(pi).hash % bkt_count;
            if let Some(pp) = prev_p.filter(|_| prev_bkt == bkt) {
                let pn = self.node(pp).next;
                self.node_mut(pi).next = pn;
                self.node_mut(pp).next = Some(pi);
                check_bucket = true;
            } else {
                if check_bucket {
                    let pp = prev_p.unwrap();
                    if let Some(nx) = self.node(pp).next {
                        let next_bkt = self.node(nx).hash % bkt_count;
                        if next_bkt != prev_bkt {
                            new_buckets[next_bkt] = Some(Before::Node(pp));
                        }
                    }
                    check_bucket = false;
                }
                match new_buckets[bkt] {
                    None => {
                        self.node_mut(pi).next = self.head;
                        self.head = Some(pi);
                        new_buckets[bkt] = Some(Before::BeforeBegin);
                        if self.node(pi).next.is_some() {
                            new_buckets[bbegin_bkt] = Some(Before::Node(pi));
                        }
                        bbegin_bkt = bkt;
                    }
                    Some(b) => {
                        let bn = self.next_of(b);
                        self.node_mut(pi).next = bn;
                        self.set_next(b, Some(pi));
                    }
                }
            }
            prev_p = Some(pi);
            prev_bkt = bkt;
            p = next;
        }
        if check_bucket {
            let pp = prev_p.unwrap();
            if let Some(nx) = self.node(pp).next {
                let next_bkt = self.node(nx).hash % bkt_count;
                if next_bkt != prev_bkt {
                    new_buckets[next_bkt] = Some(Before::Node(pp));
                }
            }
        }
        self.buckets = new_buckets;
        // The relinking above sets the forward links only.
        if self.index.is_some() {
            let prev = self.links_back();
            if let Some(index) = &mut self.index {
                index.prev = prev;
            }
        }
    }

    /// The node before the first element equivalent to `key` in bucket
    /// `bkt`, or `None` when the bucket holds none, found by walking the
    /// bucket; `walked` counts the elements passed.
    #[inline]
    fn find_before_node(&self, bkt: usize, key: &[u8], hash: usize, walked: &mut usize) -> Option<Before> {
        let mut prev = self.buckets[bkt]?;
        let mut p = self.next_of(prev)?;
        loop {
            let n = self.node(p);
            if n.hash == hash && my_equal(key, &n.key) {
                return Some(prev);
            }
            match n.next {
                Some(nx) if self.bucket_index(self.node(nx).hash) == bkt => {
                    prev = Before::Node(p);
                    p = nx;
                    *walked += 1;
                }
                _ => break,
            }
        }
        None
    }

    /// The node before the first element equivalent to `key` (whose
    /// [`my_hash`] is `hash`), or `None` when there is none.
    fn find_before(&self, key: &[u8], hash: usize) -> Option<Before> {
        match &self.index {
            Some(index) => index.find(&self.nodes, key).map(|i| index.prev[i]),
            None => self.find_before_node(self.bucket_index(hash), key, hash, &mut 0),
        }
    }

    /// Builds the index of the elements (see the module documentation).
    fn build_index(&mut self) {
        let mut first = HashTable::with_capacity(self.element_count);
        let mut prev: Option<usize> = None;
        let mut p = self.head;
        while let Some(i) = p {
            let n = self.node(i);
            // The first of a group of equivalents.
            if prev.is_none_or(|pi| !my_equal(&self.node(pi).key, &n.key)) {
                first.insert_unique(index_hash(&n.key), i, |&i| index_hash(key_of(&self.nodes, i)));
            }
            prev = Some(i);
            p = n.next;
        }
        self.index = Some(Index { first, prev: self.links_back() });
    }

    /// Inserts `value` under `key` where libstdc++'s `emplace` puts it: in
    /// front of its equivalents, or else at the start of its bucket.
    pub fn insert(&mut self, key: Vec<u8>, value: V) {
        self.ensure_buckets();
        let hash = my_hash(&key);
        let node = Node { key, value, hash, next: None };
        let idx = match self.free.pop() {
            Some(i) => {
                self.nodes[i] = Some(node);
                i
            }
            None => {
                self.nodes.push(Some(node));
                self.nodes.len() - 1
            }
        };
        if let Some(n) = self.policy.need_rehash(self.buckets.len(), self.element_count, 1) {
            self.do_rehash(n);
        }
        let bkt = self.bucket_index(hash);
        let key = std::mem::take(&mut self.node_mut(idx).key);
        let mut walked = 0;
        let (prev, indexed_hash) = match &mut self.index {
            Some(index) => {
                index.prev.resize(self.nodes.len(), Before::BeforeBegin);
                (index.find(&self.nodes, &key).map(|i| index.prev[i]), Some(index_hash(&key)))
            }
            None => (self.find_before_node(bkt, &key, hash, &mut walked), None),
        };
        self.node_mut(idx).key = key;
        match prev {
            Some(prev) => self.link_after(prev, idx),
            None => self.insert_bucket_begin(bkt, idx),
        }
        self.element_count += 1;
        if let (Some(index), Some(ih)) = (&mut self.index, indexed_hash) {
            match prev {
                // The new element is the first of its equivalents now.
                Some(_) => {
                    let first = self.nodes[idx].as_ref().and_then(|n| n.next).expect("an equivalent");
                    *index.first.find_mut(ih, |&i| i == first).expect("indexed") = idx;
                }
                None => {
                    let nodes = &self.nodes;
                    index.first.insert_unique(ih, idx, |&i| index_hash(key_of(nodes, i)));
                }
            }
        } else if walked > LONG_BUCKET {
            self.build_index();
        }
    }

    /// Links node `idx` at the start of bucket `bkt`; an empty bucket gets
    /// the node at the front of the list.
    fn insert_bucket_begin(&mut self, bkt: usize, idx: usize) {
        match self.buckets[bkt] {
            Some(b) => self.link_after(b, idx),
            None => {
                self.link_after(Before::BeforeBegin, idx);
                if let Some(nx) = self.node(idx).next {
                    let nb = self.bucket_index(self.node(nx).hash);
                    self.buckets[nb] = Some(Before::Node(idx));
                }
                self.buckets[bkt] = Some(Before::BeforeBegin);
            }
        }
    }

    fn find_index(&self, key: &[u8]) -> Option<usize> {
        if self.element_count == 0 {
            return None;
        }
        if let Some(index) = &self.index {
            return index.find(&self.nodes, key);
        }
        let hash = my_hash(key);
        let prev = self.find_before_node(self.bucket_index(hash), key, hash, &mut 0)?;
        self.next_of(prev)
    }

    /// The first element equivalent to `key`.
    pub fn find(&self, key: &[u8]) -> Option<(&[u8], &V)> {
        self.find_index(key).map(|i| {
            let n = self.node(i);
            (n.key.as_slice(), &n.value)
        })
    }

    /// The value of the first element equivalent to `key`, mutably.
    pub fn find_mut(&mut self, key: &[u8]) -> Option<&mut V> {
        let i = self.find_index(key)?;
        Some(&mut self.node_mut(i).value)
    }

    /// The elements equivalent to `key`, in container order.
    pub fn equal_range<'s>(&'s self, key: &[u8]) -> impl Iterator<Item = (&'s [u8], &'s V)> {
        let start = self.find_index(key);
        let hash = my_hash(key);
        let mut cur = start;
        std::iter::from_fn(move || {
            let i = cur?;
            let n = self.node(i);
            if n.hash != hash || !my_equal(key, &n.key) {
                cur = None;
                return None;
            }
            cur = n.next;
            Some((n.key.as_slice(), &n.value))
        })
    }

    /// The bucket count, as it is or as the first insertion will set it up.
    #[cfg(test)]
    pub fn bucket_count(&self) -> usize
    where
        V: Clone,
    {
        let mut m = self.clone();
        m.ensure_buckets();
        m.buckets.len()
    }

    /// Iteration in container order.
    pub fn iter(&self) -> Iter<'_, V> {
        Iter { map: self, cur: self.head }
    }

    /// Removes every element equivalent to `key`; returns the
    /// number of removed elements.
    pub fn erase(&mut self, key: &[u8]) -> usize {
        if self.element_count == 0 {
            return 0;
        }
        let hash = my_hash(key);
        let bkt = self.bucket_index(hash);
        let Some(prev) = self.find_before(key, hash) else {
            return 0;
        };
        let first = self.next_of(prev).expect("found node");
        if let Some(index) = &mut self.index {
            index.first.find_entry(index_hash(key), |&i| i == first).expect("indexed").remove();
        }
        let mut n = Some(first);
        let mut removed = 0;
        while let Some(i) = n {
            let node = self.node(i);
            if node.hash != hash || !my_equal(key, &node.key) {
                break;
            }
            n = node.next;
            self.nodes[i] = None;
            self.free.push(i);
            removed += 1;
        }
        // The buckets point at the node before their first element: fix
        // the ones the removal affects (the removed elements' bucket, and
        // the bucket of the element that now follows `prev`).
        let next_bkt = n.map(|i| self.bucket_index(self.node(i).hash));
        if self.buckets[bkt] == Some(prev) {
            // The removed elements began their bucket.
            if next_bkt != Some(bkt) {
                if let Some(next_bkt) = next_bkt {
                    self.buckets[next_bkt] = Some(prev);
                }
                self.buckets[bkt] = None;
            }
        } else if let Some(next_bkt) = next_bkt
            && next_bkt != bkt
        {
            self.buckets[next_bkt] = Some(prev);
        }
        self.set_next(prev, n);
        self.element_count -= removed;
        removed
    }

    /// Recomputes each bucket's "before" pointer from the node list: what
    /// `erase` maintains step by step, for the tests to compare with.
    #[cfg(test)]
    fn rebuild_buckets(&mut self) {
        for b in self.buckets.iter_mut() {
            *b = None;
        }
        let mut prev = Before::BeforeBegin;
        let mut p = self.head;
        while let Some(i) = p {
            let b = self.bucket_index(self.node(i).hash);
            if self.buckets[b].is_none() {
                self.buckets[b] = Some(prev);
            }
            prev = Before::Node(i);
            p = self.node(i).next;
        }
    }

    /// Checks the links back and the index against the list: every
    /// element's `prev` is the one before it, and the index holds the
    /// first element of each group of equivalents, and nothing else.
    #[cfg(test)]
    fn check_links_and_index(&self) {
        let Some(index) = &self.index else { return };
        let mut prev = Before::BeforeBegin;
        let mut p = self.head;
        let mut groups = 0;
        while let Some(i) = p {
            let n = self.node(i);
            assert_eq!(index.prev[i], prev);
            let starts_group = match prev {
                Before::BeforeBegin => true,
                Before::Node(pi) => !my_equal(&self.node(pi).key, &n.key),
            };
            if starts_group {
                groups += 1;
                assert_eq!(index.find(&self.nodes, &n.key), Some(i));
            }
            prev = Before::Node(i);
            p = n.next;
        }
        assert_eq!(index.first.len(), groups);
    }

    /// Removes every element, keeping the bucket count.
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.free.clear();
        self.head = None;
        for b in self.buckets.iter_mut() {
            *b = None;
        }
        self.element_count = 0;
        self.index = None;
    }
}

pub struct Iter<'a, V> {
    map: &'a UnorderedMultimap<V>,
    cur: Option<usize>,
}

impl<'a, V> Iterator for Iter<'a, V> {
    type Item = (&'a [u8], &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        let i = self.cur?;
        let n = self.map.node(i);
        self.cur = n.next;
        Some((n.key.as_slice(), &n.value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dump(m: &UnorderedMultimap<String>) -> String {
        let mut s = String::new();
        for (k, v) in m.iter() {
            s.push_str(&format!("{}={} ", String::from_utf8_lossy(k), v));
        }
        s.push_str(&format!("| bc={}", m.bucket_count()));
        s
    }

    /// Replays an operation script and returns one dump line per `p`
    /// (same format as the C++ probe used to generate the fixtures).
    fn run(script: &str) -> Vec<String> {
        let mut m = UnorderedMultimap::new();
        let mut out = Vec::new();
        let mut it = script.split_whitespace();
        while let Some(op) = it.next() {
            match op {
                "r" => m.reserve(it.next().unwrap().parse().unwrap()),
                "i" => {
                    let k = it.next().unwrap();
                    let v = it.next().unwrap();
                    m.insert(k.as_bytes().to_vec(), v.to_string());
                }
                "e" => {
                    m.erase(it.next().unwrap().as_bytes());
                }
                "c" => m.clear(),
                "p" => out.push(dump(&m)),
                _ => panic!("bad op"),
            }
        }
        out
    }

    #[test]
    fn equivalent_keys_and_new_buckets_go_first() {
        // Verified against libstdc++ (GCC 15).
        assert_eq!(run("r 10 i a 1 i b 2 i A 3 i c 4 i a 5 p"), vec!["c=4 b=2 a=5 A=3 a=1 | bc=11".to_string()]);
    }

    #[test]
    fn matches_libstdcxx_fixtures() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/test/fixtures/unordered_multimap");
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut n = 0;
        for e in entries {
            let p = e.unwrap().path();
            if p.extension().and_then(|x| x.to_str()) != Some("ops") {
                continue;
            }
            let script = std::fs::read_to_string(&p).unwrap();
            let expected = std::fs::read_to_string(p.with_extension("out")).unwrap();
            let got = run(&script);
            let exp: Vec<String> = expected.lines().map(|l| l.trim_end().to_string()).collect();
            let got: Vec<String> = got.iter().map(|l| l.trim_end().to_string()).collect();
            assert_eq!(got, exp, "fixture {}", p.display());
            n += 1;
        }
        assert!(n > 0);
    }

    /// `erase` keeps the buckets as a full recomputation would have them.
    #[test]
    fn erase_keeps_the_buckets() {
        use rand::{Rng, SeedableRng};
        let mut rng = rand::rngs::StdRng::seed_from_u64(11);
        for reserve in [0, 10, 1000] {
            let mut m: UnorderedMultimap<u32> = UnorderedMultimap::with_reserve(reserve);
            let key = |n: u32| format!("k{}", n % 97).into_bytes();
            for step in 0..4000 {
                let n = rng.random_range(0..400);
                if rng.random_range(0..3) == 0 {
                    m.erase(&key(n));
                } else {
                    m.insert(key(n), step);
                }
                let mut recomputed = m.clone();
                recomputed.rebuild_buckets();
                assert_eq!(m.buckets, recomputed.buckets, "step {step}");
                assert_eq!(m.iter().count(), m.len());
                m.check_links_and_index();
            }
        }
    }

    /// Keys whose hashes collide (permutations, case variants, a key and
    /// its extension by a NUL) are found, grouped and removed by the index
    /// as by a walk of their bucket, through rehashes and removals.
    #[test]
    fn colliding_keys() {
        use rand::{Rng, SeedableRng};
        let mut rng = rand::rngs::StdRng::seed_from_u64(5);
        let keys: Vec<Vec<u8>> =
            [&b"abc"[..], b"bca", b"CAB", b"cba", b"abc\0", b"", b"\0", b"b\xe1", b"B\xc1", b"aBc"]
                .iter()
                .map(|k| k.to_vec())
                .collect();
        for reserve in [0, 3, 1000] {
            let mut m: UnorderedMultimap<u32> = UnorderedMultimap::with_reserve(reserve);
            let (mut walked, mut indexed) = (false, false);
            for step in 0..3000 {
                walked |= m.index.is_none() && m.len() > 3;
                indexed |= m.index.is_some();
                let key = &keys[rng.random_range(0..keys.len())];
                match rng.random_range(0..5) {
                    0 => {
                        let expected = m.iter().filter(|(k, _)| my_equal(k, key)).count();
                        assert_eq!(m.erase(key), expected);
                    }
                    1 if step % 50 == 0 => m.clear(),
                    _ => m.insert(key.clone(), step),
                }
                m.check_links_and_index();
                for key in &keys {
                    // The first equivalent in the list, and all of them,
                    // consecutive.
                    let walk: Vec<u32> = m.iter().filter(|(k, _)| my_equal(k, key)).map(|(_, v)| *v).collect();
                    let range: Vec<u32> = m.equal_range(key).map(|(_, v)| *v).collect();
                    assert_eq!(range, walk, "step {step}");
                    assert_eq!(m.find(key).map(|(_, v)| *v), walk.first().copied());
                }
            }
            // Both ways of finding a key were used.
            assert!(walked && indexed);
        }
    }

    /// The containers of ordinary keys have short buckets, and no index.
    #[test]
    fn no_index_for_short_buckets() {
        let mut m = UnorderedMultimap::with_reserve(10);
        for key in ["id", "name", "email", "page", "q", "sort", "Id", "lang"] {
            m.insert(key.as_bytes().to_vec(), 0);
        }
        assert!(m.index.is_none());
        // Numbered keys have few sums: 1,000 of them fall in 30 buckets.
        let mut m = UnorderedMultimap::with_reserve(10);
        for n in 0..1000 {
            m.insert(format!("{n}").into_bytes(), 0);
        }
        assert!(m.index.is_some());
    }

    /// A container allocates nothing until the first insertion, and then
    /// has the buckets it would have had from the start: the same order
    /// and bucket count as one whose buckets are set up at once (an
    /// explicit `reserve` does that), after any sequence of insertions and
    /// removals.
    #[test]
    fn buckets_set_up_on_first_insertion() {
        use rand::{Rng, SeedableRng};
        let empty: UnorderedMultimap<String> = UnorderedMultimap::with_reserve(10);
        assert_eq!(empty.buckets.capacity(), 0);
        assert_eq!(empty.bucket_count(), 11);
        assert!(empty.find(b"a").is_none());
        let mut cleared = UnorderedMultimap::<String>::with_reserve(10);
        cleared.clear();
        assert_eq!(cleared.erase(b"a"), 0);
        assert_eq!(cleared.buckets.capacity(), 0);

        let mut rng = rand::rngs::StdRng::seed_from_u64(3);
        for reserve in [0usize, 1, 10, 30] {
            for _ in 0..200 {
                let mut lazy = UnorderedMultimap::with_reserve(reserve);
                let mut eager = UnorderedMultimap::new();
                eager.reserve(reserve);
                if reserve == 0 {
                    lazy = UnorderedMultimap::new();
                    eager = UnorderedMultimap::new();
                    eager.ensure_buckets();
                }
                for step in 0..rng.random_range(1..60) {
                    let key = format!("k{}", rng.random_range(0..25)).into_bytes();
                    if rng.random_range(0..4) == 0 {
                        assert_eq!(lazy.erase(&key), eager.erase(&key));
                    } else {
                        lazy.insert(key.clone(), step.to_string());
                        eager.insert(key, step.to_string());
                    }
                    assert_eq!(dump(&lazy), dump(&eager));
                }
            }
        }
    }
}
