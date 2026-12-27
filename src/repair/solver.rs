//! Solving for lost packets: Gauss-Jordan elimination over GF(256), one
//! equation at a time.
//!
//! The unknowns are lost symbols, named by their counters; a row is what is
//! left of a repair after the known symbols are taken out. The rows are kept
//! fully reduced: each has a pivot column that no other row has. So a row
//! that names one unknown has solved it, a new row meets only the rows whose
//! pivots it names, and every step has a small, known number of row
//! operations, which is what bounds the time a packet can cost.

use crate::gf256;

/// Most unknowns, and therefore rows, at a time.
pub(super) const MAX_UNKNOWN: usize = 256;
/// Most row operations on symbols one repair may cost; one that would need
/// more is dropped. It has to cover a repair over a whole span with a group of
/// its packets lost. An operation on a full row takes about 0.5 us, a known
/// symbol less: about 40 us for one lost packet of 240, under 200 us at the
/// limit (`repair::tests::cost` prints both).
pub(super) const MAX_ROW_OPS: usize = 288;

type Coefficients = [u8; MAX_UNKNOWN];

struct Row {
    of: Box<Coefficients>,
    pivot: usize,
    data: Vec<u8>,
}

/// `dst += c * src`, `dst` growing to `src`'s length.
fn add(dst: &mut Vec<u8>, src: &[u8], c: u8) {
    if dst.len() < src.len() {
        dst.resize(src.len(), 0);
    }
    gf256::mul_add(dst, src, c);
}

/// A symbol and the counter it was sent with.
pub(super) type Solved = (u64, Vec<u8>);

#[derive(Default)]
pub(super) struct Solver {
    /// The counter of each column.
    unknown: Vec<u64>,
    rows: Vec<Row>,
}

impl Solver {
    #[cfg(test)]
    pub fn size(&self) -> (usize, usize) {
        (self.unknown.len(), self.rows.len())
    }

    fn column(&self, counter: u64) -> Option<usize> {
        self.unknown.iter().position(|c| *c == counter)
    }

    /// Take in a repair: `data` is the combination of the `lost` symbols and
    /// the `known` ones, each with its coefficient. Returns what that solves.
    pub fn equation(
        &mut self,
        lost: &[(u64, u8)],
        known: &[(&[u8], u8)],
        mut data: Vec<u8>,
    ) -> Vec<Solved> {
        let columns = self.unknown.len();
        let mut of = Box::new([0; MAX_UNKNOWN]);
        for &(counter, c) in lost {
            let j = self.column(counter).unwrap_or_else(|| {
                self.unknown.push(counter);
                self.unknown.len() - 1
            });
            if j >= MAX_UNKNOWN {
                self.unknown.truncate(columns);
                return Vec::new();
            }
            of[j] = c;
        }
        // The coefficients first: they say what the symbols will cost.
        let mut used = Vec::new();
        for (i, row) in self.rows.iter().enumerate() {
            let c = of[row.pivot];
            if c != 0 {
                gf256::mul_add(&mut of[..], &row.of[..], c);
                used.push((i, c));
            }
        }
        let Some(pivot) = of.iter().position(|c| *c != 0) else {
            // says nothing new
            self.unknown.truncate(columns);
            return Vec::new();
        };
        let cost = known.len() + used.len() + self.rows.iter().filter(|r| r.of[pivot] != 0).count();
        if cost > MAX_ROW_OPS || self.rows.len() >= MAX_UNKNOWN {
            self.unknown.truncate(columns);
            return Vec::new();
        }
        let mut sum = gf256::Sum::default();
        for &(symbol, c) in known {
            sum.add(symbol, c);
        }
        sum.add_to(&mut data);
        for (i, c) in used {
            add(&mut data, &self.rows[i].data, c);
        }
        self.insert(Row { of, pivot, data });
        self.solved()
    }

    /// Add a row that has zeros in all other pivot columns, with `row.pivot`
    /// a column it names.
    fn insert(&mut self, mut row: Row) {
        let inverse = gf256::inv(row.of[row.pivot]);
        gf256::scale(&mut row.of[..], inverse);
        gf256::scale(&mut row.data, inverse);
        for other in &mut self.rows {
            let c = other.of[row.pivot];
            if c != 0 {
                gf256::mul_add(&mut other.of[..], &row.of[..], c);
                add(&mut other.data, &row.data, c);
            }
        }
        self.rows.push(row);
    }

    /// The rows that name one unknown: taken out, with their symbols.
    fn solved(&mut self) -> Vec<Solved> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.rows.len() {
            let row = &self.rows[i];
            if row.of.iter().filter(|c| **c != 0).count() == 1 {
                let row = self.rows.swap_remove(i);
                out.push((self.unknown[row.pivot], row.data));
                // no other row names a pivot column, so this one is empty
                self.drop_column(row.pivot);
            } else {
                i += 1;
            }
        }
        out
    }

    /// Remove a column no row names; the last one takes its place.
    fn drop_column(&mut self, j: usize) {
        self.unknown.swap_remove(j);
        let last = self.unknown.len();
        for row in &mut self.rows {
            row.of[j] = row.of[last];
            row.of[last] = 0;
            if row.pivot == last {
                row.pivot = j;
            }
        }
    }

    /// A symbol that was unknown has arrived after all.
    pub fn known(&mut self, counter: u64, symbol: &[u8]) -> Vec<Solved> {
        let Some(j) = self.column(counter) else {
            return Vec::new();
        };
        let mut lost_pivot = None;
        for (i, row) in self.rows.iter_mut().enumerate() {
            let c = row.of[j];
            if c != 0 {
                add(&mut row.data, symbol, c);
                row.of[j] = 0;
                if row.pivot == j {
                    lost_pivot = Some(i);
                }
            }
        }
        // the row whose pivot it was needs another one, if it names anything
        if let Some(i) = lost_pivot {
            let mut row = self.rows.swap_remove(i);
            if let Some(pivot) = row.of.iter().position(|c| *c != 0) {
                row.pivot = pivot;
                self.insert(row);
            }
        }
        self.drop_column(j);
        self.solved()
    }

    /// Counters below `floor` will not be solved for: drop what names them.
    pub fn forget(&mut self, floor: u64) {
        if self.unknown.iter().all(|c| *c >= floor) {
            return;
        }
        let mut j = 0;
        while j < self.unknown.len() {
            if self.unknown[j] < floor {
                self.rows.retain(|r| r.of[j] == 0);
                self.drop_column(j);
            } else {
                j += 1;
            }
        }
        // and the unknowns that only those rows named
        let mut j = 0;
        while j < self.unknown.len() {
            if self.rows.iter().all(|r| r.of[j] == 0) {
                self.drop_column(j);
            } else {
                j += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, seq::SliceRandom, Rng, SeedableRng};

    fn combine(of: &[(u64, u8)], symbols: &[Vec<u8>]) -> Vec<u8> {
        let mut data = Vec::new();
        for &(c, k) in of {
            add(&mut data, &symbols[c as usize], k);
        }
        data
    }

    /// Random losses among symbols of random sizes, random combinations of
    /// them, and some arriving late: everything comes out, and is right.
    #[test]
    fn solves_what_it_has_equations_for() {
        for seed in 0..200 {
            let mut rng = StdRng::seed_from_u64(seed);
            let n = rng.gen_range(1..=60);
            let symbols: Vec<Vec<u8>> = (0..n)
                .map(|_| {
                    let len = rng.gen_range(25..=1305);
                    (0..len).map(|_| rng.gen()).collect()
                })
                .collect();
            let mut lost: Vec<u64> = (0..n as u64).collect();
            lost.shuffle(&mut rng);
            lost.truncate(rng.gen_range(1..=n));
            let mut waiting = lost.clone();
            let mut solver = Solver::default();
            let check = |waiting: &mut Vec<u64>, solved: Vec<Solved>| {
                for (c, data) in solved {
                    let want = &symbols[c as usize];
                    assert_eq!(&data[..want.len()], &want[..], "seed {seed}");
                    assert!(data[want.len()..].iter().all(|b| *b == 0));
                    let i = waiting.iter().position(|w| *w == c).unwrap();
                    waiting.swap_remove(i);
                }
            };
            for turn in 0.. {
                assert!(turn < 1000, "seed {seed}: {waiting:?}");
                if waiting.is_empty() {
                    break;
                }
                if rng.gen_bool(0.1) {
                    let c = waiting.swap_remove(rng.gen_range(0..waiting.len()));
                    let solved = solver.known(c, &symbols[c as usize]);
                    check(&mut waiting, solved);
                    continue;
                }
                let of: Vec<(u64, u8)> =
                    (0..n as u64).map(|c| (c, rng.gen_range(1..=255))).collect();
                let data = combine(&of, &symbols);
                let (unknown, known): (Vec<_>, Vec<_>) =
                    of.iter().partition(|(c, _)| waiting.contains(c));
                let known: Vec<(&[u8], u8)> = known
                    .iter()
                    .map(|&(c, k)| (&symbols[c as usize][..], k))
                    .collect();
                // known ones are subtracted, which in this field is adding
                let solved = solver.equation(&unknown, &known, data);
                check(&mut waiting, solved);
            }
            assert_eq!(solver.size(), (0, 0), "seed {seed}");
        }
    }

    #[test]
    fn solves_what_it_can_before_it_has_everything() {
        let symbols: Vec<Vec<u8>> = (1..=3).map(|i| vec![i; 40]).collect();
        let mut s = Solver::default();
        let two = [(0, 3), (1, 5)];
        assert!(s.equation(&two, &[], combine(&two, &symbols)).is_empty());
        // the same again says nothing
        assert!(s.equation(&two, &[], combine(&two, &symbols)).is_empty());
        assert_eq!(s.size(), (2, 1));
        let one = [(2, 7)];
        assert_eq!(
            s.equation(&one, &[], combine(&one, &symbols)),
            [(2, symbols[2].clone())]
        );
        assert_eq!(s.known(1, &symbols[1]), [(0, symbols[0].clone())]);
        assert_eq!(s.size(), (0, 0));
    }

    #[test]
    fn forgetting_drops_the_rows_that_need_the_forgotten() {
        let symbols: Vec<Vec<u8>> = (1..=4).map(|i| vec![i; 40]).collect();
        let mut s = Solver::default();
        for of in [[(0, 3), (1, 5)], [(2, 4), (3, 9)]] {
            s.equation(&of, &[], combine(&of, &symbols));
        }
        s.forget(1);
        assert_eq!(s.size(), (2, 1));
        assert_eq!(s.known(3, &symbols[3]), [(2, symbols[2].clone())]);
    }

    #[test]
    fn unknowns_and_rows_are_bounded() {
        let mut s = Solver::default();
        for i in 0..2000u64 {
            let of = [(i, 1), (i + 10_000, 2)];
            s.equation(&of, &[], vec![0; 30]);
            let (unknown, rows) = s.size();
            assert!(unknown <= MAX_UNKNOWN && rows <= MAX_UNKNOWN);
        }
        // more knowns than a repair may cost
        let mut s = Solver::default();
        let known = vec![(&[1u8; 30][..], 1); MAX_ROW_OPS + 1];
        assert!(s.equation(&[(1, 1)], &known, vec![0; 30]).is_empty());
        assert_eq!(s.size(), (0, 0));
    }
}
