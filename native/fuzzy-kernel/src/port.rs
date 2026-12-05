//! CPU-only fuzzy matching port, verified against the original greedy selection.
//! Indexing and edit distances deliberately use UTF-16 code units, like JavaScript.

#![forbid(unsafe_code)]

use rapidfuzz::distance::levenshtein::{Args, BatchComparator};

const MAX_TEXT: usize = 4 * 1024 * 1024;
const MAX_QUERY: usize = 256;
const MAX_CANDIDATES: usize = 1024;

struct Search<'a> {
    text: &'a [u16],
    query: &'a [u16],
    scorer: BatchComparator<u16>,
}

#[derive(Debug, PartialEq, Eq)]
struct Match {
    start: usize,
    end: usize,
    distance: usize,
    iterative: Option<(usize, usize)>,
}

impl Search<'_> {
    fn substring(&self, a: usize, b: usize) -> &[u16] {
        let start = a.min(b).min(self.text.len());
        let end = a.max(b).min(self.text.len());
        &self.text[start..end]
    }

    fn score(&self, a: usize, b: usize) -> usize {
        let part = self.substring(a, b);
        if self.query.is_empty() {
            return part.len();
        }
        // If the whole query is a subsequence, the length difference is
        // both a lower bound and an achievable edit distance. Limit the
        // speculative scan, then use the exact library implementation.
        if part.len() >= self.query.len().saturating_mul(4) {
            let mut matched = 0;
            for &unit in part.iter().take(self.query.len().saturating_mul(16)) {
                if unit == self.query[matched] {
                    matched += 1;
                    if matched == self.query.len() {
                        return part.len() - matched;
                    }
                }
            }
        }
        self.scorer.distance(part.iter().copied())
    }

    fn near_line(&self) -> Option<Match> {
        let len = self.query.len();
        if self.text.len() > MAX_TEXT
            || !(16..=MAX_QUERY).contains(&len)
            || self.query.contains(&10)
            || self.query.contains(&13)
        {
            return None;
        }
        let tolerance = (len / 10).max(1);
        let mut start = 0;
        let mut inspected = 0;
        let mut best: Option<Match> = None;
        let args = Args::default().score_cutoff(tolerance);
        while start < self.text.len() {
            let newline = self.text[start..].iter().position(|&u| u == 10);
            let raw_end = newline.map_or(self.text.len(), |n| start + n);
            let end = if raw_end > start && self.text[raw_end - 1] == 13 {
                raw_end - 1
            } else {
                raw_end
            };
            if (end - start).abs_diff(len) <= tolerance {
                inspected += 1;
                if inspected > MAX_CANDIDATES {
                    return None;
                }
                if let Some(distance) = self
                    .scorer
                    .distance_with_args(self.text[start..end].iter().copied(), &args)
                    && best.as_ref().is_none_or(|old| distance < old.distance)
                {
                    best = Some(Match {
                        start,
                        end,
                        distance,
                        iterative: None,
                    });
                    if distance == 0 {
                        return best;
                    }
                }
            }
            if newline.is_none() {
                break;
            }
            start = raw_end + 1;
        }
        best
    }

    fn recursive_bounds(&self) -> (usize, usize) {
        let mut start = 0;
        let mut end = self.text.len();
        let mut parent = usize::MAX;
        let len = self.query.len();
        // Same greedy half selection and right-side tie as the original.
        loop {
            if end - start <= len.saturating_mul(2) {
                break;
            }
            let mid = start + (end - start) / 2;
            let left_end = end.min(mid.saturating_add(len));
            let right_start = start.max(mid.saturating_sub(len));
            let left = self.score(start, left_end);
            let right = self.score(right_start, end);
            let best = parent.min(left).min(right);
            if best == parent {
                break;
            }
            parent = best;
            if left < right {
                end = left_end;
            } else {
                start = right_start;
            }
        }
        (start, end)
    }

    fn reduce(&self, start: usize, end: usize) -> Match {
        let mut a = start;
        let mut b = end;
        let mut distance = self.score(a, b);
        let mut iterations = 0;
        let mut next = self.score(a + 1, b);
        while next < distance {
            distance = next;
            a += 1;
            next = self.score(a + 1, b);
            iterations += 1;
        }
        next = self.score(a, b.saturating_sub(1));
        while next < distance {
            distance = next;
            b = b.saturating_sub(1);
            next = self.score(a, b.saturating_sub(1));
            iterations += 1;
        }
        Match {
            start: a,
            end: b,
            distance,
            iterative: Some((iterations, end - start)),
        }
    }
}

pub fn fuzzy_kernel_timed(text: &str, query: &str, mut now: impl FnMut() -> f64) -> Vec<f64> {
    let text: Vec<u16> = text.encode_utf16().collect();
    let query: Vec<u16> = query.encode_utf16().collect();
    let search = Search {
        text: &text,
        query: &query,
        scorer: BatchComparator::new(query.iter().copied()),
    };
    let (found, elapsed) = match search.near_line() {
        Some(found) => (found, 0.0),
        None => {
            let (start, end) = search.recursive_bounds();
            let before = now();
            let found = search.reduce(start, end);
            (found, now() - before)
        }
    };
    let (iterations, segment) = found
        .iterative
        .map_or((-1.0, 0.0), |(n, s)| (n as f64, s as f64));
    vec![
        found.start as f64,
        found.end as f64,
        found.distance as f64,
        iterations,
        segment,
        elapsed,
    ]
}

#[cfg(test)]
fn fuzzy_kernel(text: String, query: String) -> Result<Vec<f64>, String> {
    let mut output = fuzzy_kernel_timed(&text, &query, || 0.0);
    output.truncate(5);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_match_retains_offsets_and_iteration_count() {
        assert_eq!(
            fuzzy_kernel("abc".into(), "abc".into()).unwrap(),
            vec![0.0, 3.0, 0.0, 0.0, 3.0]
        );
    }

    #[test]
    fn near_line_ignores_crlf_and_preserves_utf16_offsets() {
        assert_eq!(
            fuzzy_kernel(
                "prefix\nabcdefghijklmnop\r\nsuffix".into(),
                "abcdefghijklmnox".into()
            )
            .unwrap(),
            vec![7.0, 23.0, 1.0, -1.0, 0.0]
        );
        assert_eq!(
            fuzzy_kernel("😀X".into(), "😀".into()).unwrap(),
            vec![0.0, 2.0, 0.0, 1.0, 3.0]
        );
    }
}
