//! Sort malformed language preferences in the order used by Node 24's V8.
//!
//! The upstream comparator subtracts two weights and treats NaN as equal.
//! That equality is non-transitive, so the run boundaries and galloping order
//! influence which supported locale is selected. The run and merge choices
//! follow the published ArrayTimSortImpl for v24.20.0.

#![expect(
    clippy::indexing_slicing,
    reason = "run and merge bounds are maintained by the algorithm"
)]

const GALLOP_WINS: usize = 7;

pub(super) fn sort<T: Copy>(items: &mut [T], precedes: impl Fn(T, T) -> bool) {
    let mut minimum = items.len();
    let mut discarded = 0;
    while minimum >= 64 {
        discarded |= minimum & 1;
        minimum >>= 1;
    }
    minimum += discarded;

    let mut runs: Vec<(usize, usize)> = Vec::new();
    let mut start = 0;
    let mut gallop_threshold = GALLOP_WINS;
    while start < items.len() {
        let sorted = sorted_prefix(&mut items[start..], &precedes);
        let length = sorted.max(minimum.min(items.len() - start));
        let end = start + length;
        for pivot in start + sorted..end {
            let (mut lower, mut upper) = (start, pivot);
            while lower < upper {
                let middle = lower.midpoint(upper);
                if precedes(items[pivot], items[middle]) {
                    upper = middle;
                } else {
                    lower = middle + 1;
                }
            }
            items[lower..=pivot].rotate_right(1);
        }
        runs.push((start, end));
        start = end;

        while runs.len() > 1 {
            let mut pair = runs.len() - 2;
            let length = |index: usize| runs[index].1 - runs[index].0;
            let collapsed =
                |index: usize| index >= 2 && length(index - 2) <= length(index - 1) + length(index);
            if collapsed(pair + 1) || collapsed(pair) {
                if length(pair - 1) < length(pair + 1) {
                    pair -= 1;
                }
            } else if length(pair) > length(pair + 1) {
                break;
            }
            merge_at(items, &mut runs, pair, &precedes, &mut gallop_threshold);
        }
    }
    while runs.len() > 1 {
        let mut pair = runs.len() - 2;
        let length = |index: usize| runs[index].1 - runs[index].0;
        if pair > 0 && length(pair - 1) < length(pair + 1) {
            pair -= 1;
        }
        merge_at(items, &mut runs, pair, &precedes, &mut gallop_threshold);
    }
}

fn sorted_prefix<T: Copy>(items: &mut [T], precedes: &impl Fn(T, T) -> bool) -> usize {
    let [first, second, ..] = items else {
        return items.len();
    };
    let backwards = precedes(*second, *first);
    let end = 1 + items
        .windows(2)
        .take_while(|pair| precedes(pair[1], pair[0]) == backwards)
        .count();
    if backwards {
        items[..end].reverse();
    }
    end
}

/// Search outwards from the hint before bisecting. Preserving the search
/// order matters when the predicate is inconsistent around malformed weights.
fn gallop<T: Copy>(items: &[T], hint: usize, ordered: impl Fn(T) -> bool) -> usize {
    let (mut lower, mut upper);
    let mut previous = 0;
    let mut offset = 1;
    if ordered(items[hint]) {
        let maximum = items.len() - hint;
        while offset < maximum && ordered(items[hint + offset]) {
            previous = offset;
            offset = offset.saturating_mul(2).saturating_add(1);
        }
        lower = hint + previous + 1;
        upper = hint + offset.min(maximum);
    } else {
        let maximum = hint + 1;
        while offset < maximum && !ordered(items[hint - offset]) {
            previous = offset;
            offset = offset.saturating_mul(2).saturating_add(1);
        }
        lower = maximum - offset.min(maximum);
        upper = hint - previous;
    }
    while lower < upper {
        let middle = lower.midpoint(upper);
        if ordered(items[middle]) {
            lower = middle + 1;
        } else {
            upper = middle;
        }
    }
    lower
}

fn merge_at<T: Copy>(
    items: &mut [T],
    runs: &mut Vec<(usize, usize)>,
    pair: usize,
    precedes: &impl Fn(T, T) -> bool,
    threshold: &mut usize,
) {
    let (start, split) = runs[pair];
    let (_, end) = runs.remove(pair + 1);
    runs[pair].1 = end;
    let first_on_right = items[split];
    let left_offset = gallop(&items[start..split], 0, |item| {
        !precedes(first_on_right, item)
    });
    let start = start + left_offset;
    if start == split {
        return;
    }
    let last_on_left = items[split - 1];
    let right_length = gallop(&items[split..end], end - split - 1, |item| {
        precedes(item, last_on_left)
    });
    if right_length == 0 {
        return;
    }
    let end = split + right_length;
    let (left, right) = items[start..end].split_at(split - start);
    let left = left.to_vec();
    let right = right.to_vec();
    let target = &mut items[start..end];
    if left.len() <= right.len() {
        merge_low(target, &left, &right, precedes, threshold);
    } else {
        merge_high(target, &left, &right, precedes, threshold);
    }
}

fn merge_low<T: Copy>(
    target: &mut [T],
    mut left: &[T],
    mut right: &[T],
    precedes: &impl Fn(T, T) -> bool,
    threshold: &mut usize,
) {
    let mut written = 0;
    let copy = |target: &mut [T], source: &mut &[T], written: &mut usize, count| {
        target[*written..*written + count].copy_from_slice(&source[..count]);
        *source = &source[count..];
        *written += count;
    };
    copy(target, &mut right, &mut written, 1);

    'merge: while left.len() > 1 && !right.is_empty() {
        let (mut wins_left, mut wins_right) = (0, 0);
        loop {
            if precedes(right[0], left[0]) {
                copy(target, &mut right, &mut written, 1);
                wins_left = 0;
                wins_right += 1;
                if right.is_empty() {
                    break 'merge;
                }
            } else {
                copy(target, &mut left, &mut written, 1);
                wins_left += 1;
                wins_right = 0;
                if left.len() == 1 {
                    break 'merge;
                }
            }
            if wins_left >= *threshold || wins_right >= *threshold {
                break;
            }
        }
        *threshold += 1;
        loop {
            *threshold = threshold.saturating_sub(1).max(1);
            wins_left = gallop(left, 0, |item| !precedes(right[0], item));
            copy(target, &mut left, &mut written, wins_left);
            if left.len() <= 1 {
                break 'merge;
            }
            copy(target, &mut right, &mut written, 1);
            if right.is_empty() {
                break 'merge;
            }
            wins_right = gallop(right, 0, |item| precedes(item, left[0]));
            copy(target, &mut right, &mut written, wins_right);
            if right.is_empty() {
                break 'merge;
            }
            copy(target, &mut left, &mut written, 1);
            if left.len() == 1 {
                break 'merge;
            }
            if wins_left < GALLOP_WINS && wins_right < GALLOP_WINS {
                break;
            }
        }
        *threshold += 1;
    }
    let rest = right.len();
    copy(target, &mut right, &mut written, rest);
    target[written..].copy_from_slice(left);
}

fn merge_high<T: Copy>(
    target: &mut [T],
    mut left: &[T],
    mut right: &[T],
    precedes: &impl Fn(T, T) -> bool,
    threshold: &mut usize,
) {
    let mut remaining = target.len();
    let copy = |target: &mut [T], source: &mut &[T], remaining: &mut usize, count| {
        let split = source.len() - count;
        target[*remaining - count..*remaining].copy_from_slice(&source[split..]);
        *source = &source[..split];
        *remaining -= count;
    };
    copy(target, &mut left, &mut remaining, 1);

    'merge: while !left.is_empty() && right.len() > 1 {
        let (mut wins_left, mut wins_right) = (0, 0);
        loop {
            if precedes(right[right.len() - 1], left[left.len() - 1]) {
                copy(target, &mut left, &mut remaining, 1);
                wins_left += 1;
                wins_right = 0;
                if left.is_empty() {
                    break 'merge;
                }
            } else {
                copy(target, &mut right, &mut remaining, 1);
                wins_right += 1;
                wins_left = 0;
                if right.len() == 1 {
                    break 'merge;
                }
            }
            if wins_left >= *threshold || wins_right >= *threshold {
                break;
            }
        }
        *threshold += 1;
        loop {
            *threshold = threshold.saturating_sub(1).max(1);
            let last_on_right = right[right.len() - 1];
            wins_left =
                left.len() - gallop(left, left.len() - 1, |item| !precedes(last_on_right, item));
            copy(target, &mut left, &mut remaining, wins_left);
            if left.is_empty() {
                break 'merge;
            }
            copy(target, &mut right, &mut remaining, 1);
            if right.len() == 1 {
                break 'merge;
            }
            let last_on_left = left[left.len() - 1];
            wins_right =
                right.len() - gallop(right, right.len() - 1, |item| precedes(item, last_on_left));
            copy(target, &mut right, &mut remaining, wins_right);
            if right.len() <= 1 {
                break 'merge;
            }
            copy(target, &mut left, &mut remaining, 1);
            if left.is_empty() {
                break 'merge;
            }
            if wins_left < GALLOP_WINS && wins_right < GALLOP_WINS {
                break;
            }
        }
        *threshold += 1;
    }
    let rest = left.len();
    copy(target, &mut left, &mut remaining, rest);
    target[..remaining].copy_from_slice(right);
}
