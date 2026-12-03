//! Fallible metadata ordering following the TimSort in the pinned Node 24
//! runtime. JavaScript's relational comparator can be cyclic for mixed values,
//! so the formation, trimming and merge order of the runs are observable.
//! <https://github.com/nodejs/node/blob/v24.20.0/deps/v8/third_party/v8/builtins/array-sort.tq>
// Copyright (C) 2024-2026 Apple Inc. All rights reserved.
// Copyright (C) 2018-2026 the V8 project authors. All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY APPLE INC. ``AS IS'' AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
// PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL APPLE INC. OR
// CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
// EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
// PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY
// OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
// Copyright (c) 2001-2018 Python Software Foundation; All Rights Reserved.
// V8's galloping merge is based on Python's TimSort.

use alibi_core::{ApiKey, AuthError, AuthResult};
use std::slice::SliceIndex;

fn get<T, I: SliceIndex<[T]>>(keys: &[T], index: I) -> AuthResult<&I::Output> {
    keys.get(index)
        .ok_or_else(|| AuthError::internal("Invalid metadata sort range"))
}

fn get_mut<T, I: SliceIndex<[T]>>(keys: &mut [T], index: I) -> AuthResult<&mut I::Output> {
    keys.get_mut(index)
        .ok_or_else(|| AuthError::internal("Invalid metadata sort range"))
}

struct Order<'a> {
    keys: &'a [ApiKey],
    descending: bool,
}

impl Order<'_> {
    fn less(&self, left: usize, right: usize, backward: bool) -> AuthResult<bool> {
        let (left, right) = if backward {
            (right, left)
        } else {
            (left, right)
        };
        let left = get(self.keys, left)?;
        let right = get(self.keys, right)?;
        let ordering =
            super::compare_metadata(left.metadata.as_deref(), right.metadata.as_deref())?;
        Ok(if self.descending {
            ordering.is_gt()
        } else {
            ordering.is_lt()
        })
    }
}

fn insertion(keys: &mut [usize], start: usize, order: &Order<'_>) -> AuthResult<()> {
    for index in start..keys.len() {
        let mut left = 0;
        let mut right = index;
        while left < right {
            let middle = left + (right - left) / 2;
            if order.less(*get(keys, index)?, *get(keys, middle)?, false)? {
                right = middle;
            } else {
                left = middle + 1;
            }
        }
        get_mut(keys, left..=index)?.rotate_right(1);
    }
    Ok(())
}

fn count_run(keys: &mut [usize], order: &Order<'_>) -> AuthResult<usize> {
    if keys.len() < 2 {
        return Ok(keys.len());
    }
    let descending = order.less(*get(keys, 1)?, *get(keys, 0)?, false)?;
    let mut length = 2;
    while length < keys.len() {
        if order.less(*get(keys, length)?, *get(keys, length - 1)?, false)? != descending {
            break;
        }
        length += 1;
    }
    if descending {
        get_mut(keys, ..length)?.reverse();
    }
    Ok(length)
}

#[derive(Clone, Copy)]
struct Run<'a> {
    keys: &'a [usize],
    backward: bool,
}

impl<'a> Run<'a> {
    fn get(self, index: usize) -> AuthResult<usize> {
        let index = if self.backward {
            self.keys.len().checked_sub(index + 1)
        } else {
            Some(index)
        };
        index
            .and_then(|index| self.keys.get(index).copied())
            .ok_or_else(|| AuthError::internal("Invalid metadata sort run"))
    }

    fn remove(&mut self, length: usize) -> AuthResult<&'a [usize]> {
        if length > self.keys.len() {
            return Err(AuthError::internal("Invalid metadata sort width"));
        }
        let split = if self.backward {
            self.keys.len() - length
        } else {
            length
        };
        let (left, right) = self.keys.split_at(split);
        let (removed, remaining) = if self.backward {
            (right, left)
        } else {
            (left, right)
        };
        self.keys = remaining;
        Ok(removed)
    }
}

/// Search exponentially from the hint, then bisect using V8's operand order.
fn gallop(
    key: usize,
    run: Run<'_>,
    hint: usize,
    after_equal: bool,
    order: &Order<'_>,
) -> AuthResult<usize> {
    // Keep V8's bisection in the original array orientation when merging
    // backwards. Bisecting a reversed slice can inspect a different midpoint.
    let length = run.keys.len();
    let hint = if run.backward {
        length - 1 - hint
    } else {
        hint
    };
    let after_equal = after_equal != run.backward;
    let compare = |index| {
        let target = *get(run.keys, index)?;
        if after_equal {
            order.less(key, target, false)
        } else {
            order.less(target, key, false)
        }
    };
    let go_left = compare(hint)? == after_equal;
    let mut last = 0;
    let mut offset = 1;
    let limit = if go_left { hint + 1 } else { length - hint };
    while offset < limit {
        let index = if go_left {
            hint - offset
        } else {
            hint + offset
        };
        if compare(index)? == (after_equal != go_left) {
            break;
        }
        last = offset;
        offset = offset.saturating_mul(2).saturating_add(1).min(limit);
    }
    let (mut left, mut right) = if go_left {
        (hint + 1 - offset, hint - last)
    } else {
        (hint + last + 1, hint + offset)
    };
    while left < right {
        let middle = left + (right - left) / 2;
        if compare(middle)? == after_equal {
            right = middle;
        } else {
            left = middle + 1;
        }
    }
    Ok(if run.backward { length - right } else { right })
}

struct Merge<'a> {
    first: Run<'a>,
    second: Run<'a>,
    remaining: &'a mut [usize],
}

impl Merge<'_> {
    fn copy(&mut self, first: bool, length: usize) -> AuthResult<()> {
        if length > self.remaining.len() {
            return Err(AuthError::internal("Invalid metadata sort output width"));
        }
        let run = if first {
            &mut self.first
        } else {
            &mut self.second
        };
        let keys = run.remove(length)?;
        let split = if run.backward {
            self.remaining.len() - length
        } else {
            length
        };
        let (left, right) = std::mem::take(&mut self.remaining).split_at_mut(split);
        let (destination, remaining) = if run.backward {
            (right, left)
        } else {
            (left, right)
        };
        destination.copy_from_slice(keys);
        self.remaining = remaining;
        Ok(())
    }

    fn can_compare(&self) -> bool {
        self.first.keys.len() > 1 && !self.second.keys.is_empty()
    }

    fn combine(&mut self, min_gallop: &mut usize, order: &Order<'_>) -> AuthResult<()> {
        const MIN_GALLOP_WINS: usize = 7;

        // After trimming, V8 always takes the head of the second run first.
        // When merging from the end, the original right run becomes the first.
        self.copy(false, 1)?;
        'competing: while self.can_compare() {
            let mut first_wins = 0;
            let mut second_wins = 0;
            while first_wins < *min_gallop && second_wins < *min_gallop {
                if order.less(self.second.get(0)?, self.first.get(0)?, self.first.backward)? {
                    self.copy(false, 1)?;
                    first_wins = 0;
                    second_wins += 1;
                } else {
                    self.copy(true, 1)?;
                    first_wins += 1;
                    second_wins = 0;
                }
                if !self.can_compare() {
                    break 'competing;
                }
            }

            // V8 only retains a changed threshold after a gallop step begins.
            let mut threshold = *min_gallop + 1;
            loop {
                threshold = (threshold - 1).max(1);
                *min_gallop = threshold;
                let mut keep_galloping = false;
                // V8 searches the original left run first in both directions.
                for take_first in [!self.first.backward, self.first.backward] {
                    let (run, next) = if take_first {
                        (self.first, self.second)
                    } else {
                        (self.second, self.first)
                    };
                    let wins = gallop(next.get(0)?, run, 0, take_first, order)?;
                    self.copy(take_first, wins)?;
                    if !self.can_compare() {
                        break 'competing;
                    }
                    self.copy(!take_first, 1)?;
                    if !self.can_compare() {
                        break 'competing;
                    }
                    keep_galloping |= wins >= MIN_GALLOP_WINS;
                }
                if !keep_galloping {
                    break;
                }
            }
            *min_gallop = threshold + 1;
        }

        // If the first run has one element left, it belongs at the far end.
        self.copy(false, self.second.keys.len())?;
        self.copy(true, self.first.keys.len())
    }
}

fn merge(
    keys: &mut [usize],
    working: &mut [usize],
    middle: usize,
    min_gallop: &mut usize,
    order: &Order<'_>,
) -> AuthResult<()> {
    let (left, right) = keys.split_at(middle);
    let forward = |keys| Run {
        keys,
        backward: false,
    };
    let begin = gallop(*get(right, 0)?, forward(left), 0, true, order)?;
    if begin == left.len() {
        return Ok(());
    }
    let right_length = gallop(
        *get(left, left.len() - 1)?,
        forward(right),
        right.len() - 1,
        false,
        order,
    )?;
    if right_length == 0 {
        return Ok(());
    }
    let end = middle + right_length;
    let left = get(left, begin..)?;
    let right = get(right, ..right_length)?;
    let backward = left.len() > right.len();
    let (first, second) = if backward {
        (right, left)
    } else {
        (left, right)
    };
    let output = get_mut(working, begin..end)?;
    Merge {
        first: Run {
            keys: first,
            backward,
        },
        second: Run {
            keys: second,
            backward,
        },
        remaining: output,
    }
    .combine(min_gallop, order)?;
    get_mut(keys, begin..end)?.copy_from_slice(output);
    Ok(())
}

fn minimum_run_length(mut length: usize) -> usize {
    let mut remainder = 0;
    while length >= 64 {
        remainder |= length & 1;
        length >>= 1;
    }
    length + remainder
}

fn collapse(
    keys: &mut [usize],
    working: &mut [usize],
    runs: &mut Vec<(usize, usize)>,
    min_gallop: &mut usize,
    order: &Order<'_>,
    force: bool,
) -> AuthResult<()> {
    let length = |runs: &[(usize, usize)], index| get(runs, index).map(|&(_, length)| length);
    let invariant_broken = |runs: &[(usize, usize)], index| {
        Ok::<_, AuthError>(
            index >= 2
                && length(runs, index - 2)? <= length(runs, index - 1)? + length(runs, index)?,
        )
    };
    while runs.len() > 1 {
        let mut index = runs.len() - 2;
        if force || invariant_broken(runs, index + 1)? || invariant_broken(runs, index)? {
            if index > 0 && length(runs, index - 1)? < length(runs, index + 1)? {
                index -= 1;
            }
        } else if length(runs, index)? > length(runs, index + 1)? {
            break;
        }
        let (start, left) = *get(runs, index)?;
        let (_, right) = runs.remove(index + 1);
        let range = start..start + left + right;
        merge(
            get_mut(keys, range.clone())?,
            get_mut(working, range)?,
            left,
            min_gallop,
            order,
        )?;
        *get_mut(runs, index)? = (start, left + right);
    }
    Ok(())
}

pub(super) fn sort(keys: &mut [ApiKey], direction: Option<&str>) -> AuthResult<()> {
    if keys.len() < 2 {
        return Ok(());
    }
    let order = Order {
        keys,
        descending: direction == Some("desc"),
    };
    let mut indices = (0..keys.len()).collect::<Vec<_>>();
    let mut working = vec![0; keys.len()];
    let mut runs = Vec::new();
    let mut min_gallop = 7;
    let minimum = minimum_run_length(indices.len());
    let mut start = 0;
    while start < indices.len() {
        let remaining = get_mut(&mut indices, start..)?;
        let natural = count_run(remaining, &order)?;
        let length = natural.max(minimum.min(remaining.len()));
        if length > natural {
            insertion(get_mut(remaining, ..length)?, natural, &order)?;
        }
        runs.push((start, length));
        collapse(
            &mut indices,
            &mut working,
            &mut runs,
            &mut min_gallop,
            &order,
            false,
        )?;
        start += length;
    }
    collapse(
        &mut indices,
        &mut working,
        &mut runs,
        &mut min_gallop,
        &order,
        true,
    )?;
    let sorted = indices
        .into_iter()
        .map(|index| get(keys, index).cloned())
        .collect::<AuthResult<Vec<_>>>()?;
    for (target, key) in keys.iter_mut().zip(sorted) {
        *target = key;
    }
    Ok(())
}

// LCOV_EXCL_START
#[cfg(test)]
mod tests {
    use super::*;

    fn key(index: usize, metadata: Option<&str>) -> ApiKey {
        serde_json::from_value(serde_json::json!({
            "id": index.to_string(),
            "key": index.to_string(),
            "referenceId": "user",
            "configId": "default",
            "enabled": true,
            "rateLimitEnabled": false,
            "createdAt": "2026-01-01T00:00:00.000Z",
            "updatedAt": "2026-01-01T00:00:00.000Z",
            "metadata": metadata,
        }))
        .unwrap()
    }

    fn patterns(length: usize) -> Vec<(&'static str, Vec<Option<String>>)> {
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut random = move |modulus: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) % modulus
        };
        let shaped = |shape: &dyn Fn(usize) -> Option<u64>| {
            (0..length)
                .map(|index| shape(index).map(|value| value.to_string()))
                .collect::<Vec<_>>()
        };
        let random_values = |modulus: u64, random: &mut dyn FnMut(u64) -> u64| {
            (0..length)
                .map(|_| Some(random(modulus).to_string()))
                .collect::<Vec<_>>()
        };
        let wide = random_values(1000, &mut random);
        let ties = random_values(3, &mut random);
        let sparse = (0..length)
            .map(|_| (random(4) == 0).then(|| random(5).to_string()))
            .collect();
        let mixed = (0..length)
            .map(|index| match index % 5 {
                0 => None,
                1 => Some(r#"{"a":1}"#.to_owned()),
                2 => Some(r#""text""#.to_owned()),
                3 => Some(random(10).to_string()),
                _ => Some("[1,2]".to_owned()),
            })
            .collect();
        vec![
            ("random", wide),
            ("ties", ties),
            ("sparse", sparse),
            ("ascending", shaped(&|index| Some(index as u64))),
            ("descending", shaped(&|index| Some((length - index) as u64))),
            (
                "blocks",
                shaped(&|index| ((index / 25) % 2 == 0).then_some(1)),
            ),
            (
                "interleaved runs",
                shaped(&|index| Some(((index % 50) * 2 + index / 50 % 2) as u64)),
            ),
            (
                "long left wins",
                shaped(&|index| {
                    Some(if index < length / 2 {
                        (index * 3) as u64
                    } else {
                        (index - length / 2) as u64 * 3 + 1
                    })
                }),
            ),
            (
                "organ pipe",
                shaped(&|index| Some(index.min(length - index) as u64)),
            ),
            ("mixed", mixed),
        ]
    }

    fn ids(keys: &[ApiKey]) -> Vec<String> {
        keys.iter().map(|key| key.id.clone()).collect()
    }

    #[test]
    fn cyclic_metadata_uses_node_24_merge_order() {
        let metadata = [Some("3"), Some(r#""2""#), Some(r#""10""#), None];
        let mut keys = (0..64)
            .zip(metadata.into_iter().cycle())
            .map(|(index, metadata)| key(index, metadata))
            .collect::<Vec<_>>();
        sort(&mut keys, Some("desc")).unwrap();
        let expected = [
            0, 32, 1, 5, 9, 13, 17, 21, 25, 29, 33, 37, 41, 45, 49, 53, 57, 61, 2, 6, 10, 14, 18,
            22, 26, 30, 34, 38, 42, 46, 50, 54, 58, 62, 4, 8, 12, 16, 20, 24, 28, 36, 40, 44, 48,
            52, 56, 60, 3, 7, 11, 15, 19, 23, 27, 31, 35, 39, 43, 47, 51, 55, 59, 63,
        ];
        assert_eq!(ids(&keys), expected.map(|index| index.to_string()));
    }

    #[test]
    fn matches_a_stable_sort_for_consistent_orderings() {
        for length in [0, 1, 7, 8, 9, 63, 64, 65, 100, 129, 200, 513] {
            for (name, metadata) in patterns(length) {
                if name == "mixed" {
                    continue;
                }
                for direction in [None, Some("asc"), Some("desc")] {
                    let keys = metadata
                        .iter()
                        .enumerate()
                        .map(|(index, metadata)| key(index, metadata.as_deref()))
                        .collect::<Vec<_>>();
                    let mut expected = keys.clone();
                    expected.sort_by(|left, right| {
                        let order = super::super::compare_metadata(
                            left.metadata.as_deref(),
                            right.metadata.as_deref(),
                        )
                        .unwrap();
                        if direction == Some("desc") {
                            order.reverse()
                        } else {
                            order
                        }
                    });
                    let mut sorted = keys;
                    sort(&mut sorted, direction).unwrap();
                    assert_eq!(
                        ids(&sorted),
                        ids(&expected),
                        "{name} {length} {direction:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn mixed_types_keep_every_key() {
        let metadata = patterns(200)
            .into_iter()
            .find(|(name, _)| *name == "mixed")
            .unwrap()
            .1;
        let mut keys = metadata
            .into_iter()
            .enumerate()
            .map(|(index, metadata)| key(index, metadata.as_deref()))
            .collect::<Vec<_>>();
        sort(&mut keys, Some("desc")).unwrap();
        let mut sorted = ids(&keys);
        sorted.sort_by_key(|id| id.parse::<usize>().unwrap());
        assert_eq!(
            sorted,
            (0..200).map(|index| index.to_string()).collect::<Vec<_>>()
        );
    }
}
// LCOV_EXCL_STOP
