# Pool Execution Policies

This page distinguishes the policy system available to the C++ library from the
subset that `gcgen` currently emits for `.gc` components. They are related, but
not interchangeable.

## `.gc` generated pools

A `.gc` pool contains named cipher leaves. The original syntax remains valid:

```yaml
pool main
    run 2 6
    member fast
    member deep
```

`run min max` means that a selected member is applied for a deterministic run
length in the inclusive range. The schedule is derived from the supplied pool
seed and operation parameters; decryption regenerates the same schedule and
executes it in reverse.

### Supported directives

```yaml
pool balanced
    selection round_robin
    rotation ping_pong
    traversal select_one_leaf
    scope per_message
    run 1 4
    member cipher_fast
    member cipher_deep
```

| Directive | Values | Meaning |
|---|---|---|
| `selection` | `random`, `round_robin`, `shuffle_cycle`, `weighted_random`, `sequence` | How a single leaf is selected. |
| `rotation` | `forward`, `reverse`, `ping_pong`, `random_permutation` | Member order used by cycle/all-leaf scheduling. |
| `traversal` | `select_one_leaf`, `all_leaves`, `depth_first`, `breadth_first` | Select one member or visit the configured leaf list. In the current flat `.gc` representation, `depth_first` and `breadth_first` both visit the declared leaves in order; nested tree traversal is not yet emitted by `gcgen`. |
| `scope` | `per_message`, `per_round` | Reset schedule for each API call, or force each round to select a fresh member. |
| `run` | `min max` | Consecutive applications of the selected member; ignored as a grouping control by `per_round`, which always uses one. |
| `sequence` | zero-based indexes | Explicit selection order when `selection sequence` is used. |
| `weights` | positive integers | One weight per member when `selection weighted_random` is used. |

The member index is its position in the pool declaration, starting at zero.
For example:

```yaml
pool weighted
    selection weighted_random
    traversal select_one_leaf
    scope per_message
    run 1 3
    member cipher_a weight 1
    member cipher_b weight 5
    member cipher_c weight 10
```

The equivalent separate weight list is also accepted:

```yaml
pool weighted
    selection weighted_random
    weights 1 5 10
    member cipher_a
    member cipher_b
    member cipher_c
```

Sequence example:

```yaml
pool ordered
    selection sequence
    sequence 2 0 1 1
    run 1 1
    member cipher_a
    member cipher_b
    member cipher_c
```

All-leaf example:

```yaml
pool rotate_all
    traversal all_leaves
    rotation reverse
    run 1 1
    member cipher_a
    member cipher_b
    member cipher_c
```

### Current `.gc` limitations

- Pool members are named ciphers, not other pools. Nested pool references are
  rejected during validation; this prevents a misleading generated schedule.
- `phase on_descent`, `on_return`, and `descent_and_return` require a nested
  pool tree and are rejected. `phase at_leaf` is accepted for explicitness.
- `scope per_chunk` and `continuous` require schedule state to survive across
  API calls. The generated C ABI is currently stateless between calls, so those
  scopes are rejected. Use `per_message` or `per_round`.
- `depth_first` and `breadth_first` are accepted as aliases for declared-order
  leaf traversal until nested-pool emission is implemented.

These are intentional validation errors, not silent fallbacks.

## C++ library policies

The header's `PoolWith<Policy, Members...>` supports nested pools and richer
compile-time traversal. For example:

```cpp
using Policy = PoolExecutionPolicy<
    PoolSelection::RandomOne,
    PoolTraversal::BreadthFirst,
    PoolRotation::RandomPermutation,
    PoolPhase::OnReturn>;

using CipherPool = PoolWith<Policy, CipherA, Pool<CipherB, Pool<CipherC, CipherD>>>;
using ApplicationCipher = GeneticCipher<BitMode::BYTE, CipherPool>;
```

`PoolWith` policy schedules are derived from the operation salt. The inverse
reconstructs the schedule and reverses the event sequence. `genetic_pool_t` is a
separate stateful C++ runtime pool with runtime setters such as
`.selection(...)`, `.rotation(...)`, `.schedule_scope(...)`, `.sequence(...)`,
and `.weights(...)`. Its `PerChunk` and `Continuous` scopes retain history in
the pool object; applications persisting ciphertext must persist the matching
schedule history too.

## Security and reproducibility note

These pool policies control deterministic operation selection and ordering;
they are not a substitute for a vetted authenticated-encryption construction.
The schedule is not secret. Use the library's authenticated encryption options
where message authenticity is required, and do not treat pool complexity as a
security proof.
