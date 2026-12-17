# go-freebsd-pf Features

What the library supports, and which kernel interface each operation uses on
each FreeBSD release. All operations live in package `pf` and go through
`/dev/pf` ioctls (cgo); nothing shells out to `pfctl`.

Legend: ✅ works, ⚠️ works with a condition (see note), ❌ not available.
CI runs the tests on 14.5 (both ioctl paths) and 15.1, GENERIC kernels;
other 14.x/15.x releases are expected to behave the same but are not
tested, and 13.x (end of life) is untested. The "needs COMPAT_FREEBSD14"
case below cannot be tested in CI.

## Client

| Function                     | 13.x / 14.x | 15.x |
|------------------------------|:-----------:|:----:|
| `Open(Options)`, `OpenDefault()`, `Close()`, `FD()` | ✅ | ✅ |

## PF on/off and status

| Function        | 13.x / 14.x            | 15.x                                   |
|-----------------|------------------------|----------------------------------------|
| `Enable()`      | ✅ `DIOCSTART`          | ⚠️ `DIOCSTART`, needs `COMPAT_FREEBSD14` |
| `Disable()`     | ✅ `DIOCSTOP`           | ⚠️ `DIOCSTOP`, needs `COMPAT_FREEBSD14`  |
| `Status()`      | ✅ `DIOCGETSTATUS`      | ✅ `DIOCGETSTATUSNV`                    |
| `IsEnabled()`   | ✅ (via `Status`)       | ✅ (via `Status`)                       |
| `ClearStatus()` | ✅ `DIOCCLRSTATUS`      | ✅ `DIOCCLRSTATUS`                      |
| `ListInterfaces()` (names and `set skip` flags) | ✅ `DIOCIGETIFACES` | ✅ same |
| `SetReassemble(Reassemble)`, `Reassemble()` | ✅ 14.x: `DIOCSETREASS`, `DIOCGETSTATUSNV` `reass`; 13.x: `ErrNotSupported` | ✅ same |
| `Limit(Limit)`, `SetLimit(Limit, uint32)` (states, src-nodes, frags, table-entries) | ✅ `DIOCGETLIMIT`, `DIOCSETLIMIT` | ✅ same |
| `Syncookies()`, `SetSyncookies(Syncookies)` (mode, watermarks, half-open states) | ✅ `DIOCGETSYNCOOKIES`, `DIOCSETSYNCOOKIES` | ✅ same |

`Status` returns running flag, since, debug level, host id, status interface,
state and source-node counts, the PFRES counters (`pfctl -s info` "Counters"),
state-table search/insert/removal counters and the ruleset checksum.

## Rules and anchors

| Function                          | 13.x / 14.x                  | 15.x                           |
|-----------------------------------|------------------------------|--------------------------------|
| `ListRules(RuleQuery)`            | ✅ `DIOCGETRULES` + `DIOCGETRULE` | ✅ `DIOCGETRULES` + `DIOCGETRULENV` |
| `Begin(anchor, rulesets...)`, `Transaction.AddRule/Commit/Rollback` | ✅ `DIOCXBEGIN`, `DIOCBEGINADDRS`, `DIOCADDRULE`, `DIOCXCOMMIT`/`DIOCXROLLBACK` | ✅ same |
| Tables in a transaction: `Begin(anchor, RuleSetFilter, RuleSetTable)`, `Transaction.DefineTable(table, addrs)` | ✅ `DIOCXBEGIN` (`PF_RULESET_TABLE`), `DIOCRINADEFINE` | ✅ same |
| `ReplaceRules(anchor, rules)`     | ✅ (transaction)              | ✅ (transaction)                |
| `ClearRules(anchor, ruleset)`     | ✅ (empty transaction)        | ✅ (empty transaction)          |
| Anchor rules (`Rule.AnchorCall`) via `Transaction.AddRule`/`ReplaceRules` | ✅ `DIOCADDRULE` `anchor_call` | ✅ same |
| `MainRulesetHasAnchor(path)`      | ✅ `DIOCGETRULES`/`DIOCGETRULE` (main filter ruleset, `anchor_call`) | ✅ `DIOCGETRULENV` |
| `ListAnchors(path)`               | ✅ `DIOCGETRULESETS`/`DIOCGETRULESET` | ✅ same                 |
| `Client.AddRule(rule)` (deprecated) | ❌ see note                 | ❌ see note                     |
| `ValidateRule`, `ValidateTableName` | ✅ (pure Go)               | ✅ (pure Go)                    |

Rule fields: action (pass/block/match), direction, interface, protocol,
address family, source/destination as address, CIDR, table or any (with
negation), port operators and ranges, quick, log, keep state, label, anchor,
block policy (`BlockPolicy`: drop, return, return-rst, return-icmp; block
rules only; return-rst needs TCP), `Rtable` (nil = no `rtable` option),
`TCPFlags` (`flags S/SA` via `FlagsSA()`; TCP only), `ICMPType`/`ICMPCode`,
and dynamic interface addresses (`Address{Interface: "self"}`, with
`IfaceFlags` network/broadcast/peer/noalias). The address family is inferred
from the addresses when `AF` is unset; contradicting families are rejected.
`Rule.AnchorCall` writes an anchor rule (`anchor "x/*"`; leading `/` =
absolute, else relative to the anchor written to; pass only, no log or keep
state) and `ListRules` reads it back. Custom return-icmp
codes and a return-rst TTL are not settable and read back as the bare policy.
`KeepState` does not add pfctl's default `flags S/SA`; set
`TCPFlags: FlagsSA()` on TCP pass rules. `TCPFlags` and ICMP type/code on the
wrong protocol are rejected (pfctl drops them silently); ICMP/ICMPv6 imply
inet/inet6. Dynamic interface addresses take no `/N` prefix.
`MainRulesetHasAnchor` ignores one leading `/`; `x` and `x/*` differ.
`ListRules` also returns the rule number and per-rule evaluations, packets
and bytes. `ListRules` on an anchor that does not exist returns no rules.

Note: `Client.AddRule` issues `DIOCADDRULE` outside a transaction, which the
kernel rejects (`EINVAL` on 15.1; the add-rule path requires a transaction ticket on 13.x/14.x too); use `ReplaceRules` or
`Begin`/`Transaction.AddRule`/`Commit`.

## Ethernet (layer 2) rules

Read-only: the rules and anchors pfctl loads with `ether ...` lines can be
listed, not written.

| Function                    | 14.x | 15.x |
|-----------------------------|:----:|:----:|
| `ListEtherRules(anchor)`    | ✅ `DIOCGETETHRULES` + `DIOCGETETHRULE` | ✅ same |
| `ListEtherAnchors(anchor)`  | ✅ `DIOCGETETHRULESETS` + `DIOCGETETHRULESET` | ✅ same |

These ioctls exist only as nvlist ioctls and are the same on 14.x and 15.x
(base's pfctl uses them on 15 too); CI tests them on 14.5 and 15.1. On
13.x they exist only in releases whose kernel has Ethernet filtering, and
13.x is untested. A build whose headers lack them, or a kernel that does
not serve them, returns `ErrNotSupported`. `anchor` "" is the main Ethernet ruleset / the top of the
Ethernet anchor tree, which is separate from the filter anchors that
`ListRules` and `ListAnchors` read. An anchor that does not exist yields no
rules or anchors rather than an error. `ListEtherAnchors` returns full
paths (`parent/child`), ready to pass back in to walk the tree.

`EtherRule` fields: rule number, anchor, action (pass/block/match;
`ActionUnknown` for any other kernel value),
direction, quick, interface and `on !` negation, `bridge-to`, EtherType
(`proto`), source/destination MAC with mask and negation, the `l3`
source/destination addresses (address/network or table), anchor call
(`ether anchor "x"`, as the kernel spells it), up to five labels,
`ridentifier`, `tag`/`tagged` (with negation), `queue`, dummynet
pipe/queue, evaluations, packets and bytes in/out, and the time of the last
match. Not decoded: the numeric tag id (`match_tag`), `anchor_relative` and
`anchor_wildcard` (folded into the anchor call), and the dummynet flags
other than pipe/queue. Counters are never cleared (`clear` is not sent).

## Tables

| Function                                   | 13.x / 14.x | 15.x |
|--------------------------------------------|:-----------:|:----:|
| `CreateTable`, `DeleteTable`, `ListTables` | ✅ `DIOCRADDTABLES`/`DIOCRDELTABLES`/`DIOCRGETTABLES` | ✅ same |
| `AddTableAddresses`, `DeleteTableAddresses`, `ReplaceTableAddresses`, `ListTableAddresses`, `TestTableAddress`, `FlushTable` | ✅ `DIOCR*ADDRS` | ✅ same |

## States

| Function                    | 13.x / 14.x          | 15.x                                            |
|-----------------------------|----------------------|-------------------------------------------------|
| `ListStates(StateFilter)`   | ✅ `DIOCGETSTATESV2`  | ⚠️ `DIOCGETSTATESV2`, needs `COMPAT_FREEBSD14`   |
| `KillStates(StateFilter)`   | ✅ `DIOCKILLSTATES`   | ✅ `DIOCKILLSTATESNV`                            |
| `ClearStates(StateFilter)`  | ✅ `DIOCCLRSTATES`    | ✅ `DIOCCLRSTATESNV`                             |

`StateFilter` selects by interface, source and destination network and (for
kill/clear) rule label. The interface criterion matches the interface a state
was created on, also for floating states (bound to `all`), so
`KillStates(StateFilter{Interface: "tap0"})` removes everything created on
`tap0` — the operation a VM manager needs when it destroys a guest's tap.
`StateFilter.Interface` follows the kernel's kill semantics in
`ListStates` too, so `"all"` matches no floating state. `ListStates` reads
the table in passes and only returns a listing it could confirm (room to
spare and the same size twice); otherwise it returns `ErrStatesIncomplete`
rather than a short list (buffer limit 256 MiB, about 700k states).
Over-long interface names or labels are rejected, never truncated.

`StateFilter.NAT` (`pfctl -k nat`) matches `Source` and `Destination` against
the state's NAT (stack-side) key instead of the wire key. A NAT state is
listed by `pfctl -ss` with the post-translation address on the wire key and
the original address, such as a guest's, only on the other key, so
`KillStates(StateFilter{Source: guest})` removes the guest's own states but
leaves the NAT states on the external interface; add `NAT: true` to kill
those, or run both. For states that are not translated both keys are equal,
so `NAT: true` with a guest address also matches the unmodified states
(narrow it with `Interface` to select the external one). `ListStates` honors
`NAT` too, so a listing shows what the kill would remove (the `Source` and
`Destination` of a returned `State` stay the wire key). `NAT` needs FreeBSD
15, whose kernel and nvlist parser have it (13.x and 14.x do not, and
ignore the nvlist key): there `KillStates` returns `ErrNotSupported` rather
than match the wrong key; the check follows the headers the package was
built against, so a binary built on 15 and run on 13/14 would send an
ignored `nat` key. `ListStates` with `NAT` is evaluated in Go and works on
13.x and 14.x too. `pf_state_export` carries only the wire address family,
so the NAT key is decoded with it: for af-to (nat64) states `ListStates`
with `NAT` is wrong (the kernel's own match in `KillStates` is not).
`ClearStates` ignores it, as the kernel clears by
interface only.

`StateFilter.KillMatch` (`pfctl -M`) also removes the state the kernel finds
as the peer of each matched state (nothing is removed for no match or an
ambiguous one). It exists only in the nvlist ioctls, so
it works on 15 and in `GOPF_FORCE_NV` builds, and a default 13.x/14.x build
returns `ErrNotSupported`. It applies to `KillStates` and `ClearStates`.
`State` carries id, creator id, `Interface` / `OrigInterface`, protocol,
direction, address family, source/destination address and port (initiator
first), packet and byte counters, age and time to expiry.

## FreeBSD 15 without COMPAT_FREEBSD14

GENERIC kernels include `options COMPAT_FREEBSD14`
(`sysctl kern.features.compat_freebsd14` is 1). On a custom 15.x kernel
without it, the operations marked ⚠️ return an error matching
`pf.ErrNotSupported`; everything else works. Netlink (`PFNL_CMD_*`), which
base's pfctl uses on 15, is not implemented.

## Errors

`OpError` (operation, errno, sentinel) with sentinels reachable through
`errors.Is`: `ErrPermissionDenied`, `ErrDeviceNotFound`, `ErrAlreadyEnabled`,
`ErrAlreadyDisabled`, `ErrInvalidArgument`, `ErrInvalidRule`,
`ErrTransactionClosed`, `ErrTableNotFound`, `ErrNotSupported`,
`ErrStatesIncomplete`,
`ErrUnsupportedPlatform` (every call on non-FreeBSD or without cgo).

## Not implemented

NAT/RDR/BINAT rule fields (pools, redirections), scrub options, ALTQ/queues,
source nodes, timeouts and limits, setting interface flags (`set skip`;
`ListInterfaces` reads them), scrub rules, writing
or flushing Ethernet (layer 2) rules, OS fingerprints, and netlink.
