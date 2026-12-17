# Changelog

All notable changes to this project are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.10.0] - 2026-12-17

### Added

- `Syncookies()` and `SetSyncookies(s)`: read and set "set syncookies" in
  the calling thread's VNET (`DIOCGETSYNCOOKIES`, `DIOCSETSYNCOOKIES`):
  the mode (`SyncookiesNever`, `SyncookiesAlways`, `SyncookiesAdaptive`)
  and the adaptive watermarks as numbers of half-open states (not
  pfctl's percentages of the state limit); `Syncookies` also returns the
  current count of half-open states. `SetSyncookies` changes nothing
  else. The kernel requires `LowWater < HighWater` in every mode, so a
  setting that is not ordered, or an unknown mode, is refused with
  `ErrInvalidArgument` before any ioctl. On a kernel without the ioctls
  both return `ErrNotSupported`.

## [0.9.0] - 2026-12-14

### Added

- `Limit(l)` and `SetLimit(l, n)`: read and set one of PF's memory limits
  (`LimitStates`, `LimitSrcNodes`, `LimitFrags`, `LimitTableEntries`) in
  the calling thread's VNET (`DIOCGETLIMIT`, `DIOCSETLIMIT`), as
  `pfctl -s memory` and `set limit` do. Unlike loading `set limit` with
  `pfctl -O -f -`, which also resets every option the input does not set
  (on FreeBSD 15.1 it clears `set skip on lo0`, even with `-m`),
  `SetLimit` changes only the limit it names. An unknown limit is refused
  with `ErrInvalidArgument`.

## [0.8.0] - 2026-12-11

### Added

- `NewClient(f *os.File)`: a `Client` over an already open `/dev/pf`
  descriptor, for a process that cannot open the device itself, such as
  one attached to a VNET jail without devfs that was handed the
  descriptor at spawn. pf ioctls act in the calling thread's VNET, so the
  Client acts on the PF of the caller's VNET, not the opener's. The
  descriptor must answer the status ioctl; `nil` is refused with
  `ErrInvalidArgument` and any other refused file is left open for the
  caller. On success `Close` closes it.

## [0.7.0] - 2026-12-11

### Added

- Tables inside a rule transaction: `RuleSetTable` as a `Begin` argument
  opens a table transaction for the anchor, and
  `Transaction.DefineTable(table, addrs)` loads a table with exactly
  `addrs` (`DIOCRINADEFINE`, always with `PFR_FLAG_ADDRSTOO`, so an empty
  list defines an empty table). On `Commit` the defined tables become
  active together with the transaction's rules, in one kernel step;
  `Rollback` discards them. Tables of the anchor that the transaction does
  not define keep their addresses. The table's flags replace its user
  flags (persist is not added, unlike `CreateTable`): a table that no rule
  references and that is not `TableFlagPersist` is dropped by the kernel
  on `Commit`. The table's anchor must be the
  transaction's (or empty), its flags only persist, const and counters,
  and every address a host or a network with a canonical mask; otherwise
  `ErrInvalidArgument` before any ioctl.
- `Client.SetReassemble(Reassemble{Enabled, NoDF})` and
  `Client.Reassemble()`: pfctl's `set reassemble [yes|no] [no-df]`
  (`DIOCSETREASS`; read back from the status nvlist's `reass`, also on
  builds that use the struct status ioctl). `NoDF` without `Enabled` is
  refused with `ErrInvalidArgument`, since the kernel would silently store
  "off". `ErrNotSupported` before FreeBSD 14.0.
- `Client.ListInterfaces()`: PF's interfaces and interface groups with
  their `set skip` flag (`Interface{Name, Skip}`, `DIOCIGETIFACES`), so a
  caller can check that no interface bypasses its rules. Read-only.

### Fixed

- `Transaction.AddRule` used the ticket of the transaction's first
  element, so a transaction begun with another ruleset first (for
  example `Begin(anchor, RuleSetTable, RuleSetFilter)`) failed with
  `EBUSY`. It now uses the `RuleSetFilter` element's ticket, and returns
  `ErrInvalidArgument` when the transaction has none.

## [0.6.0] - 2026-12-07

### Added

- Reading Ethernet (layer 2) rules, pfctl's `ether ...` rules:
  `Client.ListEtherRules(anchor)` lists the rules of an Ethernet anchor
  (`""` = the main Ethernet ruleset) as `EtherRule` values, and
  `Client.ListEtherAnchors(anchor)` lists the full paths of its child
  anchors, so the Ethernet anchor tree can be walked. `EtherRule` carries
  the rule number, action (pass/block/match), direction, quick, interface
  (and `on !`), `bridge-to`, EtherType, source/destination MAC with mask
  and negation (`EtherAddress`), the `l3` addresses, the anchor call,
  labels, `ridentifier`, tags, queue, dummynet pipe/queue, evaluations,
  packets and bytes in/out, and the last match time. Read-only: Ethernet
  rules cannot be written or flushed through the library.
- `ActionUnknown`: reported as `EtherRule.Action` for a kernel action
  other than pass, drop or match, so such a rule is never shown as pass.
  `ValidateRule` rejects it.
- Both use the nvlist ioctls `DIOCGETETHRULES`/`DIOCGETETHRULE` and
  `DIOCGETETHRULESETS`/`DIOCGETETHRULESET`, with the same layout on 14.x
  and 15.x (tested in CI on 14.5 and 15.1). 13.x releases whose kernel has
  Ethernet filtering are expected to work but are untested; a build or
  kernel without the ioctls returns `ErrNotSupported`. An
  Ethernet anchor that does not exist has no rules or children (nil, nil),
  as with `ListRules`.

## [0.5.1] - 2026-12-07

### Fixed

- v0.5.0 failed to compile on FreeBSD 13.x/14.x: the compile-time check of
  the anchor parent-path limit used `PF_ANCHOR_MAXPATH`, which only 15.x
  exports to userland. It now checks `MAXPATHLEN - PF_ANCHOR_NAME_SIZE - 1`
  (959), which every supported release defines.

## [0.5.0] - 2026-12-07

### Added

- Writing anchor rules: `Rule.AnchorCall` is no longer read-only.
  `Transaction.AddRule` (and `ReplaceRules`) put it into
  `pfioc_rule.anchor_call`, so a transaction can add pfctl's
  `anchor "path"` rules, for example the minimal main ruleset
  `pass all no state` + `anchor "vnetlab/*"`. A leading `/` makes the path
  absolute, otherwise it is relative to the anchor the rule is added to; a
  trailing `/*` calls the anchor's children. The rule's match fields
  (direction, quick, interface, af, proto, addresses, ports, flags, ICMP
  type, label, rtable) apply as in pfctl. Same `DIOCADDRULE` on 13.x, 14.x
  and 15.x.
- `ValidateRule` checks `AnchorCall`: non-empty path shorter than
  MAXPATHLEN whose parent part (everything before the last component) is
  shorter than PF_ANCHOR_MAXPATH (959), no NUL, components of 1-63 bytes without whitespace, `*` or a
  leading `_` (reserved, as in pfctl), no `.`/`..` components (stricter than
  pfctl, which allows leading `../`), one optional leading `/` and an
  optional trailing `/*`. As pfctl, it rejects an anchor rule with an action
  other than pass (`ActionBlock`, `ActionMatch`, a block policy), with `Log`
  or with `KeepState`.

### Changed

- **Behaviour change:** `Transaction.AddRule`, `ReplaceRules` and
  `ValidateRule` no longer ignore `Rule.AnchorCall`. Before, a rule read
  with `ListRules` and written back became a plain `pass` rule; now:
  - if `ValidateRule` accepts its call, it is written as an anchor rule
    again. Match options this package does not model (`tagged`, `tag`,
    `os`, `user`/`group`, `probability`, `tos`, `received-on`, ...) are not
    read back, so the copy can call the anchor for more traffic than the
    original did, and the rules in that anchor (block rules included) then
    apply more widely;
  - if the kernel reports a call the validator rejects, such as `../x` or
    a bare `*` from a pfctl-loaded nested anchor, `AddRule` and
    `ReplaceRules` now return `ErrInvalidRule` where they used to succeed.
  Code that copies rules and relied on `AnchorCall` being dropped must
  clear it.

## [0.4.0] - 2026-11-10

### Added

- `StateFilter.NAT`: match `Source` and `Destination` against the state's NAT
  (stack-side) key, as `pfctl -k nat`. NAT states are keyed on the wire by
  the post-translation address, so killing the states of a NATed guest
  address needed this; `ListStates` honors it too and `ClearStates` ignores
  it. FreeBSD 15 only (nvlist key `nat`); 13.x/14.x return `ErrNotSupported`
  instead of matching the wrong key. Not reliable for af-to (nat64) states in
  `ListStates`: the kernel exports only the wire address family.
- `StateFilter.KillMatch`: also kill the peer state of each matched state, as
  `pfctl -M` (`kill_match`). Needs the nvlist ioctls (FreeBSD 15, or
  `GOPF_FORCE_NV`); the fixed-struct ioctls return `ErrNotSupported`. The
  nvlist path previously always sent `kill_match` false.

## [0.3.0] - 2026-11-10

### Added

- `Rule.BlockPolicy` (`BlockPolicyDrop`, `BlockPolicyReturn`,
  `BlockPolicyReturnRST`, `BlockPolicyReturnICMP`): `block return`,
  `block return-rst` and `block return-icmp`, with the `rule_flag` and
  `return_icmp`/`return_icmp6` values pfctl's parser sets. `ListRules` reads
  it back (struct and nvlist paths). `ValidateRule` rejects a policy other
  than drop on pass and match rules, and return-rst on non-TCP rules. Custom
  return-icmp codes and a return-rst TTL are not settable, and read back as
  the bare policy.
- `Rule.Rtable` (`*int`): the `rtable N` option; nil means no option. A value
  above 0 must be below the kernel's `net.fibs`.
- `Address.Interface` and `Address.IfaceFlags` (`IfaceNetwork`,
  `IfaceBroadcast`, `IfacePeer`, `IfaceNoAlias`): dynamic interface addresses
  such as `(self)` and `(vtnet0:network)`. `ListRules` reads them back.
- `Rule.TCPFlags` (`TCPFlags{Check, Mask}`, `FlagsSA()`, `TCPFlag*`): `flags
  S/SA`; TCP only, Check must be within Mask.
- `Rule.ICMPType` and `Rule.ICMPCode`, and `ProtocolICMPv6`.
- `Rule.AnchorCall` (read-only) and `Client.MainRulesetHasAnchor(path)`, to
  check that the main ruleset hooks an anchor such as `microvm-runner/*`.

### Changed

- **Behaviour change:** a rule without `Rtable` is now added with rtableid -1
  (unset), as pfctl does, instead of 0; `ListRules` returns `Rtable == nil`
  for it. Set `Rtable` to a pointer to 0 for the old effect.
- **Behaviour change:** when `Rule.AF` is unset, the address family is now
  inferred from the source and destination addresses, as pfctl does. Rules
  whose `AF` contradicts an address, or that mix IPv4 and IPv6 addresses, are
  rejected with `ErrInvalidRule`; before, the kernel got af 0 or a mismatch.
  Consequences: a rule with an IPv4 address and `AF` unset now loads as
  `inet` (and an IPv4-mapped IPv6 address counts as IPv4); IPv4 plus IPv6
  addresses in one rule is an error; `ProtocolICMP` implies `inet` and
  `ProtocolICMPv6` `inet6`, and the other family is rejected; `ListRules`
  reports the resulting `AF`.
- `KeepState` does not imply pfctl's default `flags S/SA` for TCP rules. A TCP
  pass rule that should start states only on a SYN needs
  `TCPFlags: FlagsSA()`; the library does not default it.
- `TCPFlags` and `ICMPType`/`ICMPCode` on the wrong protocol are rejected
  (pfctl silently drops them). Dynamic interface addresses have no `/N`
  prefix. `Client.MainRulesetHasAnchor` ignores one leading `/`
  (`anchor "/x/*"` equals `anchor "x/*"`); `x` and `x/*` are different calls.
- `ListRules` no longer shows a dynamic interface address as `Any`.

### Fixed

- Rules were always added with `rtableid` 0, so `pfctl -sr` showed
  `rtable 0` on every rule (see Changed).

## [0.2.0] - 2026-11-10

### Added

- FreeBSD 15.x support. FreeBSD 15 removed `DIOCGETSTATUS`, `DIOCGETRULE`,
  `DIOCCLRSTATES` and `DIOCKILLSTATES` from `<net/pfvar.h>`; v0.1.0 did not
  compile there. The C preamble now picks each ioctl at compile time from the
  macros the header defines: the struct ioctls on 13.x/14.x (unchanged), the
  nvlist ioctls `DIOCGETSTATUSNV`, `DIOCGETRULENV`, `DIOCCLRSTATESNV` and
  `DIOCKILLSTATESNV` (through base's libnv) on 15.x. `Status`, `IsEnabled`,
  `ListRules`, `ClearStates` and `KillStates` (including by interface) work
  on 15.1. `CGO_CFLAGS=-DGOPF_FORCE_NV` selects the nvlist path on older
  releases (CI runs the 14.5 suite both ways). Tested in CI: 14.5 and 15.1;
  other 14.x/15.x releases are expected to work, 13.x is untested. See `docs/compatibility.md` for the ioctl used per operation.
- On 15.x, `ListStates` uses `DIOCGETSTATESV2`, which the headers only expose
  to `COMPAT_FREEBSD14` kernels; GENERIC kernels serve it.
- `ErrNotSupported`: returned by `Enable`, `Disable` and `ListStates` when the
  kernel does not implement the ioctl (FreeBSD 15 without
  `options COMPAT_FREEBSD14`).
- `State.OrigInterface`: the interface a state was created on. For floating
  states (the default state-policy) `State.Interface` is `all`.
- `ErrStatesIncomplete`: returned by `ListStates` when it cannot confirm a
  complete listing, instead of a possibly short list.
- Integration tests for status, rules in an anchor, and listing, killing and
  clearing states by interface. Tests that enable PF run only with
  `GOPF_TEST_ENABLE_PF=1` and only when PF is disabled with an empty main
  ruleset; a `TestMain` safety net restores PF after the run and on
  SIGINT/SIGTERM (not after a panic or test timeout).
- GitHub Actions CI: gofmt and `go mod tidy` checks, and the unit and
  integration tests as root in FreeBSD 14.5 and 15.1 VMs under QEMU.
- Contributor documentation: `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`,
  `SECURITY.md`, `FEATURES.md`, issue and pull request templates.

### Changed — behaviour changes for v0.1.0 users

- `State.ID` and `State.CreatorID` are now in host byte order (as `pfctl -vv`
  prints them); the numbers differ from v0.1.0.
- `State.Source`/`Destination` and `SourcePort`/`DestPort` are swapped for
  outbound states compared to v0.1.0 (now initiator first; v0.1.0 had them
  reversed).
- `ListStates` with `StateFilter{Interface: X}` selects what `KillStates`
  with the same filter removes: floating states by `OrigInterface`, if-bound
  states by `Interface`. v0.1.0 compared `Interface` only, which is `all`
  for floating states; `Interface: "all"` now matches no floating state.
- `ListRules` and `ListTables` on an anchor that does not exist (for example
  after `ClearRules` removed it) return an empty result instead of an
  `EINVAL` error. An unknown `RuleQuery.RuleSet` returns
  `ErrInvalidArgument`.
- `ENODEV`/`ENOTTY` from `Enable`, `Disable` and `ListStates` now match
  `ErrNotSupported` instead of `ErrDeviceNotFound`.
- `State` gained the field `OrigInterface`: unkeyed `State{...}` literals no
  longer compile.
- Over-long interface names, labels, table names and anchors return
  `ErrInvalidArgument` instead of being truncated.
- `ListStates` may return `ErrStatesIncomplete` on a state table that keeps
  changing; it always reads the table at least twice.
- `Client.AddRule` is deprecated (the kernel rejects it outside a
  transaction); behaviour unchanged.
- The Makefile follows the layout of go-freebsd-ifc (`make help`).
  `make test-integration` no longer runs `sudo` itself; run it as root.
  `make check` no longer rewrites files.

### Fixed

- `Transaction.AddRule` (and so `ReplaceRules`) failed with "device busy"
  once anything, such as `pfctl -f /etc/pf.conf`, had used `DIOCBEGINADDRS`:
  `pool_ticket` was hard-coded to 0. It is now taken from `DIOCBEGINADDRS`.
- `ListRules` selected the wrong ruleset for every `RuleSet` except
  `RuleSetFilter` (the value was passed as the rule action
  `pf_get_ruleset_number` expects: `RuleSetScrub` listed filter rules,
  `RuleSetNAT` scrub rules, ...), and did not pass it to `DIOCGETRULE` at all.
- `ListStates`: `Source`/`Destination` (and ports) were swapped for outbound
  states; `ID`, `CreatorID`, `Creation` and `Expire` were read in network byte
  order (`Expire` showed hundreds of thousands of hours).
- `ListStates` with `StateFilter{Interface: ...}` did not match floating
  states (see Changed).
- `ListStates` used a buffer of exactly the probed size, so states created
  in between were silently dropped; it now over-allocates, validates every
  reply and confirms completeness (see `ErrStatesIncomplete`).
- The package did not compile on non-FreeBSD hosts (missing import in the
  stub), so `go test ./...` failed on macOS and Linux.

## [0.1.0] - 2026-05-02

### Added

- Initial release: enable/disable and status, rules (list, add, replace,
  clear) with anchors, transactions, tables and table addresses, and state
  listing/clearing/killing through `/dev/pf` ioctls with cgo, for FreeBSD
  13.x and 14.x.

[Unreleased]: https://github.com/zombocoder/go-freebsd-pf/compare/v0.10.0...HEAD
[0.10.0]: https://github.com/zombocoder/go-freebsd-pf/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/zombocoder/go-freebsd-pf/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/zombocoder/go-freebsd-pf/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/zombocoder/go-freebsd-pf/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/zombocoder/go-freebsd-pf/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/zombocoder/go-freebsd-pf/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/zombocoder/go-freebsd-pf/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/zombocoder/go-freebsd-pf/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/zombocoder/go-freebsd-pf/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/zombocoder/go-freebsd-pf/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/zombocoder/go-freebsd-pf/releases/tag/v0.1.0
