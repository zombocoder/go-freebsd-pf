//go:build freebsd && cgo

package pf

import (
	"encoding/binary"
	"errors"
	"net"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A minimal libnv encoder, so the decoding of DIOCGETETHRULE replies can
// be tested without /dev/pf. It writes the packed little-endian layout of
// nvlist_pack(3) (sys/contrib/libnv: struct nvlist_header and struct
// nvpair_header, both __packed) and the result is decoded with the real
// nvlist_unpack.
type nvList struct {
	pairs []nvPair
}

type nvPair struct {
	typ    uint8
	name   string
	data   []byte
	nitems uint64
	child  *nvList
}

// libnv type numbers, from <sys/nv.h>.
const (
	nvTypeBool        = 2
	nvTypeNumber      = 3
	nvTypeString      = 4
	nvTypeNvlist      = 5
	nvTypeBinary      = 7
	nvTypeNumberArray = 9
	nvTypeStringArray = 10
	nvTypeNvlistUp    = 255
)

const nvlistHeaderSize = 19 // magic, version, flags u8; descriptors, size u64

func (l *nvList) add(p nvPair) *nvList { l.pairs = append(l.pairs, p); return l }

func (l *nvList) num(name string, v uint64) *nvList {
	return l.add(nvPair{typ: nvTypeNumber, name: name, data: binary.LittleEndian.AppendUint64(nil, v)})
}

func (l *nvList) boolean(name string, v bool) *nvList {
	b := byte(0)
	if v {
		b = 1
	}
	return l.add(nvPair{typ: nvTypeBool, name: name, data: []byte{b}})
}

func (l *nvList) str(name, v string) *nvList {
	return l.add(nvPair{typ: nvTypeString, name: name, data: append([]byte(v), 0)})
}

func (l *nvList) bin(name string, v []byte) *nvList {
	return l.add(nvPair{typ: nvTypeBinary, name: name, data: v})
}

func (l *nvList) nums(name string, v ...uint64) *nvList {
	var d []byte
	for _, n := range v {
		d = binary.LittleEndian.AppendUint64(d, n)
	}
	return l.add(nvPair{typ: nvTypeNumberArray, name: name, data: d, nitems: uint64(len(v))})
}

func (l *nvList) strs(name string, v ...string) *nvList {
	var d []byte
	for _, s := range v {
		d = append(append(d, s...), 0)
	}
	return l.add(nvPair{typ: nvTypeStringArray, name: name, data: d, nitems: uint64(len(v))})
}

func (l *nvList) list(name string, c *nvList) *nvList {
	return l.add(nvPair{typ: nvTypeNvlist, name: name, child: c})
}

// pack returns the packed nvlist, as nvlist_pack would. A nested list
// follows its NV_TYPE_NVLIST pair and ends with an NV_TYPE_NVLIST_UP pair.
// Every nvlist header carries the number of bytes that follow it in the
// whole buffer (nvlist_unpack_header checks this), so those are patched
// in at the end.
func (l *nvList) pack() []byte {
	var buf []byte
	var headers []int
	pairHeader := func(typ uint8, name string, datasize, nitems uint64) int {
		buf = append(buf, typ)
		buf = binary.LittleEndian.AppendUint16(buf, uint16(len(name)+1))
		at := len(buf)
		buf = binary.LittleEndian.AppendUint64(buf, datasize)
		buf = binary.LittleEndian.AppendUint64(buf, nitems)
		buf = append(append(buf, name...), 0)
		return at
	}
	var write func(l *nvList, top bool)
	write = func(l *nvList, top bool) {
		headers = append(headers, len(buf))
		// NVLIST_HEADER_MAGIC, version 0, flags 0 (little endian),
		// descriptors 0, size (patched).
		buf = append(buf, 0x6c, 0, 0)
		buf = append(buf, make([]byte, 16)...)
		for _, p := range l.pairs {
			if p.typ == nvTypeNvlist {
				at := pairHeader(p.typ, p.name, 0, 0)
				start := len(buf)
				write(p.child, false)
				binary.LittleEndian.PutUint64(buf[at:], uint64(len(buf)-start))
				continue
			}
			pairHeader(p.typ, p.name, uint64(len(p.data)), p.nitems)
			buf = append(buf, p.data...)
		}
		if !top {
			pairHeader(nvTypeNvlistUp, "", 0, 0)
		}
	}
	write(l, true)
	for _, h := range headers {
		binary.LittleEndian.PutUint64(buf[h+11:], uint64(len(buf)-h-nvlistHeaderSize))
	}
	return buf
}

// nvEthAddr is pf_keth_rule_addr_to_nveth_rule_addr (pf_nv.c).
func nvEthAddr(addr, mask []byte, neg bool) *nvList {
	return new(nvList).bin("addr", addr).bin("mask", mask).boolean("neg", neg)
}

// nvRuleAddr is pf_rule_addr_to_nvrule_addr / pf_addr_wrap_to_nvaddr_wrap
// (pf_nv.c) for an address/mask (type 0) or a table (type 3).
func nvRuleAddr(typ uint64, tblname string, addr, mask []byte) *nvList {
	aw := new(nvList).num("type", typ).num("iflags", 0)
	if typ == 3 {
		aw.str("tblname", tblname)
	}
	aw.list("addr", new(nvList).bin("addr", addr))
	aw.list("mask", new(nvList).bin("addr", mask))
	return new(nvList).list("addr", aw).nums("port", 0, 0).num("neg", 0).num("port_op", 0)
}

// nvEthRule builds a DIOCGETETHRULE reply in the order of the kernel's
// pf_keth_rule_to_nveth_rule (pf_nv.c, identical on releng/14.5 and
// releng/15.1) followed by pf_keth_anchor_nvcopyout's "anchor_call".
func nvEthRule(anchorCall string) *nvList {
	v4 := func(a, b, c, d byte) []byte { return append([]byte{a, b, c, d}, make([]byte, 12)...) }
	zero16 := make([]byte, 16)
	return new(nvList).
		strs("labels", "vnetlab", "second", "", "", "").
		num("ridentifier", 42).
		num("nr", 3).
		boolean("quick", true).
		str("ifname", "vtnet0").
		boolean("ifnot", true).
		num("direction", 1). // PF_IN
		num("proto", 0x0800).
		str("match_tagname", "fromguest").
		num("match_tag", 7).
		boolean("match_tag_not", true).
		list("src", nvEthAddr([]byte{0, 0x11, 0x22, 0x33, 0x44, 0x55},
			[]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, true)).
		list("dst", nvEthAddr(make([]byte, 6), make([]byte, 6), false)).
		list("ipsrc", nvRuleAddr(0, "", v4(198, 18, 0, 0), v4(255, 254, 0, 0))).
		list("ipdst", nvRuleAddr(3, "vnetlab_peers", zero16, zero16)).
		num("evaluations", 1000).
		num("packets-in", 10).
		num("packets-out", 20).
		num("bytes-in", 1500).
		num("bytes-out", 3000).
		num("timestamp", 1765100000).
		str("qname", "q1").
		str("tagname", "l2tag").
		num("dnpipe", 5).
		num("dnflags", pfDNQueue).
		num("anchor_relative", 0).
		num("anchor_wildcard", 0).
		str("bridge_to", "bridge0").
		num("action", 1). // PF_DROP
		str("anchor_call", anchorCall)
}

func TestEtherRuleFromNV(t *testing.T) {
	got, err := etherRuleFromPacked(nvEthRule("").pack())
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	want := EtherRule{
		Nr:           3,
		Action:       ActionBlock,
		Direction:    DirectionIn,
		Quick:        true,
		Interface:    "vtnet0",
		InterfaceNot: true,
		BridgeTo:     "bridge0",
		EtherType:    0x0800,
		Source: EtherAddress{
			MAC:    net.HardwareAddr{0, 0x11, 0x22, 0x33, 0x44, 0x55},
			Mask:   net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
			Negate: true,
		},
		IPSource: Address{
			IP:      net.IPv4(198, 18, 0, 0),
			Network: &net.IPNet{IP: net.IPv4(198, 18, 0, 0), Mask: net.IPv4Mask(255, 254, 0, 0)},
		},
		IPDestination: Address{Table: "vnetlab_peers"},
		Labels:        []string{"vnetlab", "second"},
		Ridentifier:   42,
		Tag:           "l2tag",
		MatchTag:      "fromguest",
		MatchTagNot:   true,
		Queue:         "q1",
		DNPipe:        5,
		DNQueue:       true,
		Evaluations:   1000,
		Packets:       [2]uint64{10, 20},
		Bytes:         [2]uint64{1500, 3000},
		LastActive:    time.Unix(1765100000, 0),
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("decoded rule:\n got %+v\nwant %+v", got, want)
	}
	if !got.Destination.IsAny() {
		t.Errorf("unset destination: %+v", got.Destination)
	}
}

func TestEtherRuleFromNVAnchorCall(t *testing.T) {
	for _, call := range []string{"vnetlab/*", "/vnetlab/l2", "../x", "_1"} {
		nv := nvEthRule(call)
		got, err := etherRuleFromPacked(nv.pack())
		if err != nil {
			t.Fatalf("decode %q: %v", call, err)
		}
		if got.AnchorCall != call {
			t.Errorf("AnchorCall = %q, want %q", got.AnchorCall, call)
		}
	}
	// A call as long as the kernel can report (MAXPATHLEN - 1) survives.
	long := strings.Repeat("a/", (anchorPathSize-2)/2) + "b"
	got, err := etherRuleFromPacked(nvEthRule(long).pack())
	if err != nil || got.AnchorCall != long {
		t.Errorf("long anchor call: %v, %d bytes", err, len(got.AnchorCall))
	}
}

// Keys the decoder does not need may be missing (pfctl's libpfctl would
// abort); they read as zero values.
func TestEtherRuleFromNVMinimal(t *testing.T) {
	got, err := etherRuleFromPacked(new(nvList).num("nr", 0).num("action", 12).pack())
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	unknown, err := etherRuleFromPacked(new(nvList).num("nr", 0).num("action", 1<<32).pack())
	if err != nil || unknown.Action != ActionUnknown {
		t.Errorf("action 1<<32: %v, %v; want ActionUnknown", unknown.Action, err)
	}
	if got.Action != ActionMatch || got.Direction != DirectionAny || got.Labels != nil ||
		!got.Source.IsAny() || !got.Destination.IsAny() || !got.IPSource.Any ||
		!got.IPDestination.Any || !got.LastActive.IsZero() || got.AnchorCall != "" {
		t.Errorf("minimal rule: %+v", got)
	}
}

func TestEtherRuleFromNVInvalid(t *testing.T) {
	for name, b := range map[string][]byte{
		"empty":      nil,
		"garbage":    []byte("not an nvlist"),
		"truncated":  nvEthRule("").pack()[:100],
		"no nr":      new(nvList).num("action", 0).pack(),
		"no action":  new(nvList).num("nr", 0).pack(),
		"nr as text": new(nvList).str("nr", "0").num("action", 0).pack(),
	} {
		if _, err := etherRuleFromPacked(b); err == nil {
			t.Errorf("%s: decoded without error", name)
		}
	}
	_, err := etherRuleFromPacked(new(nvList).num("action", 0).pack())
	var opErr *OpError
	if !errors.As(err, &opErr) || opErr.Errno != syscall.EBADMSG {
		t.Errorf("missing nr: %v; want an OpError with EBADMSG", err)
	}
}

func TestListEtherBadAnchor(t *testing.T) {
	c := &Client{fd: -1}
	for _, a := range []string{strings.Repeat("a", anchorPathSize), "a\x00b"} {
		if _, err := c.ListEtherRules(a); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("ListEtherRules(%q...) = %v; want ErrInvalidArgument", a[:1], err)
		}
		if _, err := c.ListEtherAnchors(a); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("ListEtherAnchors(%q...) = %v; want ErrInvalidArgument", a[:1], err)
		}
	}
}
