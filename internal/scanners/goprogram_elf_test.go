package scanners

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
)

type testSection struct {
	name    string
	kind    elf.SectionType
	flags   elf.SectionFlag
	link    uint32
	body    []byte
	claimed uint64 // the size its header states, where that is not the body's
}

// elfOf is a 64-bit ELF file of the given sections, after the empty one each file starts with and
// before the table of their names.
func elfOf(t *testing.T, sections ...testSection) *elfProgram {
	t.Helper()
	sections = append([]testSection{{}}, sections...)
	sections = append(sections, testSection{name: ".shstrtab", kind: elf.SHT_STRTAB})
	names := []byte{}
	at := make([]uint32, len(sections))
	for i, s := range sections {
		at[i] = uint32(len(names)) // #nosec G115 -- a few short sections the test wrote
		names = append(append(names, s.name...), 0)
	}
	sections[len(sections)-1].body = names

	head := elf.Header64{Type: 2, Machine: uint16(elf.EM_X86_64), Version: 1, Ehsize: 64, Shentsize: 64,
		Shnum: uint16(len(sections)), Shstrndx: uint16(len(sections) - 1)} // #nosec G115 -- a few short sections the test wrote
	copy(head.Ident[:], elf.ELFMAG)
	head.Ident[elf.EI_CLASS], head.Ident[elf.EI_DATA], head.Ident[elf.EI_VERSION] = byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), 1
	var bodies bytes.Buffer
	var table []elf.Section64
	for i, s := range sections {
		size := uint64(len(s.body))
		if s.claimed != 0 {
			size = s.claimed
		}
		table = append(table, elf.Section64{Name: at[i], Type: uint32(s.kind), Flags: uint64(s.flags), Link: s.link,
			Off: 64 + uint64(bodies.Len()), Size: size}) // #nosec G115 -- a few short sections the test wrote
		bodies.Write(s.body)
	}
	head.Shoff = 64 + uint64(bodies.Len()) // #nosec G115 -- a few short sections the test wrote
	var out bytes.Buffer
	for _, v := range []any{head, bodies.Bytes(), table} {
		if err := binary.Write(&out, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	return &elfProgram{r: bytes.NewReader(out.Bytes()), size: int64(out.Len()), names: maxProgramNames}
}

// symbolsNaming is a symbol table whose n symbols all have the name at the given place.
func symbolsNaming(n int, at uint32) []byte {
	one := make([]byte, elf.Sym64Size)
	binary.LittleEndian.PutUint32(one, at)
	return bytes.Repeat(one, n)
}

func TestAProgramIsCheckedBeforeAnythingParsesIt(t *testing.T) {
	functions := testSection{name: ".gopclntab", kind: elf.SHT_PROGBITS, body: []byte("x")}
	strtab := testSection{name: ".strtab", kind: elf.SHT_STRTAB, body: []byte("\x00main.main\x00")}
	symtab := testSection{name: ".symtab", kind: elf.SHT_SYMTAB, link: 2, body: symbolsNaming(2, 1)}
	long := testSection{name: ".strtab", kind: elf.SHT_STRTAB, body: append(bytes.Repeat([]byte("a"), 1<<20), 0)}
	with := func(s testSection, change func(*testSection)) testSection { change(&s); return s }

	for name, c := range map[string]struct {
		program *elfProgram
		want    bool
		refused string
	}{
		"listed":                {elfOf(t, functions, strtab, symtab), true, ""},
		"no symbol table":       {elfOf(t, functions, strtab), false, ""},
		"an empty symbol table": {elfOf(t, functions, strtab, with(symtab, func(s *testSection) { s.body = nil })), false, ""},
		"no function table":     {elfOf(t, testSection{name: ".text"}, strtab, symtab), false, ""},
		"compressed debugging data": {elfOf(t, functions, strtab, symtab,
			testSection{name: ".debug_info", kind: elf.SHT_PROGBITS, flags: elf.SHF_COMPRESSED}), true, ""},
		"a compressed symbol table": {elfOf(t, functions, strtab, with(symtab, func(s *testSection) { s.flags = elf.SHF_COMPRESSED })), false, "compressed"},
		"compressed symbol names":   {elfOf(t, functions, with(strtab, func(s *testSection) { s.flags = elf.SHF_COMPRESSED }), symtab), false, "compressed"},
		"the older compression":     {elfOf(t, functions, with(strtab, func(s *testSection) { s.name = ".zdebug_str" }), symtab), false, "compressed"},
		"symbols sharing one long name": {elfOf(t, functions, long, with(symtab, func(s *testSection) { s.body = symbolsNaming(300, 0) })), false,
			"names come to over"},
		"a table outside the file": {elfOf(t, functions, strtab, with(symtab, func(s *testSection) { s.claimed = 1 << 40 })), false, "outside the file"},
		"a size past the last one": {elfOf(t, functions, strtab, with(symtab, func(s *testSection) { s.claimed = 1 << 63 })), false, "outside the file"},
		"half a symbol":            {elfOf(t, functions, strtab, with(symtab, func(s *testSection) { s.body = s.body[:30] })), false, "inside a symbol"},
		"names from nowhere":       {elfOf(t, functions, strtab, with(symtab, func(s *testSection) { s.link = 99 })), false, "no table of names"},
		"not a program":            {&elfProgram{r: strings.NewReader("#!/bin/sh"), size: 9}, false, "not an ELF program"},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := c.program.listsFunctions()
			if c.refused != "" {
				if err == nil || !strings.Contains(err.Error(), c.refused) {
					t.Errorf("err = %v, want it to say %q", err, c.refused)
				}
				return
			}
			if err != nil || got != c.want {
				t.Errorf("%v, %v; want %v", got, err, c.want)
			}
		})
	}
}

// The names of the sections are read before any of them is told apart, so they are held first.
func TestSectionNamesAreHeldToALimit(t *testing.T) {
	p := elfOf(t, testSection{name: strings.Repeat("a", 100)})
	p.names = 50
	if _, err := p.listsFunctions(); err == nil || !strings.Contains(err.Error(), "names come to over") {
		t.Errorf("err = %v, want the names refused", err)
	}
}

func TestAModuleListNoBuildWritesIsRefused(t *testing.T) {
	mod := func(path string) *debug.Module { return &debug.Module{Path: path} }
	replaced := &debug.Module{Path: "example.com/c", Replace: mod("example.com/a")}
	many := make([]*debug.Module, maxProgramModules+1)
	for i := range many {
		many[i] = mod(strconv.Itoa(i))
	}
	for name, c := range map[string]struct {
		deps []*debug.Module
		ok   bool
	}{
		"distinct modules":              {[]*debug.Module{mod("example.com/a"), mod("example.com/b")}, true},
		"one twice":                     {[]*debug.Module{mod("example.com/a"), mod("example.com/a")}, false},
		"one again through its replace": {[]*debug.Module{mod("example.com/a"), replaced}, false},
		"too many":                      {many, false},
	} {
		if err := checkModules(c.deps); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := (shortReads{strings.NewReader("x")}).ReadAt(make([]byte, 16<<20+1), 0); err == nil {
		t.Error("a module list of any length is read")
	}
}
