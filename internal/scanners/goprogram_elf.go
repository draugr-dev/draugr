package scanners

import (
	"bufio"
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
)

// What a program out of an image may ask of whatever parses it. A compiled program's sizes are far
// below these. They are held here, before debug/elf or govulncheck opens the file, because both
// decompress a section when they read it and copy each name out of its table: a small file can then
// ask for many times the machine's memory, and running out of memory ends the scan.
const (
	maxProgramSections = 4096
	maxProgramTable    = 128 << 20 // one symbol or string table
	maxProgramNames    = 256 << 20 // the names of all sections and symbols together
	maxProgramModules  = 10_000
)

// listsGoFunctions reports whether govulncheck can list the functions of the program at file, by the
// test it makes itself: a symbol table, and the table of functions beside it. An error is a program
// that is not safe to parse, or not one at all, and the caller says it was not read.
//
// Only ELF, because the programs come out of Linux images.
func listsGoFunctions(file string) (bool, error) {
	f, err := os.Open(file) // #nosec G304 -- a program this scan took out of an image
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return false, err
	}
	p := &elfProgram{r: f, size: info.Size(), names: maxProgramNames}
	listed, err := p.listsFunctions()
	if err != nil {
		return false, err
	}
	bi, err := buildinfo.Read(shortReads{f})
	if err != nil {
		return false, err
	}
	return listed, checkModules(bi.Deps)
}

// shortReads refuses a single long read. debug/buildinfo searches a file in pieces, and reads the
// module list in one, whatever length the file gives it.
type shortReads struct{ r io.ReaderAt }

func (s shortReads) ReadAt(p []byte, at int64) (int, error) {
	if len(p) > 16<<20 {
		return 0, errors.New("its module list is over 16 MB")
	}
	return s.r.ReadAt(p, at)
}

// checkModules refuses a module list no build writes. govulncheck asks its database about each entry
// and reports every advisory for each, so its work and its output grow with the square of a repeat.
func checkModules(deps []*debug.Module) error {
	if len(deps) > maxProgramModules {
		return fmt.Errorf("it lists more than %d modules", maxProgramModules)
	}
	seen := map[string]bool{}
	for _, d := range deps {
		if d.Replace != nil {
			d = d.Replace
		}
		if seen[d.Path] {
			return errors.New("it lists one module twice, which no build does")
		}
		seen[d.Path] = true
	}
	return nil
}

// elfProgram reads the section headers and the symbol names of a program without trusting either.
type elfProgram struct {
	r     io.ReaderAt
	size  int64
	order binary.ByteOrder
	wide  bool // 64-bit
	names int64
}

type elfSection struct {
	name               string
	nameAt, kind, link uint32
	compressed         bool
	offset, size       int64
}

func (p *elfProgram) listsFunctions() (bool, error) {
	sections, err := p.sections()
	if err != nil {
		return false, err
	}
	symbols := -1
	functions := false
	for i, s := range sections {
		if s.compressed && (elf.SectionType(s.kind) != elf.SHT_PROGBITS || !debugSection(s.name)) {
			return false, fmt.Errorf("its section %q is compressed, which no compiler does", s.name)
		}
		if symbols < 0 && elf.SectionType(s.kind) == elf.SHT_SYMTAB {
			symbols = i
		}
		functions = functions || s.name == ".gopclntab" || s.name == ".data.rel.ro.gopclntab"
	}
	if symbols < 0 || sections[symbols].size == 0 {
		return false, nil
	}
	table := sections[symbols]
	if int(table.link) >= len(sections) || sections[table.link].compressed {
		return false, errors.New("its symbol table names no table of names that can be read")
	}
	if err := p.symbolNames(table, sections[table.link]); err != nil {
		return false, err
	}
	return functions, nil
}

func debugSection(name string) bool {
	return strings.HasPrefix(name, ".debug_") || strings.HasPrefix(name, ".zdebug_")
}

func (p *elfProgram) sections() ([]elfSection, error) {
	var ident [elf.EI_NIDENT]byte
	if _, err := p.r.ReadAt(ident[:], 0); err != nil || string(ident[:4]) != elf.ELFMAG {
		return nil, errors.New("not an ELF program")
	}
	p.wide = elf.Class(ident[elf.EI_CLASS]) == elf.ELFCLASS64
	p.order = binary.LittleEndian
	if elf.Data(ident[elf.EI_DATA]) == elf.ELFDATA2MSB {
		p.order = binary.BigEndian
	}
	var at int64
	var each, count, namesIn int
	if p.wide {
		var h elf.Header64
		if err := p.read(&h, 0); err != nil {
			return nil, err
		}
		at, each, count, namesIn = int64(h.Shoff), int(h.Shentsize), int(h.Shnum), int(h.Shstrndx) // #nosec G115 -- a negative offset is refused by span
	} else {
		var h elf.Header32
		if err := p.read(&h, 0); err != nil {
			return nil, err
		}
		at, each, count, namesIn = int64(h.Shoff), int(h.Shentsize), int(h.Shnum), int(h.Shstrndx)
	}
	if count > maxProgramSections || (count == 0 && at != 0) {
		// A count of 0 beside a table is how a file says it has more sections than the field holds.
		return nil, fmt.Errorf("it has more than %d sections", maxProgramSections)
	}
	out := make([]elfSection, count)
	for i := range out {
		if err := p.section(&out[i], at+int64(i)*int64(each)); err != nil {
			return nil, err
		}
	}
	if count == 0 {
		return out, nil
	}
	if namesIn >= count || out[namesIn].compressed {
		return nil, errors.New("its table of section names cannot be read")
	}
	names, err := p.table(out[namesIn])
	if err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].name, err = p.nameAt(names, out[i].nameAt); err != nil {
			return nil, err
		}
		if strings.HasPrefix(out[i].name, ".zdebug") {
			out[i].compressed = true // the older form, told by the name and not by a flag
		}
	}
	if out[namesIn].compressed {
		return nil, errors.New("its table of section names cannot be read")
	}
	return out, nil
}

func (p *elfProgram) section(s *elfSection, at int64) error {
	if p.wide {
		var h elf.Section64
		if err := p.read(&h, at); err != nil {
			return err
		}
		*s = elfSection{nameAt: h.Name, kind: h.Type, link: h.Link, offset: int64(h.Off), size: int64(h.Size), // #nosec G115 -- a negative one is refused by span
			compressed: h.Flags&uint64(elf.SHF_COMPRESSED) != 0}
		return nil
	}
	var h elf.Section32
	if err := p.read(&h, at); err != nil {
		return err
	}
	*s = elfSection{nameAt: h.Name, kind: h.Type, link: h.Link, offset: int64(h.Off), size: int64(h.Size),
		compressed: h.Flags&uint32(elf.SHF_COMPRESSED) != 0}
	return nil
}

// span refuses a part of the file that is not inside it.
func (p *elfProgram) span(at, n int64) error {
	if at < 0 || n < 0 || at > p.size || n > p.size-at {
		return errors.New("its headers name a part outside the file")
	}
	return nil
}

func (p *elfProgram) read(into any, at int64) error {
	n := int64(binary.Size(into))
	if err := p.span(at, n); err != nil {
		return err
	}
	return binary.Read(io.NewSectionReader(p.r, at, n), p.order, into)
}

func (p *elfProgram) table(s elfSection) ([]byte, error) {
	if err := p.span(s.offset, s.size); err != nil {
		return nil, err
	}
	if s.size > maxProgramTable {
		return nil, fmt.Errorf("one of its tables is over %d MB", maxProgramTable>>20)
	}
	out := make([]byte, s.size)
	_, err := p.r.ReadAt(out, s.offset)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return out, err
}

// nameAt is the name starting at i of a table, counted against what all names may come to.
func (p *elfProgram) nameAt(table []byte, i uint32) (string, error) {
	if int64(i) >= int64(len(table)) {
		return "", nil
	}
	rest := table[i:]
	end := bytes.IndexByte(rest, 0)
	n := end
	if end < 0 {
		n = len(rest)
	}
	if p.names -= int64(n); p.names < 0 {
		return "", fmt.Errorf("its names come to over %d MB", maxProgramNames>>20)
	}
	if end < 0 {
		return "", nil
	}
	return string(rest[:end]), nil
}

// symbolNames holds the names of a symbol table to the limit without keeping any.
func (p *elfProgram) symbolNames(symbols, names elfSection) error {
	if err := p.span(symbols.offset, symbols.size); err != nil {
		return err
	}
	if symbols.size > maxProgramTable {
		return fmt.Errorf("its symbol table is over %d MB", maxProgramTable>>20)
	}
	table, err := p.table(names)
	if err != nil {
		return err
	}
	// A symbol starts with where its name is, in both sizes of program.
	each := elf.Sym32Size
	if p.wide {
		each = elf.Sym64Size
	}
	r := bufio.NewReader(io.NewSectionReader(p.r, symbols.offset, symbols.size))
	entry := make([]byte, each)
	for {
		if _, err := io.ReadFull(r, entry); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return errors.New("its symbol table ends inside a symbol")
		}
		i := p.order.Uint32(entry)
		if int64(i) >= int64(len(table)) {
			continue
		}
		n := bytes.IndexByte(table[i:], 0)
		if n < 0 {
			n = len(table) - int(i)
		}
		if p.names -= int64(n); p.names < 0 {
			return fmt.Errorf("its names come to over %d MB", maxProgramNames>>20)
		}
	}
}
