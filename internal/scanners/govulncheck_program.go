package scanners

import (
	"debug/elf"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// programState is what govulncheck's reading of one built Go program says about one flaw.
//
// Weaker than a call graph over source in one direction only. A program that lacks the vulnerable
// function cannot run it. One that holds the function may still never call it, so present says the
// function is in the program and never that anything reaches it.
type programState string

const (
	// programPresent means the program contains a function the advisory names.
	programPresent programState = "present"
	// programAbsent means the program's functions were listed and none is one the advisory names.
	programAbsent programState = "absent"
	// programUnknown means nothing here can say: the program was not read, it is stripped, or the
	// advisory names no function to look for.
	programUnknown programState = "unknown"
)

// programFlaw is one advisory on one module version, under one of the advisory's identifiers.
type programFlaw struct{ Module, Version, ID string }

// goProgram is one Go program found in an image and what govulncheck read of it.
type goProgram struct {
	// Path is where the program is in the image.
	Path string
	// Unread is why the program carries no verdict of its own, and empty for one that was read. A
	// stripped program is one of these.
	Unread string
	// States are the flaws govulncheck matched to the modules the program was linked with.
	States map[programFlaw]programState
}

// strippedProgram is the reason a stripped program gives.
const strippedProgram = "stripped of its symbol table, so its functions cannot be listed"

// parseGovulncheckProgram reads the output of `govulncheck -mode binary -format json` over one
// program. listed says whether the program's functions could be listed (listsGoFunctions).
//
// It has to be asked for, because the output does not say. For a stripped program govulncheck still
// gives its scan level as symbol, and reports every function an advisory names as found
// (allKnownVulnerableSymbols, internal/vulncheck/binary.go in golang.org/x/vuln). Taken at its word,
// that reads as a program known to contain them all.
func parseGovulncheckProgram(path string, out []byte, listed bool) (goProgram, error) {
	msgs, err := decodeGovulncheckStream(out)
	if err != nil {
		return goProgram{}, err
	}
	p := goProgram{Path: path, States: map[programFlaw]programState{}}
	symbols := false
	advisories := map[string]*govulncheckOSV{}
	for _, m := range msgs {
		if m.Config != nil {
			if m.Config.ScanMode != "binary" {
				return goProgram{}, fmt.Errorf("govulncheck read %s in %q mode, not as a program", path, m.Config.ScanMode)
			}
			symbols = m.Config.ScanLevel == "symbol"
		}
		if m.OSV != nil {
			advisories[m.OSV.ID] = m.OSV
		}
	}
	switch {
	case len(msgs) == 0:
		return goProgram{}, fmt.Errorf("govulncheck wrote nothing for %s", path)
	case !listed:
		p.Unread = strippedProgram
	case !symbols:
		p.Unread = "not read down to its functions"
	}
	for _, m := range msgs {
		if m.Finding == nil || len(m.Finding.Trace) == 0 {
			continue
		}
		module := m.Finding.Trace[0].Module
		advisory := advisories[m.Finding.OSV]
		state := programUnknown
		if p.Unread == "" && namesFunctions(advisory, module) {
			state = programAbsent
			if govulncheckCalled(*m.Finding) {
				state = programPresent
			}
		}
		ids := []string{m.Finding.OSV}
		if advisory != nil {
			ids = append(ids, advisory.Aliases...)
		}
		for _, id := range ids {
			flaw := newProgramFlaw(module, m.Finding.Trace[0].Version, id)
			// One advisory is reported at each granularity it matched, and the finest one decides.
			p.States[flaw] = strongerProgramState(p.States[flaw], state)
		}
	}
	return p, nil
}

// namesFunctions reports whether every entry the advisory has for the module says which functions
// are vulnerable. One that names only a package, or nothing, leaves nothing to look for.
func namesFunctions(advisory *govulncheckOSV, module string) bool {
	if advisory == nil {
		return false
	}
	named := false
	for _, aff := range advisory.Affected {
		if aff.Package.Name != module {
			continue
		}
		if len(aff.EcosystemSpecific.Imports) == 0 {
			return false
		}
		for _, imp := range aff.EcosystemSpecific.Imports {
			if len(imp.Symbols) == 0 {
				return false
			}
		}
		named = true
	}
	return named
}

func strongerProgramState(a, b programState) programState {
	if slices.Index(programStateOrder, a) > slices.Index(programStateOrder, b) {
		return a
	}
	return b
}

// programStateOrder is how two readings of one flaw in one program meet: unknown says the advisory
// or the program could not be read, which no other line of the same output changes, except a
// function that was found.
var programStateOrder = []programState{programAbsent, programUnknown, programPresent}

// joinProgramStates is the verdict on one flaw across an image, given every program in it linked
// with the flaw's module at that version. flaws are the flaw under each identifier it is known by.
//
// An image's finding names the image and not a program, so one finding stands for all of them.
// Present in any is present. Absent needs every one of them read and lacking the function: a
// program that was not read, or for which govulncheck gave no answer about this advisory, could be
// the one that contains it.
func joinProgramStates(programs []goProgram, flaws []programFlaw) programState {
	if len(programs) == 0 {
		return programUnknown
	}
	out := programAbsent
	for _, p := range programs {
		state := programState("")
		for _, flaw := range flaws {
			if got, ok := p.States[flaw]; ok {
				state = strongerProgramState(state, got)
			}
		}
		switch state {
		case programPresent:
			return programPresent
		case programAbsent:
		default:
			out = programUnknown
		}
	}
	return out
}

// newProgramFlaw is a flaw's key, the same whichever tool wrote the module and the version: a
// package URL may lowercase a module's path.
func newProgramFlaw(module, version, id string) programFlaw {
	return programFlaw{strings.ToLower(module), bareGoVersion(version), id}
}

// bareGoVersion is a module version without its leading v, which Trivy and govulncheck do not
// always agree on for the standard library.
func bareGoVersion(v string) string { return strings.TrimPrefix(v, "v") }

// listsGoFunctions reports whether govulncheck can list the functions of the program at file, by
// the test it makes itself: a symbol table, and the table of functions beside it.
//
// Only ELF, because the programs come out of Linux images. Anything else is an error, and the
// caller says the program was not read.
func listsGoFunctions(file string) (bool, error) {
	f, err := elf.Open(file)
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Symbols(); errors.Is(err, elf.ErrNoSymbols) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return slices.ContainsFunc(f.Sections, func(s *elf.Section) bool {
		return s.Name == ".gopclntab" || s.Name == ".data.rel.ro.gopclntab"
	}), nil
}
