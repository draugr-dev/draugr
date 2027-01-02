package saga

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// WriteAdditions writes into a descriptor or fragment what a merge added to it, and returns the
// updated document.
//
// data is the file as somebody wrote it. before and after are the same document rendered by Marshal
// with its fragments merged in, either side of the merge, so their difference is what the merge
// added. Only that difference is written. A value a fragment supplies is in both, so it stays in the
// fragment's own file, where its owner can still change it. A component a fragment declares gains an
// entry holding its name and what was added to it, and nothing the fragment already says.
//
// The file is a person's, so it is edited as text, as WriteClassifications does: comments, blank
// lines and ${{ VAR }} tokens stay where they were. A comment on a value in after is written beside
// it. Where the document leaves no line to add to, such as a list written as `[a, b]`, it is encoded
// again from its parsed form, which keeps the comments and not the spacing.
func WriteAdditions(data, before, after []byte) ([]byte, error) {
	var doc, own, was, now yaml.Node
	for _, p := range []struct {
		from []byte
		into *yaml.Node
	}{{data, &doc}, {data, &own}, {before, &was}, {after, &now}} {
		if err := yaml.Unmarshal(p.from, p.into); err != nil {
			return nil, fmt.Errorf("parse saga: %w", err)
		}
	}
	if len(now.Content) == 0 {
		return data, nil
	}
	if len(doc.Content) == 0 {
		// Nothing but comments, if that: what was added is the whole document.
		return joinDocuments(data, after), nil
	}
	// The values to match entries on are the ones the merge saw, which has ${{ VAR }} replaced.
	if _, err := substitute(&own, "saga"); err != nil {
		return nil, err
	}

	g := &grafter{lines: strings.SplitAfter(string(data), "\n"), addedAfter: map[*yaml.Node]int{}, asText: true}
	if err := g.mapping(doc.Content[0], own.Content[0], root(&was), root(&now)); err != nil {
		return nil, err
	}
	if !g.changed {
		return data, nil
	}
	if g.asText {
		// Read back before it is trusted. An edit that landed inside a quoted value spanning lines
		// either fails to parse or says something else, and the parsed form is always right.
		out := applyLineEdits(data, g.edits)
		var got yaml.Node
		if err := yaml.Unmarshal(out, &got); err == nil && sameValue(&got, &doc) {
			return out, nil
		}
	}
	return Marshal(&doc)
}

// joinDocuments appends added to a file that holds no value, keeping the comments it does hold.
func joinDocuments(data, added []byte) []byte {
	if len(strings.TrimSpace(string(data))) == 0 {
		return added
	}
	return append([]byte(strings.TrimRight(string(data), "\r\n")+"\n"), added...)
}

// root is a document's top node, or nil for an empty document.
func root(doc *yaml.Node) *yaml.Node {
	if len(doc.Content) == 0 {
		return nil
	}
	return doc.Content[0]
}

// grafter carries one WriteAdditions: the parsed document is changed as it goes, and each change is
// recorded as an edit to the file's lines for as long as every one of them has such an edit.
type grafter struct {
	lines []string
	edits []lineEdit
	// addedAfter is the line each node this merge added was written after, since an added node has no
	// line in the file and the next addition may belong right behind it.
	addedAfter map[*yaml.Node]int
	changed    bool
	// asText is cleared by the first change that has no line of its own to edit.
	asText bool
}

// errShape reports two parses of one file that do not line up, which would put a value in the wrong
// entry.
var errShape = errors.New("the descriptor does not have the shape Draugr read; nothing was written")

// mapping writes into doc the keys was lacks or holds differently from now. own is doc with its
// variables substituted, and has the same shape.
func (g *grafter) mapping(doc, own, was, now *yaml.Node) error {
	if doc.Kind != yaml.MappingNode || own.Kind != yaml.MappingNode || now == nil || now.Kind != yaml.MappingNode {
		return errShape
	}
	// Lists and mappings that are there are added to first: their last line can be this mapping's
	// last line too, and what is nested has to be written above what follows it.
	var missing []int
	for i := 0; i+1 < len(now.Content); i += 2 {
		key, want := now.Content[i].Value, now.Content[i+1]
		had := mappingValue(was, key)
		if sameValue(had, want) {
			continue
		}
		at, ownAt := valueFor(doc, key), valueFor(own, key)
		if at == nil {
			missing = append(missing, i)
			continue
		}
		if ownAt == nil {
			return errShape
		}
		at = g.unshared(doc, at)
		if err := g.value(at, resolveAlias(ownAt), had, want); err != nil {
			return err
		}
	}
	for _, i := range missing {
		key, want := now.Content[i].Value, now.Content[i+1]
		if add := additionTo(mappingValue(was, key), want); add != nil {
			g.addKey(doc, key, add)
		}
	}
	if was != nil {
		for i := 0; i+1 < len(was.Content); i += 2 {
			if key := was.Content[i].Value; mappingValue(now, key) == nil && mappingValue(doc, key) != nil {
				g.removeKey(doc, key)
			}
		}
	}
	return nil
}

// value writes into an existing value what now holds beyond was.
func (g *grafter) value(doc, own, was, now *yaml.Node) error {
	switch now.Kind {
	case yaml.MappingNode:
		return g.mapping(doc, own, was, now)
	case yaml.SequenceNode:
		return g.sequence(doc, own, was, now)
	default:
		if doc.Kind != yaml.ScalarNode {
			return errShape
		}
		g.edits = append(g.edits, lineEdit{line: doc.Line, column: doc.Column, value: now.Value})
		doc.Value, doc.Tag, doc.Style = now.Value, now.Tag, 0
		g.changed = true
		return nil
	}
}

// sequence writes into doc the entries now holds beyond was. A merge keeps the order of what was
// there and appends, so an entry's place in was is its place in now.
func (g *grafter) sequence(doc, own, was, now *yaml.Node) error {
	if doc.Kind != yaml.SequenceNode || own.Kind != yaml.SequenceNode || len(doc.Content) != len(own.Content) {
		return errShape
	}
	var appended []*yaml.Node
	for i, want := range now.Content {
		var had *yaml.Node
		if was != nil && i < len(was.Content) {
			had = was.Content[i]
		}
		if sameValue(had, want) {
			continue
		}
		if had != nil {
			id := entryID(had)
			at := slices.IndexFunc(own.Content, func(n *yaml.Node) bool { return entryID(resolveAlias(n)) == id })
			if at >= 0 {
				if doc.Content[at].Kind == yaml.AliasNode {
					doc.Content[at] = g.copied(doc.Content[at])
				}
				if err := g.value(doc.Content[at], resolveAlias(own.Content[at]), had, want); err != nil {
					return err
				}
				continue
			}
		}
		appended = append(appended, entryAddition(had, want))
	}
	for _, item := range appended {
		g.appendItem(doc, item)
	}
	return nil
}

// additionTo is what now holds beyond was, as a value of its own. Nil where that is nothing.
func additionTo(was, now *yaml.Node) *yaml.Node {
	if was == nil || was.Kind != now.Kind || now.Kind == yaml.ScalarNode {
		return now
	}
	out := &yaml.Node{Kind: now.Kind, Tag: now.Tag}
	if now.Kind == yaml.SequenceNode {
		for i, want := range now.Content {
			if i >= len(was.Content) {
				out.Content = append(out.Content, want)
			} else if !sameValue(was.Content[i], want) {
				out.Content = append(out.Content, entryAddition(was.Content[i], want))
			}
		}
	} else {
		for i := 0; i+1 < len(now.Content); i += 2 {
			had := mappingValue(was, now.Content[i].Value)
			if sameValue(had, now.Content[i+1]) {
				continue
			}
			if add := additionTo(had, now.Content[i+1]); add != nil {
				out.Content = append(out.Content, now.Content[i], add)
			}
		}
	}
	if len(out.Content) == 0 {
		return nil
	}
	return out
}

// entryAddition is a list entry holding what now adds to was, with the keys that say which entry it
// is, so merging it with was gives now. A new entry is now itself.
func entryAddition(was, now *yaml.Node) *yaml.Node {
	if was == nil || now.Kind != yaml.MappingNode {
		return now
	}
	out := &yaml.Node{Kind: yaml.MappingNode, Tag: now.Tag}
	ids := entryKeys(now)
	for i := 0; i+1 < len(now.Content); i += 2 {
		key, want := now.Content[i], now.Content[i+1]
		if slices.Contains(ids, key.Value) {
			out.Content = append(out.Content, key, want)
			continue
		}
		had := mappingValue(was, key.Value)
		if sameValue(had, want) {
			continue
		}
		if add := additionTo(had, want); add != nil {
			out.Content = append(out.Content, key, add)
		}
	}
	return out
}

// entryKeys names the keys that say which entry of a list a mapping is, as the merge matches them:
// an image by its reference, a repository by its url and revision, a host by its url, a cluster or an
// account by its name, and a component or a signer by its own.
func entryKeys(n *yaml.Node) []string {
	for _, keys := range [][]string{{"image"}, {"cluster"}, {"account"}, {"url", "revision"}, {"name"}} {
		if mappingValue(n, keys[0]) != nil {
			return keys
		}
	}
	return nil
}

// entryID is an entry's identity within its list.
func entryID(n *yaml.Node) string {
	if n.Kind != yaml.MappingNode {
		return n.Value
	}
	var b strings.Builder
	for _, k := range entryKeys(n) {
		b.WriteString(k + "\x00")
		if v := mappingValue(n, k); v != nil {
			b.WriteString(resolveAlias(v).Value)
		}
		b.WriteString("\x00")
	}
	return b.String()
}

// valueFor is the value under key, reading the older spelling `controllers:` where a descriptor still
// uses it, so an addition to the controls goes where the others are.
func valueFor(m *yaml.Node, key string) *yaml.Node {
	if v := mappingValue(m, key); v != nil || key != "controls" {
		return v
	}
	return mappingValue(m, "controllers")
}

// unshared is the value to edit for one of m's keys. A value written as a YAML alias belongs to
// every place that names it, so it is copied here before it changes.
func (g *grafter) unshared(m, value *yaml.Node) *yaml.Node {
	if value.Kind != yaml.AliasNode {
		return value
	}
	own := g.copied(value)
	for i := 1; i < len(m.Content); i += 2 {
		if m.Content[i] == value {
			m.Content[i] = own
		}
	}
	return own
}

// copied is a copy of what an alias names, which has no lines of its own.
func (g *grafter) copied(alias *yaml.Node) *yaml.Node {
	g.asText = false
	return detached(resolveAlias(alias))
}

// detached is a copy of n that names no anchor and no line, so it is not taken for something the
// document holds.
func detached(n *yaml.Node) *yaml.Node {
	c := *n
	c.Anchor, c.Line, c.Column = "", 0, 0
	c.Content = make([]*yaml.Node, len(n.Content))
	for i, child := range n.Content {
		c.Content[i] = detached(child)
	}
	return &c
}

// keyBefore is the key a component's classification is written after, in the order `draugr classify`
// writes them. Any other key goes at the end of its mapping.
var keyBefore = map[string][]string{
	"exposure":    {"name"},
	"criticality": {"exposure", "name"},
	"builtBy":     {"criticality", "exposure", "name"},
}

// addKey adds a key m does not have.
func (g *grafter) addKey(m *yaml.Node, key string, value *yaml.Node) {
	g.changed = true
	at := len(m.Content)
	for _, k := range keyBefore[key] {
		if i := slices.IndexFunc(m.Content, func(n *yaml.Node) bool { return n.Value == k }); i >= 0 && i%2 == 0 {
			at = i + 2
			break
		}
	}
	pair := []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, detached(value)}
	if m.Style&yaml.FlowStyle != 0 || len(m.Content) == 0 {
		g.asText = false
	} else if g.asText {
		line := g.lastLine(m.Content[at-1])
		g.addedAfter[pair[1]] = line
		g.insert(line, m.Content[0].Column-1, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: pair})
	}
	m.Content = slices.Insert(m.Content, at, pair...)
}

// appendItem adds an entry to the end of a list.
func (g *grafter) appendItem(seq, item *yaml.Node) {
	g.changed = true
	item = detached(item)
	empty := len(seq.Content) == 0
	if empty {
		// `components: []` says there are none yet, not how to lay them out.
		seq.Style &^= yaml.FlowStyle
	}
	if empty || seq.Style&yaml.FlowStyle != 0 {
		g.asText = false
	} else if g.asText {
		// A list's own column is its first dash, which is under its key in some files and indented
		// in others.
		line := g.lastLine(seq.Content[len(seq.Content)-1])
		g.addedAfter[item] = line
		g.insert(line, seq.Column-1, &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: []*yaml.Node{item}})
	}
	seq.Content = append(seq.Content, item)
}

// removeKey drops a key the merge cleared, as a cluster's namespaces are when a survey covers all of it.
func (g *grafter) removeKey(m *yaml.Node, key string) {
	g.changed, g.asText = true, false
	i := slices.IndexFunc(m.Content, func(n *yaml.Node) bool { return n.Value == key })
	m.Content = slices.Delete(m.Content, i, i+2)
}

// insert records node as lines added after line, indented by indent.
func (g *grafter) insert(line, indent int, node *yaml.Node) {
	out, err := Marshal(node)
	if err != nil {
		g.asText = false
		return
	}
	for _, l := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		if l != "" {
			l = strings.Repeat(" ", indent) + l
		}
		g.edits = append(g.edits, lineEdit{line: line, insert: l})
	}
}

// lastLine is the last line a node is written on, or the line one the merge added goes after.
func (g *grafter) lastLine(n *yaml.Node) int {
	last := n
	for {
		if line, ok := g.addedAfter[last]; ok {
			return line
		}
		if len(last.Content) == 0 {
			break
		}
		last = last.Content[len(last.Content)-1]
	}
	line := last.Line
	if last.Style&(yaml.LiteralStyle|yaml.FoldedStyle) == 0 {
		return line
	}
	// A block of text runs on for as long as its lines are indented past the one that opens it.
	indent := indentOf(g.lines[line-1])
	for i := line; i < len(g.lines); i++ {
		if strings.TrimSpace(g.lines[i]) == "" {
			continue
		}
		if indentOf(g.lines[i]) <= indent {
			break
		}
		line = i + 1
	}
	return line
}

// indentOf is how many spaces a line starts with.
func indentOf(line string) int { return len(line) - len(strings.TrimLeft(line, " ")) }

// sameValue reports whether two nodes hold the same value, whatever their style, comments and key
// order. Nil equals only nil.
func sameValue(a, b *yaml.Node) bool {
	if a == nil || b == nil {
		return a == b
	}
	a, b = resolveAlias(a), resolveAlias(b)
	if a.Kind != b.Kind || len(a.Content) != len(b.Content) {
		return false
	}
	switch a.Kind {
	case yaml.ScalarNode:
		return a.Value == b.Value && a.ShortTag() == b.ShortTag()
	case yaml.MappingNode:
		for i := 0; i+1 < len(a.Content); i += 2 {
			if !sameValue(a.Content[i+1], mappingValue(b, a.Content[i].Value)) {
				return false
			}
		}
		return true
	default:
		for i := range a.Content {
			if !sameValue(a.Content[i], b.Content[i]) {
				return false
			}
		}
		return true
	}
}
