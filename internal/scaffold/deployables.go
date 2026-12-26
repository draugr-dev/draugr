package scaffold

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/draugr-dev/draugr/internal/inventory"
)

// Deployable is one thing a tree builds or deploys: a Dockerfile, a Compose service with a build,
// or a Kubernetes workload. `draugr init --per-deployable` writes a component for each, because
// exposure and criticality describe what runs, and a repository holding a public website and an
// internal job has a different answer for each.
type Deployable struct {
	// By names what deploys it: the Dockerfile or Compose service that builds it, then each
	// Kubernetes workload that runs its image.
	By []string
	// Source is the file that declares it, which orders the components.
	Source string
	// Context is the directory its image is built from, "." for the whole tree, and empty for a
	// workload whose image nothing in the tree builds.
	Context string
	// Paths are what its component's repository is scoped to: the context, the dependency files of a
	// module the context sits inside, and a Dockerfile kept outside the context. Empty where the
	// context is the whole tree or there is none.
	Paths []string
	// Images are the images it runs, where the tree names them.
	Images []string
	// Files are the files in the tree that declare it.
	Files []string
	// external marks a workload whose image no Dockerfile in the tree builds.
	external bool
	// short and long are the names its component may take: short where no other component wants
	// it, long where one does.
	short, long string
}

// DeployedBy is what deploys it, as `draugr classify` names it.
func (d Deployable) DeployedBy() string {
	return strings.Join(d.By, " · ")
}

// deployedByPrefix opens the comment init writes beside a component's name, which DeployedBy reads
// back for classify.
const deployedByPrefix = "deployed by "

// rootDeployedBy is the comment on the root component of a per-deployable scaffold.
const rootDeployedBy = deployedByPrefix + "nothing init found · the source no deployable here builds from"

// externalImage is the comment on an image no Dockerfile in the tree builds.
const externalImage = "no Dockerfile in this tree builds it · add builtBy: upstream if somebody else publishes it"

// workloadKinds are the Kubernetes kinds that run a pod template.
var workloadKinds = []string{"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}

// ReadDeployables reads the Dockerfiles, Compose files and Kubernetes manifests of the tree at
// root, and returns what it builds and deploys, ordered by the file declaring each, with a note for
// each one left out and why.
//
// A Compose service with a build is a deployable, and the Dockerfile it builds is part of it rather
// than one of its own. Two services built from one Dockerfile are two, since each runs on its own.
// A Kubernetes workload whose image is one a deployable builds joins it: matched by the image a
// Compose service names, or by the last element of the image's repository against the name a
// deployable with no image name takes. Any other workload is a deployable of its own, with its image
// and no source.
//
// Files under a directory of docs, examples or tests are left out, since nothing there is deployed.
func ReadDeployables(root string, t inventory.Tree) ([]Deployable, []string) {
	var built []Deployable
	var notes []string
	fromDockerfile := map[string]bool{}
	// A service named in two Compose files in one directory, a compose.yaml and its override, is
	// one service: the first file read describes it, and a later one names its image where the
	// first does not.
	service := map[string]int{}
	skipped := 0
	for _, f := range t.Compose {
		if insideAny(f, t.NonShipping) {
			skipped++
			continue
		}
		services, note := composeDeployables(root, t, f)
		for _, s := range services {
			fromDockerfile[s.dockerfile] = true
			key := path.Dir(f) + "\x00" + s.name
			if i, seen := service[key]; seen {
				if len(built[i].Images) == 0 {
					built[i].Images = s.Images
				}
				continue
			}
			service[key] = len(built)
			built = append(built, s.Deployable)
		}
		notes = append(notes, note...)
	}
	for _, f := range t.Dockerfiles {
		if insideAny(f, t.NonShipping) {
			skipped++
			continue
		}
		if fromDockerfile[f] {
			continue
		}
		ctx := path.Dir(f)
		built = append(built, Deployable{
			By:      []string{"Dockerfile " + OneLine(f)},
			Source:  f,
			Context: ctx,
			Paths:   sourcePaths(root, t, ctx, f),
			Files:   []string{f},
			short:   dockerfileName(f, false),
			long:    dockerfileName(f, true),
		})
	}
	slices.SortStableFunc(built, func(a, b Deployable) int { return strings.Compare(a.Source, b.Source) })

	var running []Deployable
	for _, f := range t.Kubernetes {
		if insideAny(f, t.NonShipping) {
			skipped++
			continue
		}
		workloads, note := readWorkloads(filepath.Join(root, filepath.FromSlash(f)), f)
		notes = append(notes, note...)
		for _, w := range workloads {
			by := "Kubernetes " + OneLine(w.kind) + " " + OneLine(w.name)
			if i := matchImage(built, w.images); i >= 0 {
				d := &built[i]
				d.By = append(d.By, by)
				d.Files = append(d.Files, f)
				for _, img := range w.images {
					if !slices.Contains(d.Images, img) {
						d.Images = append(d.Images, img)
					}
				}
				continue
			}
			running = append(running, Deployable{
				By:       []string{by},
				Source:   f,
				Images:   w.images,
				Files:    []string{f},
				external: true,
				short:    ProjectName(w.name),
				long:     ProjectName(strings.ToLower(w.kind) + "-" + w.name),
			})
		}
	}
	if skipped > 0 {
		notes = append(notes, fmt.Sprintf("%d Dockerfile, Compose or Kubernetes files under docs, examples or tests · left out", skipped))
	}
	out := append(built, running...)
	slices.SortStableFunc(out, func(a, b Deployable) int { return strings.Compare(a.Source, b.Source) })
	slices.Sort(notes)
	return out, notes
}

// insideAny reports whether rel is beneath one of dirs.
func insideAny(rel string, dirs []string) bool {
	for _, d := range dirs {
		if strings.HasPrefix(rel, d+"/") {
			return true
		}
	}
	return false
}

// composeService is a Compose service init reads: what it builds and the image it names.
type composeService struct {
	Build yaml.Node `yaml:"build"`
	Image string    `yaml:"image"`
}

// composeBuild is a service's build in its long form.
type composeBuild struct {
	Context    string `yaml:"context"`
	Dockerfile string `yaml:"dockerfile"`
}

// builtService is a Compose service's deployable, its name and the Dockerfile it builds.
type builtService struct {
	Deployable
	name, dockerfile string
}

// composeDeployables reads the services with a build in the Compose file at rel.
func composeDeployables(root string, t inventory.Tree, rel string) ([]builtService, []string) {
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) // #nosec G304 -- a file the walk of root found
	var doc struct {
		Services yaml.Node `yaml:"services"`
	}
	if err == nil {
		err = yaml.Unmarshal(data, &doc)
	}
	if err != nil {
		return nil, []string{OneLine(rel) + " is not YAML init can read · its services are left out"}
	}
	var out []builtService
	var notes []string
	svcs := doc.Services
	for i := 0; svcs.Kind == yaml.MappingNode && i+1 < len(svcs.Content); i += 2 {
		name := svcs.Content[i].Value
		var svc composeService
		if svcs.Content[i+1].Decode(&svc) != nil || svc.Build.Kind == 0 {
			continue
		}
		var b composeBuild
		if svc.Build.Kind == yaml.ScalarNode {
			b.Context = svc.Build.Value
		} else if svc.Build.Decode(&b) != nil {
			continue
		}
		where := OneLine(rel) + " service " + OneLine(name)
		if b.Context == "" {
			b.Context = "."
		}
		if strings.Contains(b.Context, "://") || strings.HasPrefix(b.Context, "git@") {
			notes = append(notes, where+" builds from "+OneLine(b.Context)+", not this tree · left out")
			continue
		}
		ctx := path.Clean(path.Join(path.Dir(rel), filepath.ToSlash(b.Context)))
		if path.IsAbs(b.Context) || ctx == ".." || strings.HasPrefix(ctx, "../") {
			notes = append(notes, where+" builds from outside this tree · left out")
			continue
		}
		if info, err := os.Stat(filepath.Join(root, filepath.FromSlash(ctx))); err != nil || !info.IsDir() {
			notes = append(notes, where+" builds from "+OneLine(ctx)+", which this tree does not hold · left out")
			continue
		}
		if b.Dockerfile == "" {
			b.Dockerfile = "Dockerfile"
		}
		dockerfile := path.Clean(path.Join(ctx, filepath.ToSlash(b.Dockerfile)))
		files := []string{rel}
		if slices.Contains(t.Dockerfiles, dockerfile) {
			files = append(files, dockerfile)
		} else {
			dockerfile = ""
		}
		var images []string
		if knownImage(svc.Image) {
			images = []string{svc.Image}
		}
		long := "compose-" + name
		if dir := path.Dir(rel); dir != "." {
			long = dir + "-" + name
		}
		out = append(out, builtService{
			Deployable: Deployable{
				By:      []string{"Compose service " + OneLine(name)},
				Source:  rel,
				Context: ctx,
				Paths:   sourcePaths(root, t, ctx, dockerfile),
				Images:  images,
				Files:   files,
				short:   ProjectName(name),
				long:    ProjectName(long),
			},
			name:       name,
			dockerfile: dockerfile,
		})
	}
	return out, notes
}

// workload is a Kubernetes workload and the images its pod runs.
type workload struct {
	kind, name string
	images     []string
}

// podSpec holds the containers of a pod.
type podSpec struct {
	InitContainers []struct {
		Image string `yaml:"image"`
	} `yaml:"initContainers"`
	Containers []struct {
		Image string `yaml:"image"`
	} `yaml:"containers"`
}

// workloadSpec is the spec of a workload: a pod template, or for a CronJob a job template holding one.
type workloadSpec struct {
	Template struct {
		Spec podSpec `yaml:"spec"`
	} `yaml:"template"`
	JobTemplate *struct {
		Spec workloadSpec `yaml:"spec"`
	} `yaml:"jobTemplate"`
}

// pod is the pod spec a workload runs.
func (s workloadSpec) pod() podSpec {
	if s.JobTemplate != nil {
		return s.JobTemplate.Spec.Template.Spec
	}
	return s.Template.Spec
}

// readWorkloads reads the workloads in the manifest at file, rel being its path in the tree.
func readWorkloads(file, rel string) ([]workload, []string) {
	data, err := os.ReadFile(file) // #nosec G304 -- a file the walk of the tree found
	if err != nil {
		return nil, []string{OneLine(rel) + " is not YAML init can read · its workloads are left out"}
	}
	var out []workload
	var notes []string
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var obj struct {
			Kind     string `yaml:"kind"`
			Metadata struct {
				Name string `yaml:"name"`
			} `yaml:"metadata"`
			Spec workloadSpec `yaml:"spec"`
		}
		err := dec.Decode(&obj)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			notes = append(notes, OneLine(rel)+" is not YAML init can read · its workloads are left out")
			break
		}
		if !slices.Contains(workloadKinds, obj.Kind) {
			continue
		}
		pod := obj.Spec.pod()
		var images []string
		for _, c := range append(pod.InitContainers, pod.Containers...) {
			if knownImage(c.Image) && !slices.Contains(images, c.Image) {
				images = append(images, c.Image)
			}
		}
		if len(images) == 0 {
			notes = append(notes, OneLine(rel)+" "+OneLine(obj.Kind)+" "+OneLine(obj.Metadata.Name)+
				" names no image init can read · left out")
			continue
		}
		out = append(out, workload{kind: obj.Kind, name: obj.Metadata.Name, images: images})
	}
	return out, notes
}

// knownImage reports whether s names an image as written, rather than through a variable or a
// template a tool fills in later.
func knownImage(s string) bool {
	return s != "" && !strings.ContainsAny(s, "${} \t")
}

// repository is an image reference without its tag or digest.
func repository(image string) string {
	if at := strings.Index(image, "@"); at >= 0 {
		image = image[:at]
	}
	if colon := strings.LastIndex(image, ":"); colon > strings.LastIndex(image, "/") {
		image = image[:colon]
	}
	return image
}

// matchImage is the first deployable in built whose image is one of images, or -1. A deployable
// that names its images matches on the repository; one that names none matches on its name against
// the last element of an image's repository.
func matchImage(built []Deployable, images []string) int {
	for i, d := range built {
		for _, img := range images {
			repo := repository(img)
			if len(d.Images) == 0 && ProjectName(path.Base(repo)) == d.short {
				return i
			}
			for _, own := range d.Images {
				if repository(own) == repo {
					return i
				}
			}
		}
	}
	return -1
}

// dockerfileName is the name a Dockerfile's component takes: its directory's, and the part of the
// file's name beside the word Dockerfile, as in Dockerfile.job or job.Dockerfile. long gives the
// directory's whole path rather than its last element.
func dockerfileName(f string, long bool) string {
	dir, base := path.Dir(f), path.Base(f)
	variant := ""
	for _, word := range []string{"dockerfile", "containerfile"} {
		lower := strings.ToLower(base)
		switch {
		case strings.HasPrefix(lower, word+"."):
			variant = base[len(word)+1:]
		case strings.HasSuffix(lower, "."+word):
			variant = base[:len(base)-len(word)-1]
		}
	}
	name := dir
	if !long {
		name = path.Base(dir)
	}
	switch {
	case dir == "." && variant == "":
		return ""
	case dir == ".":
		return ProjectName(variant)
	case variant == "":
		return ProjectName(name)
	}
	return ProjectName(name + "-" + variant)
}

// sourcePaths are the paths a deployable built from ctx is scoped to: none for the whole tree, and
// otherwise ctx, the dependency files of the module ctx sits inside where that module is above it,
// and the Dockerfile where it is outside ctx.
//
// The module's dependency files are what two deployables built from one go.mod share. Each names
// them, so each component's scan reads the module's dependencies and ranks their findings by its
// own answers, and Go analysis of the module reaches each the way it does any two components
// naming one go.mod.
func sourcePaths(root string, t inventory.Tree, ctx, dockerfile string) []string {
	if ctx == "." {
		return nil
	}
	out := []string{ctx}
	module := ctx
	if !slices.Contains(t.Parts, ctx) {
		module = owner(ctx, t.Parts)
	}
	if module != ctx {
		var manifests []string
		for _, f := range t.Dependencies {
			if path.Dir(f.Path) == module {
				manifests = append(manifests, f.Path)
			}
		}
		if slices.Contains(t.Go, module) {
			manifests = append(manifests, path.Join(module, "go.mod"))
			sum := path.Join(module, "go.sum")
			if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(sum))); err == nil {
				manifests = append(manifests, sum)
			}
		}
		slices.Sort(manifests)
		out = append(out, slices.Compact(manifests)...)
	}
	if dockerfile != "" && !strings.HasPrefix(dockerfile, ctx+"/") {
		out = append(out, dockerfile)
	}
	return out
}

// deployableNames names each deployable's component: its short name, its long name where another
// component wants the short one, and the long name numbered in order where that collides too.
// reserved is a name already taken, the root component's.
func deployableNames(ds []Deployable, reserved, project string) []string {
	short := make([]string, len(ds))
	count := map[string]int{}
	if reserved != "" {
		count[reserved]++
	}
	for i, d := range ds {
		short[i] = d.short
		if short[i] == "" {
			short[i] = project
		}
		count[short[i]]++
	}
	out := make([]string, len(ds))
	taken := map[string]bool{reserved: reserved != ""}
	for i, d := range ds {
		n := short[i]
		if count[n] > 1 && d.long != "" {
			n = d.long
		}
		base := n
		for k := 2; taken[n]; k++ {
			n = fmt.Sprintf("%s-%d", base, k)
		}
		taken[n] = true
		out[i] = n
	}
	return out
}

// hostsFor are the files that say a component serves something, and the OpenAPI documents among
// them.
type hostsFor struct{ serves, openAPI []string }

// assignHosts gives each file that says something is served to one component: the deployable it
// declares, or the component whose context holds it. root says whether the root component is
// written; the first entry returned is the root's.
func assignHosts(t inventory.Tree, ds []Deployable, ctxs []string, root bool) (hostsFor, []hostsFor) {
	var rootHosts hostsFor
	each := make([]hostsFor, len(ds))
	byContext := func(f string) *hostsFor {
		c := owner(f, ctxs)
		if c == "." && root {
			return &rootHosts
		}
		for i, d := range ds {
			if d.Context == c {
				return &each[i]
			}
		}
		return &rootHosts
	}
	for _, f := range t.OpenAPI {
		h := byContext(f)
		h.openAPI = append(h.openAPI, f)
		h.serves = append(h.serves, f)
	}
	for _, f := range t.Serves {
		h := (*hostsFor)(nil)
		for i, d := range ds {
			if slices.Contains(d.Files, f) {
				h = &each[i]
				break
			}
		}
		if h == nil {
			h = byContext(f)
		}
		h.serves = append(h.serves, f)
	}
	return rootHosts, each
}

// SagaDeployables renders a starter Saga with a component for each deployable, beside a root
// component for the source none of them builds from, with url as the repository of every component.
// With no deployables it is the scaffold plain init writes.
//
// A deployable built from the whole tree leaves nothing for a root component, so none is written,
// and what it would carry goes on the deployables built from the root.
func SagaDeployables(t inventory.Tree, ds []Deployable, project, url string) string {
	if len(ds) == 0 {
		return SagaAt(t, project, false, url)
	}
	var b strings.Builder
	writeHead(&b, project)
	var ctxs []string
	whole := false
	for _, d := range ds {
		switch d.Context {
		case "":
		case ".":
			whole = true
		default:
			if !slices.Contains(ctxs, d.Context) {
				ctxs = append(ctxs, d.Context)
			}
		}
	}
	slices.Sort(ctxs)
	reserved := ""
	if !whole {
		reserved = project
	}
	names := deployableNames(ds, reserved, project)
	rootHosts, hosts := assignHosts(t, ds, ctxs, !whole)
	if !whole {
		fmt.Fprintf(&b, "  - name: %s   # %s\n    repositories:\n      - url: %s\n", Scalar(project), rootDeployedBy, Scalar(url))
		writeIgnore(&b, topParts(ctxs), ownedNonShipping(t.NonShipping, ".", ctxs))
		writeUnresolvedFor(&b, t.Unresolved, ".", ctxs)
		writeImports(&b, ownedSARIF(t.SARIF, ".", ctxs), url)
		writeHostsStub(&b, rootHosts.serves, rootHosts.openAPI)
	}
	for i, d := range ds {
		fmt.Fprintf(&b, "  - name: %s   # %s%s\n", Scalar(names[i]), deployedByPrefix, d.DeployedBy())
		if d.Context != "" {
			fmt.Fprintf(&b, "    repositories:\n      - url: %s\n", Scalar(url))
			if len(d.Paths) > 0 {
				quoted := make([]string, len(d.Paths))
				for j, p := range d.Paths {
					quoted[j] = Scalar(p)
				}
				fmt.Fprintf(&b, "        paths: [%s]\n", strings.Join(quoted, ", "))
			}
			writeIgnore(&b, nil, ownedNonShipping(t.NonShipping, d.Context, ctxs))
			writeUnresolvedFor(&b, t.Unresolved, d.Context, ctxs)
			writeImports(&b, ownedSARIF(t.SARIF, d.Context, ctxs), url)
		}
		writeImages(&b, d, names[i])
		writeHostsStub(&b, hosts[i].serves, hosts[i].openAPI)
	}
	return b.String()
}

// writeImages writes the images a deployable runs, where the tree names them, and otherwise the
// commented stub a Dockerfile's component is offered.
func writeImages(b *strings.Builder, d Deployable, name string) {
	if len(d.Images) == 0 {
		writeImageStub(b, name)
		return
	}
	b.WriteString("    images:             # container CVEs, with config.controls.images: {enabled: true}\n")
	for _, img := range d.Images {
		line := "      - image: " + Scalar(img)
		if d.external {
			line += "   # " + externalImage
		}
		b.WriteString(line + "\n")
	}
}

// DeployedBy reads back, for each component of a descriptor init --per-deployable wrote, what
// deploys it: the comment beside its name. A component whose name carries no such comment is left
// out, and so is everything in a document that is not YAML.
func DeployedBy(data []byte) map[string]string {
	out := map[string]string{}
	var doc yaml.Node
	if yaml.Unmarshal(data, &doc) != nil || len(doc.Content) == 0 {
		return out
	}
	comps := mappingEntry(doc.Content[0], "components")
	if comps == nil || comps.Kind != yaml.SequenceNode {
		return out
	}
	for _, c := range comps.Content {
		name := mappingEntry(c, "name")
		if name == nil {
			continue
		}
		comment := strings.TrimSpace(strings.TrimPrefix(name.LineComment, "#"))
		if strings.HasPrefix(comment, deployedByPrefix) {
			out[name.Value] = comment
		}
	}
	return out
}

// mappingEntry is the value under key in a mapping node, or nil.
func mappingEntry(n *yaml.Node, key string) *yaml.Node {
	if n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}
