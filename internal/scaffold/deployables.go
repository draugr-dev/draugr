package scaffold

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/draugr-dev/draugr/internal/git"
	"github.com/draugr-dev/draugr/internal/inventory"
	"github.com/draugr-dev/draugr/internal/manifests"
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
	// Paths are the source it builds from: the context, the dependency files of a module the context
	// sits inside, and a Dockerfile kept outside the context. Empty where the context is the whole
	// tree or there is none. SagaDeployables adds the Go code of the module no build context holds.
	Paths []string
	// Images are the images it runs, where the tree names them.
	Images []string
	// Files are the files in the tree that declare it.
	Files []string
	// external marks a workload whose image no Dockerfile in the tree builds.
	external bool
	// dockerfile is the Dockerfile that builds it, empty for a workload nothing here builds.
	dockerfile string
	// profiles are the Compose profiles its service is assigned, which a plain docker compose up
	// leaves out.
	profiles []string
	// caution says why it may not be deployed, where the file declaring it is named for CI, tests or
	// a base image, or sits in a tool's dot-directory. Empty where nothing suggests it.
	caution string
	// short and long are the names its component may take: short where no other component wants
	// it, long where one does.
	short, long string
}

// DeployedBy is what deploys it, as `draugr classify` names it, and why it may not be deployed at
// all where its file suggests so.
func (d Deployable) DeployedBy() string {
	by := strings.Join(d.By, " · ")
	if d.caution != "" {
		by += " · " + d.caution + " · delete this component if nothing deploys it"
	}
	return by
}

// devContainer is the directory a development container is declared in, by the Development
// Containers specification. Nothing in it is deployed: an editor or a CI job opens the tree in it.
const devContainer = ".devcontainer"

// mayNotDeploy says why the deployable declared in the file at rel may not be deployed, or "" where
// nothing in its path suggests so. A guess from names, so it is written beside the component for the
// reader to judge rather than acted on: a Dockerfile in `.docker/` is often the production one.
func mayNotDeploy(rel string) string {
	for _, seg := range strings.Split(path.Dir(rel), "/") {
		if strings.HasPrefix(seg, ".") && seg != "." && seg != ".." {
			return "may not be deployed: " + OneLine(seg) + "/ is a dot-directory, where a tool keeps its own files"
		}
	}
	base := path.Base(rel)
	if slices.Contains(nameWords(base), "base") && strings.Contains(strings.ToLower(base), "dockerfile") {
		return "may not be deployed: " + OneLine(base) + " is named as a base image that other Dockerfiles build FROM"
	}
	return ""
}

// baseCaution says why the Dockerfile at rel may not be deployed where its directory is named as a base
// image and another of dockerfiles builds FROM an image of that name, and "" otherwise.
//
// Both signs are needed. A directory named golang shares its name with the public image half the tree
// may build FROM, and one named knowledge-base only holds the word.
func baseCaution(root, rel string, dockerfiles []string) string {
	name := dockerfileName(rel, false)
	if !slices.Contains(nameWords(path.Base(path.Dir(rel))), "base") {
		return ""
	}
	for _, other := range dockerfiles {
		if other != rel && slices.Contains(fromNames(root, other), name) {
			return "may not be deployed: " + OneLine(other) + " builds FROM an image named " + name
		}
	}
	return ""
}

// fromNames are the names of the images the Dockerfile at rel builds FROM, each the last element of
// its repository written as a component's name is. A registry, namespace or tag given by a build
// argument is no part of it; a name given by one is left out, and so is an earlier stage of the file.
func fromNames(root, rel string) []string {
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) // #nosec G304 -- a file the walk of root found
	if err != nil {
		return nil
	}
	var names []string
	stages := map[string]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\\\n", " "), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || !strings.EqualFold(fields[0], "FROM") {
			continue
		}
		args := slices.DeleteFunc(fields[1:], func(f string) bool { return strings.HasPrefix(f, "--") })
		if len(args) == 0 {
			continue
		}
		if name := imageName(args[0]); !strings.Contains(name, "$") && !stages[strings.ToLower(args[0])] {
			names = append(names, ProjectName(name))
		}
		if len(args) >= 3 && strings.EqualFold(args[1], "as") {
			stages[strings.ToLower(args[2])] = true
		}
	}
	return names
}

// imageName is the last element of an image's repository, without its tag or digest.
func imageName(image string) string {
	name, _, _ := strings.Cut(path.Base(strings.SplitN(image, "@", 2)[0]), ":")
	return name
}

// profileCaution says why a Compose service assigned profiles may not be deployed: Compose starts
// it only when one of them is active, which a plain docker compose up leaves out.
func profileCaution(profiles []string) string {
	which := "profile " + OneLine(profiles[0])
	if len(profiles) > 1 {
		which = "one of profiles " + OneLine(strings.Join(profiles, ", "))
	}
	return "may not be deployed: docker compose up skips it unless " + which + " is active"
}

// notDeployedWords are the words in a Dockerfile's or Compose file's name that say what it builds is
// run by CI, tests or evaluations, as a directory of tests says of what is in it.
var notDeployedWords = []string{"ci", "test", "tests", "e2e", "eval", "evals"}

// nameWords are the words of a file name, split at dots, dashes and underscores, in lower case.
func nameWords(name string) []string {
	return strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return r == '.' || r == '-' || r == '_'
	})
}

// notDeployed says why the Dockerfile or Compose file at rel declares nothing deployed, or "" where
// it may: a file under .devcontainer declares a development container, and one named for CI, tests
// or evaluations builds what they run. Its build context is then on no deployable, so the root
// component keeps it and no finding in it is lost.
func notDeployed(rel string) string {
	if slices.Contains(strings.Split(path.Dir(rel), "/"), devContainer) {
		return "a development container is not deployed"
	}
	for _, word := range nameWords(path.Base(rel)) {
		if slices.Contains(notDeployedWords, word) {
			return "files named for CI, tests or evaluations are not deployed"
		}
	}
	return ""
}

// deployedByPrefix opens the comment init writes beside a component's name, which DeployedBy reads
// back for classify.
const deployedByPrefix = "deployed by "

// rootDeployedBy is the comment on the root component of a per-deployable scaffold.
const rootDeployedBy = "not deployed on its own · the source no Dockerfile, Compose service or workload builds from"

// externalImage is the comment on an image no Dockerfile in the tree builds.
const externalImage = "no Dockerfile in this tree builds it · add builtBy: upstream to this image if somebody else publishes it"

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
	var skipped []string
	// The files read and left out, by why.
	leftOut := map[string][]string{}
	for _, f := range t.Compose {
		if insideAny(f, t.NonShipping) {
			skipped = append(skipped, f)
			continue
		}
		if why := notDeployed(f); why != "" {
			leftOut[why] = append(leftOut[why], f)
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
			skipped = append(skipped, f)
			continue
		}
		if why := notDeployed(f); why != "" {
			leftOut[why] = append(leftOut[why], f)
			continue
		}
		if fromDockerfile[f] {
			continue
		}
		ctx := path.Dir(f)
		built = append(built, Deployable{
			By:         []string{"Dockerfile " + OneLine(f)},
			Source:     f,
			Context:    ctx,
			Paths:      sourcePaths(root, t, ctx, f),
			Files:      []string{f},
			dockerfile: f,
			short:      dockerfileName(f, false),
			long:       dockerfileName(f, true),
		})
	}
	slices.SortStableFunc(built, func(a, b Deployable) int { return strings.Compare(a.Source, b.Source) })

	var running []Deployable
	for _, f := range t.Kubernetes {
		if insideAny(f, t.NonShipping) {
			skipped = append(skipped, f)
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
	if len(skipped) > 0 {
		notes = append(notes, "skipped "+skippedList(skipped)+" · files under docs, examples or tests are not deployed")
	}
	for why, files := range leftOut {
		notes = append(notes, "skipped "+skippedList(files)+" · "+why)
	}
	for i := range built {
		built[i].caution = mayNotDeploy(built[i].Source)
		// A Compose service runs what it builds, whatever builds FROM it too.
		if built[i].caution == "" && built[i].Source == built[i].dockerfile {
			built[i].caution = baseCaution(root, built[i].Source, t.Dockerfiles)
		}
		if built[i].caution == "" && len(built[i].profiles) > 0 {
			built[i].caution = profileCaution(built[i].profiles)
		}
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
	// Profiles are the profiles the service is assigned. Compose starts such a service only when one
	// of them is active, and a service without any always.
	Profiles []string `yaml:"profiles"`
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
		return nil, []string{OneLine(rel) + " could not be parsed as YAML · its services are left out; fix the file and run init again"}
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
			notes = append(notes, where+" builds from "+OneLine(b.Context)+", not this tree · no component written; scan that repository on its own")
			continue
		}
		ctx := path.Clean(path.Join(path.Dir(rel), filepath.ToSlash(b.Context)))
		if path.IsAbs(b.Context) || ctx == ".." || strings.HasPrefix(ctx, "../") {
			notes = append(notes, where+" builds from outside this tree · no component written; scan that repository on its own")
			continue
		}
		if info, err := os.Stat(filepath.Join(root, filepath.FromSlash(ctx))); err != nil || !info.IsDir() {
			notes = append(notes, where+" builds from "+OneLine(ctx)+", which this tree does not hold · no component written")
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
				By:         []string{"Compose service " + OneLine(name)},
				Source:     rel,
				Context:    ctx,
				Paths:      sourcePaths(root, t, ctx, dockerfile),
				Images:     images,
				Files:      files,
				dockerfile: dockerfile,
				profiles:   svc.Profiles,
				short:      ProjectName(name),
				long:       ProjectName(long),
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
		return nil, []string{OneLine(rel) + " could not be parsed as YAML · its workloads are left out; fix the file and run init again"}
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
			notes = append(notes, OneLine(rel)+" could not be parsed as YAML · its workloads are left out; fix the file and run init again")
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
// naming one go.mod. The module's code outside every build context is shared the same way, by
// divide.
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

// assignHosts gives each file that says something is served to one component: the deployable that
// declares it, or the first of comps whose scope holds it, the root's first where it is written.
func assignHosts(t inventory.Tree, ds []Deployable, comps []scaffolded) []hostsFor {
	each := make([]hostsFor, len(comps))
	holder := func(f string) *hostsFor {
		for i, c := range comps {
			if c.owns(f) {
				return &each[i]
			}
		}
		return nil
	}
	for _, f := range t.OpenAPI {
		if h := holder(f); h != nil {
			h.openAPI = append(h.openAPI, f)
			h.serves = append(h.serves, f)
		}
	}
	for _, f := range t.Serves {
		h := holder(f)
		for i, c := range comps {
			if c.deployable != nil && slices.Contains(ds[*c.deployable].Files, f) {
				h = &each[i]
				break
			}
		}
		if h != nil {
			h.serves = append(h.serves, f)
		}
	}
	return each
}

// scaffolded is one component a per-deployable scaffold writes, and what of the tree it holds.
type scaffolded struct {
	// deployable is the index of its deployable, nil for the root component.
	deployable *int
	// paths are what its repository's paths: names, none for the whole tree.
	paths []string
	// shared are the Go module's shared code among paths, listed because its build context sits
	// inside the module.
	shared []string
	// owns reports whether a file or directory of the tree is in its scope and in no other build
	// context nested inside it.
	owns func(rel string) bool
	// near reports whether a directory of docs, examples or tests holds, or is held by, an entry of
	// its scope, which proposes an ignore line for it. Nil for a component with no repository.
	near func(dir string) bool
}

// scopes are the components a per-deployable scaffold writes, the root's first where it is written.
//
// The root component's paths name what no deployable builds from, and it is written only where
// something is left. Each deployable's paths name its build context, the dependency files above it
// and the Go code of its module no build context holds. A deployable built from the whole tree has
// no paths and holds what no other build context does.
func scopes(t inventory.Tree, ds []Deployable, div division, ctxs []string, whole bool) []scaffolded {
	var out []scaffolded
	switch {
	case whole:
	case len(ctxs) == 0:
		// Nothing here is built, only run: the root component keeps the whole tree.
		all := func(string) bool { return true }
		out = append(out, scaffolded{owns: all, near: all})
	case len(div.root) > 0:
		out = append(out, scaffolded{
			paths: div.root,
			owns:  func(rel string) bool { return heldBy(div.root, rel) },
			near:  func(dir string) bool { return touches(div.root, dir) },
		})
	}
	for i, d := range ds {
		// A workload no Dockerfile here builds has no repository, so it holds nothing of the tree.
		c := scaffolded{deployable: &i, owns: func(string) bool { return false }}
		switch d.Context {
		case "":
		case ".":
			c.owns = func(rel string) bool { return owner(rel, ctxs) == "." }
			c.near = func(dir string) bool { return !slices.Contains(ctxs, dir) && owner(dir, ctxs) == "." }
		default:
			var shared []string
			if m, ok := git.InnermostModule(d.Context, t.Go); ok {
				shared = div.shared[m]
			}
			c.paths = append(slices.Clone(d.Paths), shared...)
			c.shared = shared
			// What it names beside its context: the dependency files above it, a Dockerfile kept
			// outside it, and the shared code. Its context is held apart, so a context nested
			// inside it keeps its own.
			ctx, beside := d.Context, slices.DeleteFunc(slices.Clone(c.paths), func(p string) bool { return p == d.Context })
			c.owns = func(rel string) bool { return owner(rel, ctxs) == ctx || heldBy(beside, rel) }
			c.near = func(dir string) bool {
				return !slices.Contains(ctxs, dir) && owner(dir, ctxs) == ctx || touches(shared, dir)
			}
		}
		out = append(out, c)
	}
	return out
}

// touches reports whether one of the paths entries holds dir or sits beneath it.
func touches(entries []string, dir string) bool {
	return slices.ContainsFunc(entries, func(e string) bool { return holds(e, dir) || holds(dir, e) })
}

// SagaDeployables renders a starter Saga for the tree at root with a component for each
// deployable, beside a root component for the source none of them builds from, with url as the
// repository of every component. With no deployables it is the scaffold plain init writes.
//
// The root component's paths name only what no deployable builds from, because a component's
// paths claim every file they hold: code two deployables share, left on the root, would rank by the
// root's answers instead of theirs. Where nothing is left, as where a deployable builds from the
// whole tree, no root component is written.
func SagaDeployables(root string, t inventory.Tree, ds []Deployable, project, url string) string {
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
	comps := scopes(t, ds, divide(treeFiles(root), t, ds), ctxs, whole)
	reserved := ""
	if comps[0].deployable == nil {
		reserved = project
	}
	names := deployableNames(ds, reserved, project)
	hosts := assignHosts(t, ds, comps)
	for k, c := range comps {
		if c.deployable == nil {
			fmt.Fprintf(&b, "  - name: %s   # %s\n", Scalar(project), rootDeployedBy)
		} else {
			fmt.Fprintf(&b, "  - name: %s   # %s%s\n", Scalar(names[*c.deployable]), deployedByPrefix, ds[*c.deployable].DeployedBy())
		}
		var d Deployable
		if c.deployable != nil {
			d = ds[*c.deployable]
		}
		if c.deployable == nil || d.Context != "" {
			fmt.Fprintf(&b, "    repositories:\n      - url: %s\n", Scalar(url))
			if image := otherRuntimeImage(root, d.dockerfile); len(c.shared) > 0 && image != "" {
				fmt.Fprintf(&b, "        # %s: the Go module's shared code, listed because this build context sits inside the module.\n",
					OneLine(strings.Join(c.shared, ", ")))
				fmt.Fprintf(&b, "        # %s builds only from %s: delete them from paths if this image runs no Go.\n",
					OneLine(d.dockerfile), OneLine(image))
			}
			writePaths(&b, c.paths)
			writeIgnore(&b, nil, nonShippingNear(t.NonShipping, c.near))
			writeUnresolvedComment(&b, unresolvedIn(t.Unresolved, c.owns))
			writeImports(&b, sarifIn(t.SARIF, c.owns), url)
		}
		if c.deployable != nil {
			writeImages(&b, d, names[*c.deployable])
		}
		writeHostsStub(&b, hosts[k].serves, hosts[k].openAPI)
	}
	return b.String()
}

// goCommand is a go command a Dockerfile's RUN runs to build or fetch Go code.
var goCommand = regexp.MustCompile(`(^|[\s;&|(])go\s+(build|install|run|mod|generate|get|test)\b`)

// otherRuntimes are the official images of another language's runtime or of a web server, by the
// last element of the image's repository. An image built only from these runs that language or
// serves files. scratch, alpine and distroless are not among them: a Go binary built outside Docker
// and copied in usually runs on one of those.
var otherRuntimes = []string{
	"python", "node", "ruby", "php", "perl", "openjdk", "eclipse-temurin", "amazoncorretto", "maven",
	"gradle", "sdk", "aspnet", "runtime", "rust", "bun", "deno", "nginx", "httpd",
}

// otherRuntimeImage is the image every stage of the Dockerfile at rel starts from where each is
// another language's runtime or a web server and no RUN runs a go command, and "" otherwise: a file
// it cannot read, a FROM naming its image by a build argument, or a stage starting from anything
// else, since a binary built from the module outside Docker shows no Go in its Dockerfile.
func otherRuntimeImage(root, rel string) string {
	if rel == "" {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) // #nosec G304 -- a file the walk of root found
	if err != nil {
		return ""
	}
	first := ""
	stages := map[string]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\\\n", " "), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch strings.ToUpper(fields[0]) {
		case "FROM":
			args := slices.DeleteFunc(slices.Clone(fields[1:]), func(f string) bool { return strings.HasPrefix(f, "--") })
			if len(args) == 0 || strings.Contains(args[0], "$") {
				return ""
			}
			// A stage starting from an earlier stage adds no image of its own.
			if !stages[strings.ToLower(args[0])] {
				if !slices.Contains(otherRuntimes, strings.ToLower(imageName(args[0]))) {
					return ""
				}
				if first == "" {
					first = args[0]
				}
			}
			if len(args) >= 3 && strings.EqualFold(args[1], "as") {
				stages[strings.ToLower(args[2])] = true
			}
		case "RUN":
			if goCommand.MatchString(strings.Join(fields[1:], " ")) {
				return ""
			}
		}
	}
	return first
}

// pathsWidth is the longest paths: line written on one line; a longer list is written one entry to
// a line.
const pathsWidth = 100

// writePaths writes a repository's paths: list, nothing where it is empty.
func writePaths(b *strings.Builder, paths []string) {
	if len(paths) == 0 {
		return
	}
	quoted := make([]string, len(paths))
	for i, p := range paths {
		quoted[i] = Scalar(p)
	}
	if line := "        paths: [" + strings.Join(quoted, ", ") + "]"; len(line) <= pathsWidth {
		b.WriteString(line + "\n")
		return
	}
	b.WriteString("        paths:\n")
	for _, q := range quoted {
		fmt.Fprintf(b, "          - %s\n", q)
	}
}

// nonShippingNear are the directories of docs, examples and tests near says a component reaches.
func nonShippingNear(dirs []string, near func(string) bool) []string {
	var out []string
	for _, d := range dirs {
		if near(d) {
			out = append(out, d)
		}
	}
	return out
}

// unresolvedIn are the unresolved dependency files in a component's scope.
func unresolvedIn(us []manifests.Unread, owns func(string) bool) []manifests.Unread {
	var out []manifests.Unread
	for _, u := range us {
		if owns(u.Path) {
			out = append(out, u)
		}
	}
	return out
}

// sarifIn are the SARIF files in a component's scope.
func sarifIn(files []inventory.SARIF, owns func(string) bool) []inventory.SARIF {
	var out []inventory.SARIF
	for _, f := range files {
		if owns(f.Where()) {
			out = append(out, f)
		}
	}
	return out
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
		if strings.HasPrefix(comment, deployedByPrefix) || comment == rootDeployedBy {
			out[name.Value] = comment
		}
	}
	return out
}

// skippedList names the files init skipped, the first three in full and the rest as a count.
func skippedList(files []string) string {
	const shown = 3
	sorted := slices.Sorted(slices.Values(files))
	names := make([]string, 0, shown)
	for _, f := range sorted[:min(shown, len(sorted))] {
		names = append(names, OneLine(f))
	}
	list := strings.Join(names, ", ")
	if rest := len(sorted) - shown; rest > 0 {
		list += fmt.Sprintf(" and %d more", rest)
	}
	return list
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
