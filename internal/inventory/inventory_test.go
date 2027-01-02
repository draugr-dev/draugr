package inventory

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/manifests"
)

// write lays out files under root, creating their directories.
func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

const deployment = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n"

func TestReadFindsWhatATreeHolds(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write(t, root, map[string]string{
		"go.mod":       "module shop\n\nrequire golang.org/x/text v0.3.0\n",
		"tools/go.mod": "module tools\n\nrequire golang.org/x/tools v0.1.0\n",

		"web/package.json":               `{"dependencies": {"left-pad": "1.0.0"}}`,
		"web/static/jquery-1.8.3.min.js": "",
		"web/static/angular.1.2.js":      "",
		"web/vendor/lib/widget.js":       "",
		"web/src/app.js":                 "",
		"web/node_modules/x/x-1.0.0.js":  "",
		// A file named as a test may carry a version without being a library; vendor/ still says so.
		// A library copied into a test directory under its own name is still a copy.
		"web/src/release-2.2.test.js":          "",
		"web/src/upgrade-1.4.spec.js":          "",
		"web/tests/release-2.2-notes.js":       "",
		"web/tests/fixtures/jquery-3.0.min.js": "",
		"web/tests/vendor/qunit-1.11.0.js":     "",

		"ml/setup.py":         "setup(install_requires=['requests'])\n",
		"ml/requirements.txt": "requests\n",
		// Trivy's pip analyzer opens requirements.txt by name and no other requirements file.
		"ml/requirements-dev.txt": "pytest==8.0.0\n",
		"ml/dev-requirements.txt": "black==24.1.0\n",

		"deploy/terraform/main.tf":                 "",
		"deploy/terraform/.terraform/modules/m.tf": "",
		"deploy/chart/Chart.yaml":                  "apiVersion: v2\nname: web\n",
		"deploy/chart/templates/deployment.yaml":   deployment,
		"deploy/k8s/deployment.yml":                deployment,

		"Dockerfile":      "FROM scratch\n",
		"Dockerfile.prod": "FROM scratch\n",
		// An ignore file named for a Dockerfile is not one.
		"Dockerfile.prod.dockerignore":      "*.md\n",
		"svc/Containerfile.containerignore": "*.md\n",
		"svc/api.Dockerfile":                "FROM scratch\n",
		"svc/Containerfile":                 "FROM scratch\n",
		"api/openapi.yaml":                  "openapi: 3.0.0\ninfo:\n  title: shop\n",
		"api/v1/swagger.json":               `{"swagger": "2.0"}`,
		"config.yaml":                       "name: shop\n",
		"config.json":                       `{"name": "shop"}`,
	})

	got := Read(root)

	for _, c := range []struct {
		field     string
		got, want []string
	}{
		{"Go", got.Go, []string{".", "tools"}},
		{"VendoredJS", got.VendoredJS, []string{"web/static/angular.1.2.js", "web/static/jquery-1.8.3.min.js", "web/tests/fixtures/jquery-3.0.min.js", "web/tests/release-2.2-notes.js", "web/tests/vendor/qunit-1.11.0.js", "web/vendor/lib/widget.js"}},
		{"Terraform", got.Terraform, []string{"deploy/terraform"}},
		{"Helm", got.Helm, []string{"deploy/chart"}},
		{"Kubernetes", got.Kubernetes, []string{"deploy/k8s/deployment.yml"}},
		{"Dockerfiles", got.Dockerfiles, []string{"Dockerfile", "Dockerfile.prod", "svc/Containerfile", "svc/api.Dockerfile"}},
		{"OpenAPI", got.OpenAPI, []string{"api/openapi.yaml", "api/v1/swagger.json"}},
		{"Parts", got.Parts, []string{"ml", "tools", "web"}},
		{"TrivyUnread", paths(got.TrivyUnread), []string{"ml/setup.py"}},
		{"TrivyByPattern", paths(got.TrivyByPattern), []string{"ml/dev-requirements.txt", "ml/requirements-dev.txt"}},
	} {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s = %q, want %q", c.field, c.got, c.want)
		}
	}

	// What is known before a scan: the manifest with no lockfile and the requirements file with no
	// exact version. Nothing is NotRead, because nothing has been asked to read yet.
	var unresolved []string
	for _, u := range got.Unresolved {
		if u.Reason == manifests.NotRead {
			t.Errorf("%s is NotRead; Read reports only what no scanner could read", u.Path)
		}
		unresolved = append(unresolved, u.Path+" "+string(u.Reason))
	}
	want := []string{"ml/requirements.txt " + string(manifests.Unpinned), "web/package.json " + string(manifests.NoLockfile)}
	slices.Sort(unresolved)
	if !slices.Equal(unresolved, want) {
		t.Errorf("Unresolved = %q, want %q", unresolved, want)
	}
}

// A tree with nothing in it has nothing to propose, and says so with empty fields rather than
// failing.
func TestReadAnEmptyTree(t *testing.T) {
	t.Parallel()
	got := Read(t.TempDir())
	if len(got.Dependencies)+len(got.Go)+len(got.VendoredJS)+len(got.Parts)+len(got.Dockerfiles) != 0 {
		t.Errorf("an empty tree reported contents: %+v", got)
	}
}

// The directories holding docs, examples and tests are listed outermost first and only once, at
// any depth, with near misses and anything under vendor/ or node_modules/ left out. What they hold
// is still read.
func TestReadListsNonShippingDirectories(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write(t, root, map[string]string{
		"docs/examples/values.yaml":           "a: 1\n",
		"test/integration/testdata/x.go":      "",
		"internal/foo/testdata/in.json":       "{}",
		"src/__tests__/app.test.js":           "",
		"contest/main.go":                     "",
		"docsite/index.js":                    "",
		"vendor/github.com/x/y/testdata/z.go": "",
		"web/node_modules/pkg/test/a.js":      "",
		"tests/Dockerfile":                    "FROM scratch\n",
	})
	got := Read(root)
	want := []string{"docs", "internal/foo/testdata", "src/__tests__", "test", "tests"}
	if !slices.Equal(got.NonShipping, want) {
		t.Errorf("NonShipping = %v, want %v", got.NonShipping, want)
	}
	if !slices.Equal(got.Dockerfiles, []string{"tests/Dockerfile"}) {
		t.Errorf("Dockerfiles = %v, want the one under tests/ still read", got.Dockerfiles)
	}
}

func TestReadAMissingRoot(t *testing.T) {
	t.Parallel()
	if got := Read(filepath.Join(t.TempDir(), "absent")); len(got.Dependencies)+len(got.Dockerfiles) != 0 {
		t.Errorf("a missing root reported contents: %+v", got)
	}
}

// A go.mod that requires nothing is still a Go module: its code has SAST findings and its toolchain
// has advisories. It is not a dependency file, so a scan never reports it unread, and a vendored
// module's go.mod belongs to somebody else.
func TestReadFindsAGoModuleThatRequiresNothing(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write(t, root, map[string]string{
		"go.mod":                            "module shop\n\ngo 1.26\n",
		"tools/go.mod":                      "module tools\n\ngo 1.26\n",
		"vendor/example.com/lib/go.mod":     "module example.com/lib\n",
		"tools/vendor/example.com/x/go.mod": "module example.com/x\n",
	})

	got := Read(root)

	if want := []string{".", "tools"}; !slices.Equal(got.Go, want) {
		t.Errorf("Go = %q, want %q", got.Go, want)
	}
	if want := []string{"tools"}; !slices.Equal(got.Parts, want) {
		t.Errorf("Parts = %q, want %q", got.Parts, want)
	}
	if len(got.Dependencies)+len(got.Unresolved) != 0 {
		t.Errorf("a go.mod with nothing to resolve is a dependency file: %+v %+v", got.Dependencies, got.Unresolved)
	}
}

// A JavaScript workspace keeps one lockfile at its root for every member, so a member holding only
// a package.json stays with the root. Three workspaces in one tree, one per way of naming members:
// npm's array, Yarn's object with packages, and pnpm-workspace.yaml.
func TestReadKeepsWorkspaceMembersWithTheirRoot(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	dep := `{"dependencies": {"minimist": "1.2.5"}}`
	write(t, root, map[string]string{
		"npm/package.json":              `{"workspaces": ["packages/*", "./tools/**", "!packages/legacy"]}`,
		"npm/package-lock.json":         `{"lockfileVersion": 3, "packages": {"node_modules/minimist": {}}}`,
		"npm/packages/web/package.json": dep,
		"npm/packages/cli/package.json": dep,
		"npm/tools/a/b/package.json":    dep,
		// Excluded by a ! glob, and beneath a member without being one: each resolves on its own.
		"npm/packages/legacy/package.json":      dep,
		"npm/packages/legacy/package-lock.json": `{"lockfileVersion": 3, "packages": {"node_modules/minimist": {}}}`,
		"npm/packages/web/nested/package.json":  dep,
		// A member with a lockfile of its own, and one holding a dependency file of another ecosystem.
		"npm/packages/cli/package-lock.json": `{"lockfileVersion": 3, "packages": {"node_modules/minimist": {}}}`,
		"npm/tools/py/package.json":          dep,
		"npm/tools/py/requirements.txt":      "flask==0.12.2\n",

		"yarn/package.json":                `{"workspaces": {"packages": ["apps/*"], "nohoist": ["**/x"]}}`,
		"yarn/yarn.lock":                   "minimist@1.2.5:\n  version \"1.2.5\"\n",
		"yarn/apps/site/package.json":      dep,
		"pnpm/package.json":                `{"name": "root"}`,
		"pnpm-workspace.yaml":              "packages: [ignored]\n",
		"pnpm/pnpm-workspace.yaml":         "packages:\n  - \"libs/**\"\n",
		"pnpm/pnpm-lock.yaml":              "lockfileVersion: '9.0'\npackages:\n  minimist@1.2.5:\n    version: 1.2.5\n",
		"pnpm/libs/core/util/package.json": dep,

		"standalone/package.json":      dep,
		"standalone/package-lock.json": `{"lockfileVersion": 3, "packages": {"node_modules/minimist": {}}}`,
		"broken/package.json":          `{"workspaces": 3, "dependencies": {"minimist": "1.2.5"}}`,
	})

	got := Read(root)

	want := []string{
		"broken", "npm", "npm/packages/cli", "npm/packages/legacy", "npm/packages/web/nested", "npm/tools/py",
		"pnpm", "standalone", "yarn",
	}
	if !slices.Equal(got.Parts, want) {
		t.Errorf("Parts = %q, want %q", got.Parts, want)
	}
}

func TestGlobMatch(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		pattern, dir string
		want         bool
	}{
		{"packages/*", "packages/web", true},
		{"packages/*", "packages/web/sub", false},
		{"packages/**", "packages/web/sub", true},
		{"**", "anything/at/all", true},
		{"./apps/*/", "apps/site", true},
		{"apps/site", "apps/site", true},
		{"apps/[", "apps/[", false},
	} {
		if got := globMatch(c.pattern, c.dir); got != c.want {
			t.Errorf("globMatch(%q, %q) = %v, want %v", c.pattern, c.dir, got, c.want)
		}
	}
}

func paths(files []manifests.File) []string {
	out := make([]string, len(files))
	for i, f := range files {
		out[i] = f.Path
	}
	return out
}

// cfnParameters pushes a CloudFormation template's Resources past the head read to name an OpenAPI
// document, as a long Parameters section does.
var cfnParameters = func() string {
	var b strings.Builder
	b.WriteString("Parameters:\n")
	for i := range 80 {
		fmt.Fprintf(&b, "  Param%d: {Type: String, Description: a parameter the template takes}\n", i)
	}
	return b.String()
}()

// The infrastructure code Trivy's default misconfiguration scanners read is found, each kind in its
// own field, and the files that look like it and are not are left out.
func TestReadFindsTheInfrastructureTrivyReads(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write(t, root, map[string]string{
		"cfn/stack.yaml": "AWSTemplateFormatVersion: '2010-09-09'\n" + cfnParameters +
			"Resources:\n  Bucket:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: !Ref Param0\n",
		"cfn/stack.json":     `{"Resources": {"Bucket": {"Type": "AWS::S3::Bucket"}}}`,
		"azure/main.json":    `{"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#", "resources": [{"type": "Microsoft.Storage/storageAccounts"}]}`,
		"azure/comment.json": "{\n  // a comment, which ARM allows\n  \"$schema\": \"https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#\",\n  \"parameters\": {\"name\": {\"type\": \"string\"}}\n}\n",
		"azure/ui.json":      `{"$schema": "https://schema.management.azure.com/schemas/0.1.2-preview/CreateUIDefinition.MultiVm.json#", "handler": "Microsoft.Azure.CreateUIDef", "parameters": {"basics": []}}`,
		"plan/tfplan.json":   `{"format_version": "1.2", "terraform_version": "1.9.0", "planned_values": {}}`,
		"k8s/service.json":   `{"apiVersion": "v1", "kind": "Service", "metadata": {"name": "web"}}`,
		"tf/vars.tfvars":     "region = \"us-east-1\"\n",
		"tf/main.tf.json":    `{"resource": {}}`,
		"tofu/main.tofu":     "",
		"ops/ansible.cfg":    "[defaults]\n",
		"ops/site.yml":       "- hosts: web\n  tasks:\n    - name: ping\n      ping:\n",
		"play/deploy.yaml":   "---\n# deploy the app\n- name: deploy\n  hosts: all\n  roles: [app]\n",
		"lists/steps.yaml":   "- name: a list item that is no play\n  run: make\n",
		"settings/app.yaml":  "resources:\n  cpu: 1\n",
		"package.json":       `{"name": "shop", "Resources": "not an object"}`,
		"svc/app.dockerfile": "FROM scratch\n",
		"Containerfile.prod": "FROM scratch\n",
	})
	if err := os.MkdirAll(filepath.Join(root, "infra", "group_vars"), 0o750); err != nil {
		t.Fatal(err)
	}

	got := Read(root)

	for _, c := range []struct {
		field     string
		got, want []string
	}{
		{"CloudFormation", got.CloudFormation, []string{"cfn/stack.json", "cfn/stack.yaml"}},
		{"AzureARM", got.AzureARM, []string{"azure/comment.json", "azure/main.json"}},
		{"TerraformPlans", got.TerraformPlans, []string{"plan/tfplan.json"}},
		{"Kubernetes", got.Kubernetes, []string{"k8s/service.json"}},
		{"Terraform", got.Terraform, []string{"tf", "tofu"}},
		{"Ansible", got.Ansible, []string{"infra/group_vars", "ops/ansible.cfg", "ops/site.yml", "play/deploy.yaml"}},
		{"Dockerfiles", got.Dockerfiles, []string{"Containerfile.prod", "svc/app.dockerfile"}},
	} {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s = %q, want %q", c.field, c.got, c.want)
		}
	}
}

// What says a tree serves something: a Dockerfile that exposes a port, a Kubernetes Service or
// Ingress (a Helm template's included), and a Compose file that publishes a port. A Dockerfile,
// a Deployment and a Compose file without those do not.
func TestReadFindsWhatSaysTheTreeServes(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write(t, root, map[string]string{
		"api/Dockerfile":                      "FROM golang:1.26\nexpose 8080/tcp\n",
		"worker/Dockerfile":                   "FROM golang:1.26\n# EXPOSE nothing; a comment is no instruction\n",
		"deploy/k8s/web.yaml":                 deployment + "---\napiVersion: v1\nkind: Service\nmetadata:\n  name: web\n",
		"deploy/k8s/job.yaml":                 deployment,
		"deploy/chart/Chart.yaml":             "apiVersion: v2\nname: web\n",
		"deploy/chart/templates/ingress.yaml": "{{- if .Values.ingress.enabled }}\napiVersion: networking.k8s.io/v1\nkind: Ingress\n",
		"compose.yaml":                        "services:\n  web:\n    image: shop\n    ports:\n      - \"8080:8080\"\n",
		"docker-compose.test.yml":             "services:\n  db:\n    image: postgres\n",
	})
	want := []string{"api/Dockerfile", "compose.yaml", "deploy/chart/templates/ingress.yaml", "deploy/k8s/web.yaml"}
	if got := Read(root).Serves; !slices.Equal(got, want) {
		t.Errorf("Serves = %q, want %q", got, want)
	}
	// Every Compose file is listed, whether or not it publishes a port, and nothing else is.
	if got, want := Read(root).Compose, []string{"compose.yaml", "docker-compose.test.yml"}; !slices.Equal(got, want) {
		t.Errorf("Compose = %q, want %q", got, want)
	}
}
