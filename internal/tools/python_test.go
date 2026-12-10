package tools

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/standin"
)

// Every Python-packaged tool has pins built in, at the version it is pinned to.
//
// The drift this catches is the obvious one: bump the version constant, forget to regenerate the
// requirements. Nothing would fail at build time. The install would simply resolve a different
// version from the one Draugr reports, and record it as `pinned` while the pins described something
// else. A wrong provenance claim is worse than none.
func TestEveryPythonToolHasPinsAtItsVersion(t *testing.T) {
	for name, spec := range pythonInstallable {
		version, ok := pythonVersions[name]
		if !ok || version == "" {
			t.Errorf("%s is installable as a Python package but has no pinned version", name)
			continue
		}
		data, err := pythonPins.ReadFile("pythonpins/" + spec.Pins + ".txt")
		if err != nil {
			t.Errorf("%s: no pins are built into this binary: %v", name, err)
			continue
		}
		pins := string(data)
		want := spec.Package + "==" + version
		if !strings.Contains(pins, want) {
			t.Errorf("%s: the pins do not contain %q, regenerate with\n"+
				"    python3 internal/tools/pythonpins/generate.py %s %s", name, want, name, version)
		}
		// Every line that names a package must carry a hash, or --require-hashes rejects the file
		// wholesale and every install silently takes the unpinned fallback.
		for _, line := range strings.Split(pins, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "--hash") ||
				strings.HasSuffix(line, "\\") {
				continue
			}
			t.Errorf("%s: %q has no hash continuation, so --require-hashes would reject the file",
				name, line)
		}
	}
}

func TestPythonToolLookup(t *testing.T) {
	if _, ok := PythonTool("semgrep"); !ok {
		t.Error("semgrep should be obtainable as a Python package")
	}
	if _, ok := PythonTool("trivy"); ok {
		t.Error("trivy is a release binary, not a Python package")
	}
	// Both routes count as provisionable, which is what decides whether `doctor` tells somebody to
	// run `tools install` or to go and find the tool themselves.
	for _, tool := range []string{"semgrep", "trivy"} {
		if !Provisionable(tool) {
			t.Errorf("%s should be provisionable", tool)
		}
	}
	if Provisionable("mend") {
		t.Error("mend is proprietary and Draugr cannot provision it")
	}
}

// semgrep has to be in the list `tools install` offers, or it is installable and undiscoverable.
func TestInstallableIncludesPythonTools(t *testing.T) {
	var found bool
	for _, name := range Installable() {
		if name == "semgrep" {
			found = true
		}
	}
	if !found {
		t.Errorf("Installable() = %v, missing semgrep", Installable())
	}
}

// The shim puts the environment's own bin first on PATH.
//
// Semgrep's launcher resolves a `semgrep` from PATH ahead of the one beside it, so a stale copy
// elsewhere, a pipx install from before this existed. Answers instead, and reports its own version
// while Draugr reports the one it installed. Measured: with 1.169.0 on PATH the venv's
// 1.173.0 reported itself as 1.169.0.
func TestShimPutsItsOwnEnvironmentFirst(t *testing.T) {
	dir := t.TempDir()
	envDir := filepath.Join(dir, "venv", "semgrep")
	if err := os.MkdirAll(filepath.Join(envDir, "bin"), 0o750); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(envDir, "bin", "semgrep")
	if err := os.WriteFile(entry, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	shim := filepath.Join(dir, "bin", "semgrep")
	if err := linkPythonEntryPoint(envDir, "semgrep", shim); err != nil {
		t.Fatal(err)
	}

	script, err := os.ReadFile(shim) // #nosec G304 -- a path this test just created
	if err != nil {
		t.Fatal(err)
	}
	body := string(script)
	if !strings.Contains(body, "PATH="+filepath.Join(envDir, "bin")+":$PATH") {
		t.Errorf("the shim does not put its own bin first:\n%s", body)
	}
	if !strings.Contains(body, "exec "+entry) {
		t.Errorf("the shim does not exec the environment's entry point:\n%s", body)
	}
	info, err := os.Stat(shim)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o100 == 0 {
		t.Errorf("the shim is not executable: %v", info.Mode())
	}
}

// A package that installs but provides no command is a half-install that looks whole.
func TestShimRefusesWhenThereIsNoEntryPoint(t *testing.T) {
	dir := t.TempDir()
	envDir := filepath.Join(dir, "venv", "nothing")
	if err := os.MkdirAll(filepath.Join(envDir, "bin"), 0o750); err != nil {
		t.Fatal(err)
	}
	err := linkPythonEntryPoint(envDir, "nothing", filepath.Join(dir, "bin", "nothing"))
	if err == nil {
		t.Fatal("a missing entry point was accepted")
	}
	if !strings.Contains(err.Error(), "provides no") {
		t.Errorf("the error should say what is missing: %v", err)
	}
}

func TestPythonAtLeast(t *testing.T) {
	// The interpreter running the tests is a real one, which is the only version this can assert
	// against without shipping a fixture interpreter.
	python, err := lookPythonForTest()
	if err != nil {
		t.Skip("no python3 on PATH")
	}
	if ok, version := pythonAtLeast(context.Background(), python, 3); !ok {
		t.Errorf("python3 %s reported as older than 3.3", version)
	}
	// Nothing is new enough for a minor that does not exist yet, and the version still comes back
	// so the error can name what was found.
	ok, version := pythonAtLeast(context.Background(), python, 99)
	if ok {
		t.Error("python3 reported as at least 3.99")
	}
	if version == "" {
		t.Error("the version should be reported even when it is too old, so the error can name it")
	}
}

// A machine with no usable interpreter gets one sentence naming what to install, rather than a
// resolver failure forty lines deep.
func TestFindPythonSaysWhatIsMissing(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	_, err := findPython(context.Background(), 10)
	if err == nil {
		t.Fatal("expected an error with no python on PATH")
	}
	for _, want := range []string{"python 3.10", "PATH"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error should mention %q: %v", want, err)
		}
	}
}

// lookPythonForTest finds any python3, so the version helpers can be exercised against a real one.
func lookPythonForTest() (string, error) { return execLookPath("python3") }

// stubPython puts a fake interpreter on PATH that mimics the two things installPython asks of it:
// reporting a version, and building a virtual environment with a pip and an entry point in it.
//
// A stub rather than the real thing because the real thing takes a minute and reaches the network,
// and what is under test is Draugr's sequence, resolve, build, install, link, not pip's.
//
// Installed under the newest name findPython looks for, so it wins over whatever real interpreter
// the machine has; and PATH is prepended rather than replaced, because the stub is shell and needs
// mkdir.
func stubPython(t *testing.T, pipScript string) {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/sh
case "$1" in
  -c) echo "3.14" ;;
  -m)
    mkdir -p "$3/bin"
    cat > "$3/bin/pip" <<'DRAUGRPIP'
` + pipScript + `
DRAUGRPIP
    chmod +x "$3/bin/pip"
    printf '#!/bin/sh\n' > "$3/bin/semgrep"
    chmod +x "$3/bin/semgrep"
    ;;
esac
`
	for _, name := range []string{"python3.14", "python3"} {
		standin.Write(t, filepath.Join(dir, name), []byte(script), 0o750)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestInstallPythonBuildsAnEnvironmentAndLinksIt(t *testing.T) {
	stubPython(t, "#!/bin/sh\nexit 0")
	root := t.TempDir()

	shim, level, err := installPython(context.Background(), root, "semgrep",
		pythonInstallable["semgrep"], PythonVersion("semgrep"))
	if err != nil {
		t.Fatalf("installPython: %v", err)
	}
	// The pinned set applied, so the claim is the strongest one: every artifact matched a digest
	// recorded in this binary.
	if level != LevelPinned {
		t.Errorf("level = %q, want %q", level, LevelPinned)
	}
	if shim != filepath.Join(root, "bin", "semgrep") {
		t.Errorf("shim = %q", shim)
	}
	if _, err := os.Stat(shim); err != nil {
		t.Errorf("no shim was written: %v", err)
	}
	// The requirements installed from are the embedded ones, written where pip could read them. Not
	// something assembled at run time.
	reqs, err := os.ReadFile(filepath.Join(pythonEnvDir(root, "semgrep"), "draugr-requirements.txt")) // #nosec G304 -- a path this test created
	if err != nil {
		t.Fatalf("no requirements file: %v", err)
	}
	if !strings.Contains(string(reqs), "semgrep=="+PythonVersion("semgrep")) {
		t.Error("the requirements written are not the pinned ones")
	}
}

// A platform the pinned set does not cover still gets the tool, and says the claim is weaker.
//
// Claiming `pinned` there would describe evidence never gathered, and the point of recording a
// level at all is that a later reader can tell the two apart.
func TestInstallPythonDropsTheClaimWhenThePinsDoNotApply(t *testing.T) {
	// Fails the --require-hashes pass, succeeds the unpinned fallback.
	stubPython(t, `#!/bin/sh
for a in "$@"; do
  if [ "$a" = "--require-hashes" ]; then
    echo "hashes are required but this platform needs a different wheel" >&2
    exit 1
  fi
done
exit 0`)

	_, level, err := installPython(context.Background(), t.TempDir(), "semgrep",
		pythonInstallable["semgrep"], PythonVersion("semgrep"))
	if err != nil {
		t.Fatalf("installPython should fall back rather than fail: %v", err)
	}
	if level != LevelUnverified {
		t.Errorf("level = %q, want %q, nothing recorded in this binary checked that install",
			level, LevelUnverified)
	}
}

// Both passes failing is a failure, and the error carries what pip said rather than only that
// something exited non-zero.
func TestInstallPythonReportsWhatPipSaid(t *testing.T) {
	stubPython(t, "#!/bin/sh\necho \"no matching distribution\" >&2\nexit 1")

	_, _, err := installPython(context.Background(), t.TempDir(), "semgrep",
		pythonInstallable["semgrep"], PythonVersion("semgrep"))
	if err == nil {
		t.Fatal("a failed install was reported as a success")
	}
	if !strings.Contains(err.Error(), "no matching distribution") {
		t.Errorf("the error should relay what pip said: %v", err)
	}
}

// An interpreter that exists but is too old is named, rather than reported as absent.
//
// "No python3 found" sends somebody to install one they already have. The version they have is the
// fact that resolves it.
func TestFindPythonNamesAnInterpreterThatIsTooOld(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\ncase \"$1\" in -c) echo \"3.8\";; esac\n"
	standin.Write(t, filepath.Join(dir, "python3"), []byte(script), 0o750)
	t.Setenv("PATH", dir)

	_, err := findPython(context.Background(), 10)
	if err == nil {
		t.Fatal("3.8 should not satisfy a 3.10 requirement")
	}
	if !strings.Contains(err.Error(), "3.8") {
		t.Errorf("the error should name the version found: %v", err)
	}
}

// An interpreter that cannot be run at all is skipped rather than crashing the search.
func TestPythonAtLeastOnSomethingThatIsNotPython(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "python3")
	standin.Write(t, path, []byte("#!/bin/sh\nexit 3\n"), 0o750)
	if ok, version := pythonAtLeast(context.Background(), path, 10); ok || version != "" {
		t.Errorf("a failing interpreter reported ok=%v version=%q", ok, version)
	}

	// And one that answers with something that is not a version.
	standin.Write(t, path, []byte("#!/bin/sh\necho banana\n"), 0o750)
	if ok, version := pythonAtLeast(context.Background(), path, 10); ok {
		t.Errorf("%q was accepted as a version", version)
	}
	// A Python 2 answers in the same shape and must still be refused.
	standin.Write(t, path, []byte("#!/bin/sh\necho 2.7\n"), 0o750)
	if ok, _ := pythonAtLeast(context.Background(), path, 10); ok {
		t.Error("Python 2.7 was accepted")
	}
}

// run relays nothing extra when a command succeeds, and the command's own words when it fails.
func TestRunRelaysFailureOutput(t *testing.T) {
	if err := run(context.Background(), "true"); err != nil {
		t.Errorf("a successful command reported an error: %v", err)
	}
	err := run(context.Background(), "sh", "-c", "echo the reason >&2; exit 1")
	if err == nil {
		t.Fatal("a failing command reported success")
	}
	if !strings.Contains(err.Error(), "the reason") {
		t.Errorf("the error should carry the command's output: %v", err)
	}
	// A command that fails silently still reports the exit status rather than an empty message.
	if err := run(context.Background(), "sh", "-c", "exit 1"); err == nil {
		t.Error("a silent failure reported success")
	}
}

// The environment is rebuilt rather than installed over, so what is on disk is what was pinned.
func TestInstallPythonClearsTheOldEnvironment(t *testing.T) {
	stubPython(t, "#!/bin/sh\nexit 0")
	root := t.TempDir()
	envDir := pythonEnvDir(root, "semgrep")
	if err := os.MkdirAll(envDir, 0o750); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(envDir, "left-over-from-last-time")
	if err := os.WriteFile(stale, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, _, err := installPython(context.Background(), root, "semgrep",
		pythonInstallable["semgrep"], PythonVersion("semgrep")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Error("the previous environment survived, so what is installed is not only what was pinned")
	}
}

// fakePython writes a stand-in interpreter and puts it alone on PATH.
//
// It answers the two things installPython asks of a real one: the version probe, and
// `-m venv <dir>`, which it satisfies by creating the environment the installer then reaches
// into. The pip it drops in records how it was called and succeeds only for the subcommands
// named in pipSucceeds.
//
// The point is to test Draugr's half of the install without a network: that the pins reach disk,
// that pip is asked to honor them, that the shim is linked, and that each outcome earns the
// right level.
func fakePython(t *testing.T, log string, pipSucceeds ...string) {
	t.Helper()
	dir := t.TempDir()

	var cases string
	for _, sub := range pipSucceeds {
		cases += "    *" + sub + "*) exit 0 ;;\n"
	}
	pip := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + strconv.Quote(log) + "\ncase \"$*\" in\n" +
		cases + "  *) echo 'pip refused' >&2; exit 1 ;;\nesac\n"
	pipPath := filepath.Join(dir, "pip-template")
	standin.Write(t, pipPath, []byte(pip), 0o700)

	python := "#!/bin/sh\n" +
		"case \"$1\" in\n" +
		"  -c) echo '3.12'; exit 0 ;;\n" +
		"  -m)\n" +
		"    [ \"$2\" = venv ] || exit 1\n" +
		"    mkdir -p \"$3/bin\" || exit 1\n" +
		"    cp " + strconv.Quote(pipPath) + " \"$3/bin/pip\" && chmod +x \"$3/bin/pip\"\n" +
		// the entry point the package would have provided
		"    printf '#!/bin/sh\\nexit 0\\n' > \"$3/bin/semgrep\" && chmod +x \"$3/bin/semgrep\"\n" +
		"    exit 0 ;;\n" +
		"esac\nexit 1\n"
	// Under every name findPython tries, newest first, so a real interpreter further along PATH
	// cannot answer instead: the versioned candidates are probed before the bare `python3`.
	names := []string{"python3"}
	for minor := 10; minor <= 14; minor++ {
		names = append(names, "python3."+strconv.Itoa(minor))
	}
	for _, name := range names {
		standin.Write(t, filepath.Join(dir, name), []byte(python), 0o700)
	}
	// Ahead of the real PATH rather than instead of it. The fake is a shell script, and it needs mkdir
	// and friends to do its job.
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// TestInstallPythonToolRecordsWhatEndedUpOnPath is the Python sibling of the npm case: the step
// between the install and everything that later asks what was installed.
//
// The attestation must describe the shim, because the shim is the file a scan executes. Digesting
// the venv's own entry point instead would attest a file nothing runs.
func TestInstallPythonToolRecordsWhatEndedUpOnPath(t *testing.T) {
	root := t.TempDir()
	destDir := filepath.Join(root, "bin")
	log := filepath.Join(t.TempDir(), "calls")
	fakePython(t, log, "--require-hashes", "check")

	// An empty version asks for the pinned one, which is how `tools install semgrep` arrives here.
	got, err := installPythonTool(t.Context(), "semgrep", "", destDir, pythonInstallable["semgrep"])
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != semgrepVersion {
		t.Errorf("version = %q, want the pinned %q", got.Version, semgrepVersion)
	}
	if got.Path != filepath.Join(root, "bin", "semgrep") {
		t.Errorf("path = %q, want the shim on PATH", got.Path)
	}
	if sum, err := fileSHA256(got.Path); err != nil || sum == "" {
		t.Errorf("the recorded path produced no digest, so nothing could attest it: %v", err)
	}

	calls, err := os.ReadFile(log) // #nosec G304 -- a path this test just created
	if err != nil {
		t.Fatal(err)
	}
	// Without --require-hashes pip resolves freely while the install still claims to be pinned.
	if !strings.Contains(string(calls), "--require-hashes") {
		t.Errorf("pip was not asked to honor the pinned digests: %q", calls)
	}
}

// TestInstallPythonToolDropsToUnverifiedOnFallback pins the honesty of the level.
//
// The pins are resolved on one platform, so another may legitimately need a different wheel. The
// fallback keeps the tool installable there; reporting it as pinned would describe verification
// that never happened, and both paths produce a working tool, so nothing else would notice.
func TestInstallPythonToolDropsToUnverifiedOnFallback(t *testing.T) {
	root := t.TempDir()
	log := filepath.Join(t.TempDir(), "calls")
	fakePython(t, log, "semgrep==") // the hashed install fails, the plain one works

	if _, err := installPythonTool(t.Context(), "semgrep", "", filepath.Join(root, "bin"),
		pythonInstallable["semgrep"]); err != nil {
		t.Fatal(err)
	}

	rec, ok := loadManifest(filepath.Join(root, "bin"))["semgrep"]
	if !ok {
		t.Fatal("the install was not recorded")
	}
	if rec.Verified != LevelUnverified {
		t.Errorf("level = %q, want %q, nothing in this binary checked what was installed",
			rec.Verified, LevelUnverified)
	}
}

// The hashed install succeeding is not enough to be pinned: with --no-deps pip never asks whether
// the set is the whole tree, and a platform whose dependencies differ from the ones the set was
// resolved on would get a tool missing a package. `pip check` failing sends the install to the
// fallback, which fills the gap and drops the claim.
func TestInstallPythonToolDropsToUnverifiedWhenTheTreeIsIncomplete(t *testing.T) {
	root := t.TempDir()
	log := filepath.Join(t.TempDir(), "calls")
	fakePython(t, log, "--require-hashes", "semgrep==") // every install works, `pip check` does not

	got, err := installPythonTool(t.Context(), "semgrep", "", filepath.Join(root, "bin"),
		pythonInstallable["semgrep"])
	if err != nil {
		t.Fatal(err)
	}
	if got.Verified != LevelUnverified || got.ProvenanceNote == "" {
		t.Errorf("level = %q, note = %q, want %q with a reason, `pip check` found the tree incomplete",
			got.Verified, got.ProvenanceNote, LevelUnverified)
	}
	calls, err := os.ReadFile(log) // #nosec G304 -- a path this test just created
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(calls)), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], "--require-hashes") || lines[1] != "check" ||
		!strings.Contains(lines[2], "semgrep==") {
		t.Errorf("pip calls = %q, want the hashed install, `pip check`, then the fallback", lines)
	}
}

func TestInstallPythonToolFailsWhenPipCannotInstall(t *testing.T) {
	log := filepath.Join(t.TempDir(), "calls")
	fakePython(t, log) // nothing succeeds

	_, err := installPythonTool(t.Context(), "semgrep", "", filepath.Join(t.TempDir(), "bin"),
		pythonInstallable["semgrep"])
	if err == nil {
		t.Fatal("an install where pip failed twice must error")
	}
	if !strings.Contains(err.Error(), "semgrep") {
		t.Errorf("the error should name the tool: %v", err)
	}
}

// TestFindPythonExplainsWhatToDo covers the two messages a user without a usable interpreter
// actually sees. Both have to name a way forward, because this is a tool Draugr can otherwise
// install for them. "not found" alone leaves a missing scanner and no next step.
func TestFindPythonExplainsWhatToDo(t *testing.T) {
	t.Run("no python at all", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		_, err := findPython(t.Context(), minPythonMinor)
		if err == nil {
			t.Fatal("a machine with no python3 must error rather than fall through")
		}
		if !strings.Contains(err.Error(), "no python3 was found") {
			t.Errorf("the error should say none was found: %v", err)
		}
		if !strings.Contains(err.Error(), "leave it on PATH") {
			t.Errorf("the error should offer a way forward: %v", err)
		}
	})

	t.Run("python too old", func(t *testing.T) {
		dir := t.TempDir()
		// Answers the version probe with something below the floor, under every candidate name.
		script := "#!/bin/sh\n[ \"$1\" = -c ] && { echo '3.8'; exit 0; }\nexit 1\n"
		names := []string{"python3"}
		for minor := 10; minor <= 14; minor++ {
			names = append(names, "python3."+strconv.Itoa(minor))
		}
		for _, name := range names {
			standin.Write(t, filepath.Join(dir, name), []byte(script), 0o700)
		}
		// Only this folder: findPython tries every interpreter of a name on PATH, so a real one
		// further along would answer. The script needs no command from PATH.
		t.Setenv("PATH", dir)

		_, err := findPython(t.Context(), minPythonMinor)
		if err == nil {
			t.Fatal("an interpreter below the floor must error rather than be used")
		}
		// Naming the version found is what turns this from "wrong python" into "which python".
		if !strings.Contains(err.Error(), "3.8") {
			t.Errorf("the error should name the version found: %v", err)
		}
	})
}

// loaderBound writes an interpreter that reports release `with` while LD_LIBRARY_PATH is set and
// `without` in its absence, the way an interpreter built against a shared libpython picks up
// another release's library in a job that lacks its variable. An empty `without` crashes instead.
func loaderBound(t *testing.T, path, with, without string) {
	t.Helper()
	alone := "echo " + without
	if without == "" {
		alone = "exit 139"
	}
	script := "#!/bin/sh\ncase \"$LD_LIBRARY_PATH\" in\n  '') " + alone + " ;;\n  *) echo " + with + " ;;\nesac\n"
	standin.Write(t, path, []byte(script), 0o700)
}

// An interpreter first on PATH that runs as another release once the installing job's loader
// variables are gone is passed over for the next one on PATH of the same name, which runs alike in
// both. A virtual environment links to the interpreter that built it, so building with the first
// would leave a tool that crashes in every later job.
func TestFindPythonPassesOverAnInterpreterThatNeedsTheJobsEnvironment(t *testing.T) {
	for _, tc := range []struct{ name, without string }{
		{"reports another release", "3.12.3"},
		{"crashes", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache, system := t.TempDir(), t.TempDir()
			loaderBound(t, filepath.Join(cache, "python3.12"), "3.12.16", tc.without)
			loaderBound(t, filepath.Join(system, "python3.12"), "3.12.3", "3.12.3")
			t.Setenv("PATH", cache+string(os.PathListSeparator)+system)
			t.Setenv("LD_LIBRARY_PATH", filepath.Join(cache, "lib"))

			got, err := findPython(t.Context(), 10)
			if err != nil {
				t.Fatal(err)
			}
			if want := filepath.Join(system, "python3.12"); got != want {
				t.Errorf("findPython = %q, want %q, the interpreter that runs without the job's variables", got, want)
			}
		})
	}
}

// With nothing else on PATH, the error names the interpreter and why it was refused, rather than
// saying no Python was found while one plainly is.
func TestFindPythonNamesTheInterpreterThatNeedsTheJobsEnvironment(t *testing.T) {
	cache := t.TempDir()
	loaderBound(t, filepath.Join(cache, "python3.12"), "3.12.16", "3.12.3")
	t.Setenv("PATH", cache)
	t.Setenv("LD_LIBRARY_PATH", filepath.Join(cache, "lib"))

	_, err := findPython(t.Context(), 10)
	if err == nil {
		t.Fatal("expected an error with only an interpreter that needs LD_LIBRARY_PATH")
	}
	for _, want := range []string{filepath.Join(cache, "python3.12"), "LD_LIBRARY_PATH"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error should mention %q: %v", want, err)
		}
	}
}

// The same file reached through two PATH entries is probed once, and a relative entry is passed
// over, as exec.LookPath would.
func TestLookAllListsEachInterpreterOnce(t *testing.T) {
	dir, link := t.TempDir(), t.TempDir()
	loaderBound(t, filepath.Join(dir, "python3.12"), "3.12.3", "3.12.3")
	if err := os.Symlink(filepath.Join(dir, "python3.12"), filepath.Join(link, "python3.12")); err != nil {
		t.Fatal(err)
	}
	sep := string(os.PathListSeparator)
	t.Setenv("PATH", "."+sep+dir+sep+link+sep+filepath.Join(dir, "missing"))

	got := lookAll("python3.12")
	if len(got) != 1 || got[0] != filepath.Join(dir, "python3.12") {
		t.Errorf("lookAll = %q, want only the file in %s", got, dir)
	}
}

func TestReleaseAtLeast(t *testing.T) {
	for _, tc := range []struct {
		release string
		ok      bool
		version string
	}{
		{"3.12.16", true, "3.12"},
		{"3.9.2", false, "3.9"},
		{"3.10", true, "3.10"},
		{"2.7.18", false, "2.7"},
		{"3", false, "3"},
		{"3.x.1", false, "3.x"},
	} {
		ok, version := releaseAtLeast(tc.release, 10)
		if ok != tc.ok || version != tc.version {
			t.Errorf("releaseAtLeast(%q) = %v, %q, want %v, %q", tc.release, ok, version, tc.ok, tc.version)
		}
	}
}

// A tool installed at its pinned version, unchanged since, is still not current once it fails to
// start without the loader variables: its record matches byte for byte while every scan in a later
// job crashes, so only running it tells, and the install has to build it again.
func TestAPythonToolThatStartsOnlyWithTheJobsEnvironmentIsNotCurrent(t *testing.T) {
	root := t.TempDir()
	destDir := filepath.Join(root, "bin")
	fakePython(t, filepath.Join(t.TempDir(), "calls"), "--require-hashes", "check")
	if _, err := installPythonTool(t.Context(), "semgrep", "", destDir, pythonInstallable["semgrep"]); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LD_LIBRARY_PATH", filepath.Join(root, "lib"))
	if _, ok := Current(destDir, "semgrep", ""); !ok {
		t.Fatal("a tool that starts should be current")
	}

	entry := filepath.Join(pythonEnvDir(root, "semgrep"), "bin", "semgrep")
	loaderBound(t, entry, "1.188.0", "")
	if _, ok := Current(destDir, "semgrep", ""); ok {
		t.Error("a tool that crashes without LD_LIBRARY_PATH was reported current, so it would never be reinstalled")
	}
}

// A tool with no version probe has nothing to run, so its record stands.
func TestStartsAloneTakesAToolWithoutAProbeOnItsRecord(t *testing.T) {
	if !startsAlone(filepath.Join(t.TempDir(), "absent"), "no-such-tool") {
		t.Error("a tool outside the catalog should be taken on its record")
	}
}
