package toolexec

import (
	"context"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/draugr-dev/draugr/internal/netpolicy"
)

// A tool sizes its own parallelism to the machine. A Go tool runs GOMAXPROCS threads, every core
// by default, and a tool that loads Go packages, govulncheck or gosec, starts `go` commands whose
// build parallelism, -p, defaults to the same number. Each compile process of such a build holds
// a package's type information, so on a large module the memory those processes take together
// grows with the core count rather than with the module. A machine with many cores and less memory
// per core can run out of memory, and -j does not prevent it: it bounds how many jobs run at once,
// and each job's tool still uses every core.
//
// By default Draugr leaves that to each tool, which then runs as fast as it does on its own: a
// tool run is given no GOMAXPROCS and no -p. Holding the tools to a share of the machine makes a
// scan slower wherever a tool could have used more of the machine than its share, so it is the
// operator's choice for a machine with many cores and little memory per core (WithThreadLimit).
//
// Under that limit every tool run is given one bound, n, as GOMAXPROCS and as -p in GOFLAGS,
// unless the caller already chose either. The jobs running at once divide n among them
// (WithJobs), so together they run about n threads and compile processes, or one each where more
// jobs than n run.
//
// With or without the limit, a tool that runs several `go` commands at once divides what one `go`
// command would use among them (Divide), since each command would otherwise build with all of it.

// memoryPerUnit is the memory each unit of the bound is allowed: one compile process of a large
// module's build together with the share of the tool that started it.
const memoryPerUnit = 4 << 30

// parallelism is the bound for this process, computed once from the machine. The cores are this
// process's GOMAXPROCS, which the Go runtime lowers to a container's CPU limit, so a tool in a
// container limited to two CPUs is not given half of the host's.
var parallelism = sync.OnceValue(func() int { return bound(runtime.GOMAXPROCS(0), totalMemory()) })

// Parallelism is the bound a tool run under the limit (WithThreadLimit) is given as GOMAXPROCS
// and as -p in GOFLAGS, where the caller set neither, computed once per process from the
// machine's cores and memory.
func Parallelism() int { return parallelism() }

// bound is the parallelism a tool is given under the limit on a machine with cores CPUs and
// memory bytes of memory: half the cores, or one per memoryPerUnit of memory where that is fewer, at least one and
// at most cores. memory is zero where the operating system did not report it, and the core term
// alone then decides.
func bound(cores int, memory uint64) int {
	n := cores / 2
	if memory > 0 {
		n = min(n, int(min(memory/memoryPerUnit, math.MaxInt32))) // #nosec G115 -- clamped to an int32
	}
	return max(1, min(n, cores))
}

// memoryPerJob is the memory each scan job running at once is allowed by default. Most of a job's
// memory is its tool's: across 230 scans of open-source repositories, the largest single tool
// process in a scan stayed under 1.2 GiB in three scans of four. A job loading Go packages can take
// far more, which the bound sizes separately, and those jobs take turns across a run.
const memoryPerJob = 2 << 30

// DefaultJobs is how many scan jobs a run starts at once when nobody chose: one per CPU this
// process may use, or one per memoryPerJob of the memory it may use, whichever is fewer, and at
// least one. The CPUs are GOMAXPROCS, which the Go runtime lowers to a container's CPU limit, and
// the memory is the lower of the machine's and a cgroup's limit, so a pod given four CPUs on a
// 64-core node runs four jobs rather than 64.
func DefaultJobs() int { return jobs(runtime.GOMAXPROCS(0), totalMemory()) }

// MemoryLimit is the memory this process may use, in bytes: the machine's, or a cgroup's limit
// where that is lower. Zero where the operating system reports neither.
func MemoryLimit() uint64 { return totalMemory() }

// jobs is DefaultJobs on a machine with cores CPUs and memory bytes of memory, where zero memory
// means the operating system did not report it and the CPUs alone decide.
func jobs(cores int, memory uint64) int {
	n := cores
	if memory > 0 {
		n = min(n, int(min(memory/memoryPerJob, math.MaxInt32))) // #nosec G115 -- clamped to an int32
	}
	return max(1, n)
}

// sharedKey is the context key under which a job's count of jobs running beside it travels.
type sharedKey struct{}

// WithJobs returns a context saying that n scan jobs, the one running under it included, run at
// once, so the bound its tools get under the limit is a share of the machine's rather than all of
// it.
func WithJobs(ctx context.Context, n int) context.Context {
	return context.WithValue(ctx, sharedKey{}, n)
}

// Bound is the parallelism a tool run under ctx is given where the run limits tool threads
// (WithThreadLimit), and the pool size Workers holds a tool to: the bound divided among the jobs
// running at once (WithJobs), rounded down and at least one. Without that, each of j jobs would
// give its tool the whole bound, j times what the machine was sized for. A job running alone
// keeps it all.
func Bound(ctx context.Context) int {
	return share(ctx, parallelism())
}

// threadLimitKey is the context key under which a run's choice to limit its tools' threads travels
// (WithThreadLimit).
type threadLimitKey struct{}

// WithThreadLimit returns a context under which every tool run is given its job's share of the
// bound (Bound) as GOMAXPROCS and as -p in GOFLAGS, where the caller set neither, and a tool that
// runs several `go` commands at once divides that share among them (Divide).
//
// It is a choice for the operator, off by default. Each tool otherwise sizes itself to the
// machine, which is the fastest a scan runs, and on a machine with many cores and little memory
// per core the jobs running at once can together run out of memory. The limit trades speed for
// that memory: a tool beside many other jobs may run on one thread.
func WithThreadLimit(ctx context.Context) context.Context {
	return context.WithValue(ctx, threadLimitKey{}, true)
}

// LimitsThreads reports whether ctx asks tool runs to be held to their job's share of the bound
// (WithThreadLimit).
func LimitsThreads(ctx context.Context) bool {
	on, _ := ctx.Value(threadLimitKey{}).(bool)
	return on
}

// sharedWorkersKey is the context key under which a run's choice to share worker pools travels
// (WithSharedWorkers).
type sharedWorkersKey struct{}

// WithSharedWorkers returns a context under which a tool that sizes a worker pool of its own is
// held to its job's share of the bound for that pool (Workers), rather than left at its own default.
//
// It is a choice for the operator, off by default. A pool such as Semgrep's analysis processes or
// Trivy's files in flight is sized to the machine whatever else runs, so beside other jobs it holds
// more memory and CPU than its share. Holding it to the share lowers both, and it makes a long run
// slower: the share is fixed when the tool starts, so a run that starts beside many short jobs keeps
// a small pool after they finish.
func WithSharedWorkers(ctx context.Context) context.Context {
	return context.WithValue(ctx, sharedWorkersKey{}, true)
}

// SharesWorkers reports whether ctx asks tools to hold their own worker pools to the job's share
// (WithSharedWorkers).
func SharesWorkers(ctx context.Context) bool {
	on, _ := ctx.Value(sharedWorkersKey{}).(bool)
	return on
}

// Workers is how many workers a tool runs under ctx where its own default is def: def, or the bound
// (Bound) where that is fewer, and at least one.
//
// For a tool that sizes a pool of its own, of processes, threads or goroutines, which GOMAXPROCS
// does not reach on its own: a Python or OCaml tool's processes, or the files a Go tool reads at
// once. The bound is what the jobs running at once share, whatever their scanner.
func Workers(ctx context.Context, def int) int {
	return max(1, min(def, Bound(ctx)))
}

// share is n divided among the jobs ctx says run at once, at least one.
func share(ctx context.Context, n int) int {
	if j, ok := ctx.Value(sharedKey{}).(int); ok && j > 1 {
		return max(1, n/j)
	}
	return n
}

// environ is the environment a tool runs with under ctx: the caller's, then extra, then, where the
// run limits tool threads (WithThreadLimit), the job's bound wherever neither of those chose it.
// Offline, every tool also runs with offlineEnv last, so neither the caller nor a scanner can undo
// it.
func environ(ctx context.Context, extra []string) []string {
	env := append(os.Environ(), extra...)
	if netpolicy.Offline() {
		env = append(env, offlineEnv...)
	}
	if !LimitsThreads(ctx) {
		return env
	}
	return append(env, boundEnv(env, Bound(ctx))...)
}

// offlineEnv is what every tool runs with offline. GOPROXY=off stops any `go` command a tool runs,
// gosec's and govulncheck's package loading among them, from downloading a module missing from the
// module cache, which sends the module's path and version to the proxy or to its host. The package
// then fails to load and the tool reports it. The same setting stops a toolchain download, because
// the go command fetches toolchains through the proxy too, so a toolchain already in the cache still
// runs.
var offlineEnv = []string{"GOPROXY=off"}

// boundEnv is what a run whose environment is env adds for the bound n: GOMAXPROCS where env sets
// none, and GOFLAGS with -p=n after its existing flags where they hold no -p. The values read are
// the ones the tool would see, the last entry for each key.
func boundEnv(env []string, n int) []string {
	var add []string
	if lookup(env, "GOMAXPROCS") == "" {
		add = append(add, "GOMAXPROCS="+strconv.Itoa(n))
	}
	return append(add, buildBound(env, n)...)
}

// buildBound is the GOFLAGS entry that gives a run whose environment is env the build parallelism
// p: its existing flags, then -p=p. Nothing where those flags already hold a -p.
func buildBound(env []string, p int) []string {
	goflags := lookup(env, "GOFLAGS")
	if setsBuildParallelism(goflags) {
		return nil
	}
	return []string{"GOFLAGS=" + strings.TrimSpace(goflags+" -p="+strconv.Itoa(p))}
}

// Divide shares a build's parallelism among the `go` commands one tool runs at once, for a tool
// that runs up to commands of them. The parallelism is the job's bound (Bound) where the run limits
// tool threads (WithThreadLimit), and otherwise the CPUs this process may use, which is the -p one
// `go` command takes by default. It returns how many commands the tool should run at once,
// commands or that parallelism where it is fewer and at least one, and the environment that tool
// runs with: GOFLAGS with -p at the parallelism divided by that many, rounded down and at least
// one, after the caller's other flags. Each command then builds with at most that -p, so together
// they run as many compile processes as one `go` command would rather than that many for each.
//
// Without the limit the machine is still divided, because the commands together still have every
// CPU, as one build would: more compile processes than CPUs have no CPU to add, and each holds its
// package's memory while it waits for one.
//
// The environment is for the tool's run to pass as its own. Under the limit the bound is layered
// over it, and GOMAXPROCS stays the whole bound, because it sizes the tool's own threads and not
// its builds. A caller whose GOFLAGS sets -p keeps it, and the environment is then empty: that
// caller chose each command's parallelism, and the count returned still bounds how many commands
// run.
func Divide(ctx context.Context, commands int) (concurrent int, env []string) {
	n := runtime.GOMAXPROCS(0)
	if LimitsThreads(ctx) {
		n = Bound(ctx)
	}
	return divide(os.Environ(), n, commands)
}

// divide is Divide for a run whose environment is env under the bound n.
func divide(env []string, n, commands int) (int, []string) {
	c := max(1, min(commands, n))
	return c, buildBound(env, max(1, n/c))
}

// lookup is the value of key in env, from its last entry, or empty where env has none.
func lookup(env []string, key string) string {
	for i := len(env) - 1; i >= 0; i-- {
		if v, ok := strings.CutPrefix(env[i], key+"="); ok {
			return v
		}
	}
	return ""
}

// setsBuildParallelism reports whether a GOFLAGS value sets -p, as `-p=8` or `--p=8`. GOFLAGS
// takes each flag with its value after an equals sign, so a `-p` field alone is counted too, and
// `-pgo=auto` or `-pkgdir=…` is not -p.
func setsBuildParallelism(goflags string) bool {
	for _, f := range strings.Fields(goflags) {
		if !strings.HasPrefix(f, "-") {
			continue
		}
		if name, _, _ := strings.Cut(strings.TrimLeft(f, "-"), "="); name == "p" {
			return true
		}
	}
	return false
}

// PeakMemory is the largest resident memory, in bytes, of any single process this one has run and
// waited for, including the processes those started and waited for, and false where the
// operating system does not report it. It is the largest one process reached, not a sum, and it
// covers the life of this process.
func PeakMemory() (uint64, bool) {
	return peakChildMemory()
}

// OwnPeakMemory is the largest resident memory, in bytes, this process itself has reached, the
// tools it ran left out, and false where the operating system does not report it. It covers the
// life of this process.
//
// Draugr's own memory is part of what a scan takes: it holds every finding the tools report, and
// reads and decodes their reports. A figure for the tools alone reads the same whether Draugr took
// a little of the machine or most of it.
func OwnPeakMemory() (uint64, bool) {
	return selfPeakMemory()
}

// MemoryPeak is the largest resident memory, in bytes, any one tool process run under a context
// carrying it (WithMemoryPeak) reached, together with the processes it waited for. The zero value
// has seen no process. It is safe for concurrent use.
type MemoryPeak struct{ max atomic.Uint64 }

// Bytes is the largest resident memory seen, zero where no process run under it reported one.
func (p *MemoryPeak) Bytes() uint64 { return p.max.Load() }

// see records a process's peak, keeping the larger.
func (p *MemoryPeak) see(b uint64) {
	for {
		cur := p.max.Load()
		if b <= cur || p.max.CompareAndSwap(cur, b) {
			return
		}
	}
}

// peakKey is the context key under which the MemoryPeaks a tool run reports to travel.
type peakKey struct{}

// peaks is a MemoryPeak and the ones of the contexts it was added under.
type peaks struct {
	peak   *MemoryPeak
	parent *peaks
}

// WithMemoryPeak returns a context under which every tool run reports its process's peak to p, as
// well as to any MemoryPeak ctx already carries. A job's peak is then its own, and a run's covers
// its jobs.
func WithMemoryPeak(ctx context.Context, p *MemoryPeak) context.Context {
	parent, _ := ctx.Value(peakKey{}).(*peaks)
	return context.WithValue(ctx, peakKey{}, &peaks{peak: p, parent: parent})
}

// recordPeak reports the peak of the exited process state to every MemoryPeak ctx carries.
func recordPeak(ctx context.Context, state *os.ProcessState) {
	chain, _ := ctx.Value(peakKey{}).(*peaks)
	if chain == nil {
		return
	}
	b, ok := processPeak(state)
	if !ok {
		return
	}
	for ; chain != nil; chain = chain.parent {
		chain.peak.see(b)
	}
}
