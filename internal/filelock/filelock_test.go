package filelock

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// holdVar makes this test binary hold the lock it names, so a test can have another process hold it.
const holdVar = "DRAUGR_TEST_HOLD_LOCK"

func TestMain(m *testing.M) {
	if path := os.Getenv(holdVar); path != "" {
		if _, err := Acquire(context.Background(), path); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		fmt.Println("held")
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func briefly(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*retryEvery)
	t.Cleanup(cancel)
	return ctx
}

func TestASecondHolderWaitsForTheFirst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "made", "for", "it.lock")
	release, err := Acquire(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(briefly(t), path); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a second holder while the lock is held: %v, want the deadline", err)
	}
	time.AfterFunc(retryEvery, release)
	again, err := Acquire(context.Background(), path)
	if err != nil {
		t.Fatalf("after the release: %v", err)
	}
	again()
}

// A holder that is killed runs no cleanup, so the lock has to go with the process.
func TestAKilledProcessLetsTheLockGo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "it.lock")
	cmd := exec.Command(os.Args[0]) // #nosec G204 G702 -- this test binary
	cmd.Env = append(os.Environ(), holdVar+"="+path)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(out).ReadString('\n')
	if line != "held\n" {
		t.Fatalf("the other process said %q", line)
	}
	if _, err := Acquire(briefly(t), path); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("while another process holds it: %v, want the deadline", err)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	release, err := Acquire(context.Background(), path)
	if err != nil {
		t.Fatalf("after the holder was killed: %v", err)
	}
	release()
}

func TestAPlaceThatTakesNoLockIsAnError(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(context.Background(), filepath.Join(file, "it.lock")); err == nil {
		t.Error("a lock under a file was taken")
	}
	if _, err := Acquire(context.Background(), t.TempDir()); err == nil {
		t.Error("a directory was locked as a file")
	}
}
