package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

type ringLog struct {
	mu    sync.Mutex
	lines []string
	max   int
}

func newRingLog(n int) *ringLog { return &ringLog{max: n} }

func (r *ringLog) Add(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, l := range strings.Split(strings.TrimRight(s, "\r\n"), "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "" {
			continue
		}
		r.lines = append(r.lines, l)
	}
	if len(r.lines) > r.max {
		r.lines = r.lines[len(r.lines)-r.max:]
	}
}

func (r *ringLog) Lines() []string {
	return r.Tail(200)
}

func (r *ringLog) Tail(n int) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n <= 0 || n > len(r.lines) {
		n = len(r.lines)
	}
	out := make([]string, n)
	copy(out, r.lines[len(r.lines)-n:])
	return out
}

func (r *ringLog) Count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.lines)
}

type lineWriter struct{ r *ringLog }

func (w *lineWriter) Write(p []byte) (int, error) {
	w.r.Add(string(p))
	return len(p), nil
}

type xrayProc struct {
	cmd    *exec.Cmd
	exited chan struct{}
	gen    int
}

// Xray supervises the xray child process: starts it, validates + applies new
// configs, restarts it on demand and auto-restarts it if it crashes.
type Xray struct {
	mu      sync.Mutex
	bin     string
	cfgPath string
	logs    *ringLog
	proc    *xrayProc
	gen     int
	stopAll bool
	started time.Time
	version string
}

func NewXray(bin, cfgPath string) *Xray {
	x := &Xray{bin: bin, cfgPath: cfgPath, logs: newRingLog(500)}
	x.version = detectXrayVersion(bin)
	return x
}

func detectXrayVersion(bin string) string {
	out, err := exec.Command(bin, "version").Output()
	if err != nil {
		return ""
	}
	line := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0]
	return strings.TrimSpace(line)
}

// TestConfig runs `xray -test -config <path>` and returns a descriptive error.
func (x *Xray) TestConfig(path string) error {
	cmd := exec.Command(x.bin, "-test", "-config", path)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("xray config test failed: %v: %s", err, strings.TrimSpace(buf.String()))
	}
	return nil
}

// Apply validates cfg, atomically writes it to cfgPath and restarts xray.
// On validation failure the on-disk config and the running process are untouched.
func (x *Xray) Apply(cfg []byte, reason string) error {
	// Xray picks the config parser from the file extension, so the temporary
	// file must also end with ".json".
	tmp := x.cfgPath + ".new.json"
	if err := os.WriteFile(tmp, cfg, 0o600); err != nil {
		return err
	}
	if err := x.TestConfig(tmp); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	x.mu.Lock()
	err := os.Rename(tmp, x.cfgPath)
	if err == nil {
		x.logs.Add("config updated (" + reason + ")")
	}
	x.mu.Unlock()
	if err != nil {
		return err
	}
	return x.Restart(reason)
}

func (x *Xray) Start() error {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.startLocked("startup")
}

// startLocked spawns xray. Caller must hold x.mu.
func (x *Xray) startLocked(reason string) error {
	if x.proc != nil {
		return nil
	}
	x.gen++
	gen := x.gen
	cmd := exec.Command(x.bin, "-config", x.cfgPath)
	lw := &lineWriter{r: x.logs}
	cmd.Stdout = io.MultiWriter(os.Stdout, lw)
	cmd.Stderr = io.MultiWriter(os.Stderr, lw)
	if err := cmd.Start(); err != nil {
		x.logs.Add("xray start failed: " + err.Error())
		return err
	}
	p := &xrayProc{cmd: cmd, exited: make(chan struct{}), gen: gen}
	x.proc = p
	x.started = time.Now()
	x.logs.Add(fmt.Sprintf("xray started pid=%d (%s)", cmd.Process.Pid, reason))

	go func() {
		err := cmd.Wait()
		close(p.exited)
		x.mu.Lock()
		if x.proc == p {
			x.proc = nil
		}
		shouldRestart := !x.stopAll && x.gen == gen
		x.mu.Unlock()
		if shouldRestart {
			x.logs.Add(fmt.Sprintf("xray exited unexpectedly (%v), restarting in 2s", err))
			time.Sleep(2 * time.Second)
			x.mu.Lock()
			if !x.stopAll && x.gen == gen && x.proc == nil {
				_ = x.startLocked("auto-restart")
			}
			x.mu.Unlock()
		}
	}()
	return nil
}

// Restart gracefully stops the current child (SIGTERM, 3s grace) and starts a new one.
func (x *Xray) Restart(reason string) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.stopAll {
		return nil
	}
	x.gen++ // invalidate pending auto-restart of the old process
	old := x.proc
	x.proc = nil
	if old != nil {
		_ = old.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-old.exited:
		case <-time.After(3 * time.Second):
			_ = old.cmd.Process.Kill()
			<-old.exited
		}
	}
	return x.startLocked(reason)
}

func (x *Xray) Stop() {
	x.mu.Lock()
	x.stopAll = true
	x.gen++
	old := x.proc
	x.proc = nil
	x.mu.Unlock()
	if old != nil {
		_ = old.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-old.exited:
		case <-time.After(3 * time.Second):
			_ = old.cmd.Process.Kill()
			<-old.exited
		}
	}
}

type XrayStatus struct {
	Running   bool   `json:"running"`
	Version   string `json:"version"`
	StartedAt int64  `json:"started_at"`
	PID       int    `json:"pid"`
}

func (x *Xray) Status() XrayStatus {
	x.mu.Lock()
	defer x.mu.Unlock()
	st := XrayStatus{Running: x.proc != nil, Version: x.version}
	if x.proc != nil {
		st.StartedAt = x.started.Unix()
		st.PID = x.proc.cmd.Process.Pid
	}
	return st
}

func (x *Xray) Logs() []string { return x.logs.Lines() }

// LogsTail returns up to n most recent log lines (ring buffer keeps 500).
func (x *Xray) LogsTail(n int) []string { return x.logs.Tail(n) }

// LogBufferLen is the number of lines currently held in the ring buffer.
func (x *Xray) LogBufferLen() int { return x.logs.Count() }
