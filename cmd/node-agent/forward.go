package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type forwardPos struct {
	offset int64
	id     string
}

func readForwardPos(path string) forwardPos {
	b, err := os.ReadFile(filepath.Clean(path))
	if err == nil {
		// Old sidecars contain just the decimal offset.
		raw, id, _ := strings.Cut(strings.TrimSpace(string(b)), " ")
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n >= 0 {
			return forwardPos{n, id}
		}
	}
	return forwardPos{offset: -1}
}

func writeForwardPos(rawPath string, pos forwardPos) error {
	// A fixed .tmp left by an older agent can still have mode 0644.
	path := filepath.Clean(rawPath)
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	_, writeErr := fmt.Fprintf(tmp, "%d %s", pos.offset, pos.id)
	if err := errors.Join(writeErr, tmp.Close()); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return nil
}

func (p forwardPos) startOffset(size int64, tailOnly bool) int64 {
	if p.offset < 0 && tailOnly {
		return size
	}
	if p.offset < 0 || p.offset > size {
		return 0
	}
	return p.offset
}

func logFileID(fi os.FileInfo) string {
	st := fi.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d", st.Dev, st.Ino)
}

type logFile struct {
	*os.File
	id string
}

// Keep handles open through rotation so compression or removal of the old
// pathname cannot discard an unacknowledged batch.
type logTail struct {
	path, posPath string
	log           *slog.Logger
	files         []logFile
	offset        int64
	warnedPos     bool
}

func (t *logTail) close() {
	for _, f := range t.files {
		_ = f.Close()
	}
}

func (t *logTail) save(offset int64) {
	t.offset = offset
	if err := writeForwardPos(t.posPath, forwardPos{offset, t.files[0].id}); err != nil && !t.warnedPos {
		t.log.Warn("cannot persist forward offset; set HPG_AGENT_STATE_DIR to a writable volume", "path", t.posPath, "err", err)
		t.warnedPos = true
	}
}

type rotation struct {
	path, id string
	number   int // zero for Caddy's timestamped files
	modTime  time.Time
}

// Start at the last known inode. If it expired, oldest-first retention
// leaves only newer files, so drain the entire remaining history.
func retainedRotations(path, id string) ([]rotation, error) {
	dir, base := filepath.Split(filepath.Clean(path))
	ext := filepath.Ext(base)
	prefix := strings.TrimSuffix(base, ext) + "-"
	// Split returns an empty directory for logs in the working directory.
	entries, err := os.ReadDir(filepath.Clean(dir))
	if err != nil {
		return nil, err
	}
	var numbered, timestamped []rotation
	for _, entry := range entries {
		name := entry.Name()
		var number int
		switch {
		case strings.HasPrefix(name, base+"."):
			number, err = strconv.Atoi(strings.TrimPrefix(name, base+"."))
			if err != nil || number <= 0 {
				continue
			}
		case strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ext):
			stamp := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ext)
			if _, err := time.Parse("2006-01-02T15-04-05", stamp); err != nil {
				continue
			}
		default:
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		r := rotation{filepath.Join(dir, name), logFileID(info), number, info.ModTime()}
		if number > 0 {
			numbered = append(numbered, r)
		} else {
			timestamped = append(timestamped, r)
		}
	}
	sort.Slice(numbered, func(i, j int) bool { return numbered[i].number > numbered[j].number })
	// ReadDir already sorted the timestamped files by name.
	history := append(numbered, timestamped...)
	if len(numbered) > 0 && len(timestamped) > 0 {
		// After a change of rotation scheme the names aren't comparable.
		sort.SliceStable(history, func(i, j int) bool { return history[i].modTime.Before(history[j].modTime) })
	}
	for i, r := range history {
		if r.id == id {
			return history[i:], nil
		}
	}
	return history, nil
}

// Decimal sidecars predate inode tracking. A rename updates the backup's
// ctime even if the last write was long before the checkpoint. Appending
// to an unchanged active log leaves that timestamp alone.
func (t *logTail) legacyOffset(offset int64, active os.FileInfo) (int64, error) {
	history, err := retainedRotations(t.path, "")
	if err != nil || len(history) == 0 {
		return offset, err
	}
	if current, err := os.Stat(filepath.Clean(t.path)); err != nil || !os.SameFile(active, current) {
		return 0, fmt.Errorf("log changed during rotation scan")
	}
	checkpoint, err := os.Stat(filepath.Clean(t.posPath))
	if err != nil {
		return 0, err
	}
	var st unix.Stat_t
	if err := unix.Stat(history[len(history)-1].path, &st); err != nil {
		return 0, err
	}
	// On filesystems with coarse timestamps a tie could hide a rotation.
	if st.Ctim.Nano() >= checkpoint.ModTime().UnixNano() {
		return 0, nil
	}
	return offset, nil
}

func (t *logTail) observe(tailOnly bool) error {
	const maxFiles = 8 // Bound pinned disk space during a prolonged panel outage.
	f, err := os.Open(filepath.Clean(t.path))
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	id := logFileID(fi)
	n := len(t.files)
	if n > 0 && t.files[n-1].id == id {
		return f.Close()
	}
	if n >= maxFiles {
		_ = f.Close()
		return fmt.Errorf("rotation backlog full")
	}
	var previous string
	if n == 0 {
		pos := readForwardPos(t.posPath)
		if pos.id == "" || pos.id == id {
			offset := pos.startOffset(fi.Size(), tailOnly)
			if pos.id == "" && pos.offset >= 0 && offset > 0 {
				offset, err = t.legacyOffset(offset, fi)
				if err != nil {
					_ = f.Close()
					return err
				}
			}
			t.files = append(t.files, logFile{f, id})
			t.save(offset)
			return nil
		}
		previous, t.offset = pos.id, pos.offset
	} else {
		previous = t.files[n-1].id
	}

	rotations, err := retainedRotations(t.path, previous)
	if err != nil {
		_ = f.Close()
		return err
	}
	// A second rename during the scan would put f in the history as well.
	if current, err := os.Stat(f.Name()); err != nil || !os.SameFile(fi, current) {
		_ = f.Close()
		return fmt.Errorf("log changed during rotation scan")
	}
	if len(rotations) == 0 || rotations[0].id != previous {
		t.log.Warn("previous log no longer on disk; resuming from oldest retained log", "path", t.path)
		if n == 0 {
			t.offset = 0
		}
	} else if n > 0 {
		rotations = rotations[1:] // The last observed inode is still open.
	}
	for _, r := range rotations {
		old, err := os.Open(filepath.Clean(r.path))
		if err != nil {
			_ = f.Close()
			return err
		}
		if info, err := old.Stat(); err != nil || logFileID(info) != r.id {
			_ = old.Close()
			_ = f.Close()
			return fmt.Errorf("rotation changed while opening %s", r.path)
		}
		t.files = append(t.files, logFile{old, r.id})
		if len(t.files) == maxFiles {
			// Resume discovery from the last queued inode as space frees up.
			return f.Close()
		}
	}
	t.files = append(t.files, logFile{f, id})
	if n == 0 {
		t.save(t.offset)
	}
	return nil
}

func (t *logTail) batch() ([]byte, error) {
	const maxRead = 8 << 20
	for len(t.files) > 0 {
		f := t.files[0]
		fi, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if fi.Size() < t.offset {
			t.save(0)
		}
		if fi.Size() > t.offset {
			buf, err := io.ReadAll(io.NewSectionReader(f, t.offset, maxRead))
			if err != nil {
				return nil, err
			}
			n, skip := wafBatchBounds(buf, len(buf) == maxRead)
			if skip {
				t.log.Warn("record exceeds read window; skipping to avoid stall", "path", t.path)
				t.save(t.offset + int64(len(buf)))
				return nil, nil
			}
			if n > 0 {
				return buf[:n], nil
			}
			if len(t.files) > 1 {
				t.log.Warn("incomplete final line in rotated log", "path", t.path)
			}
		}
		if len(t.files) == 1 {
			break
		}
		_ = f.Close()
		t.files = t.files[1:]
		t.save(0)
	}
	return nil, nil
}

func forwardLog(ctx context.Context, log *slog.Logger, c config, path string, deliver func([]byte) int) {
	tail := logTail{path: path, posPath: forwardPosPath(c.StateDir, path), log: log}
	defer tail.close()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	warned := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		err := tail.observe(c.ForwardTailOnly)
		if err != nil && !warned {
			log.Warn("cannot open current log; will retry", "path", path, "err", err)
		}
		warned = err != nil
		batch, err := tail.batch()
		if err != nil {
			log.Warn("cannot read log; will retry", "path", path, "err", err)
		} else if len(batch) > 0 {
			if n := deliver(batch); n > 0 {
				tail.save(tail.offset + int64(n))
			} else {
				log.Warn("log forward failed, will retry", "path", path, "bytes", len(batch))
			}
		}
	}
}
