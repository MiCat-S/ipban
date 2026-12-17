package main

import (
	"bufio"
	"errors"
	"io"
	"os"
	"regexp"
	"strconv"
	"time"
)

// BusyBox syslogd writes local time without a year. Only take the program
// tag from the header, never from text supplied to an unrelated program.
var sshHeader = regexp.MustCompile(`^([A-Z][a-z]{2} [ 0-9]\d \d\d:\d\d:\d\d) \S+ auth(?:priv)?\.[a-z]+ sshd(?:-session|-auth)?(?:\.pam)?\[\d+\]: (.+)$`)

func parseSyslog(line string, now time.Time, live bool) (sshEvent, bool) {
	m := sshHeader.FindStringSubmatch(line)
	if m == nil {
		return sshEvent{}, false
	}
	// Live records are new by file position. syslogd can still be using
	// the old time zone after a system time zone change.
	if live {
		return parseSSH(m[2], now)
	}
	at, err := time.ParseInLocation("2006 "+time.Stamp, strconv.Itoa(now.Year())+" "+m[1], now.Location())
	if err != nil {
		return sshEvent{}, false
	}
	if at.After(now) {
		at = at.AddDate(-1, 0, 0)
	}
	if now.Sub(at) > loginHistory {
		return sshEvent{}, false
	}
	return parseSSH(m[2], at)
}

type syslogReader struct {
	path   string
	file   *os.File
	info   os.FileInfo
	offset int64
	live   bool
}

func (r *syslogReader) read(onEvent func(sshEvent)) error {
	info, err := r.file.Stat()
	if err != nil {
		return err
	}
	if info.Size() < r.offset {
		r.offset = 0
	}
	// Stop at the snapshot boundary. A partial line belongs to the next poll.
	reader := bufio.NewReader(io.NewSectionReader(r.file, r.offset, info.Size()-r.offset))
	now := time.Now()
	for {
		line, err := reader.ReadString('\n')
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		r.offset += int64(len(line))
		if event, ok := parseSyslog(line[:len(line)-1], now, r.live); ok {
			onEvent(event)
		}
	}
}

// Drain the open descriptor before moving on. BusyBox renames messages
// to messages.0, so the same file must never be read from the start again.
func (r *syslogReader) advance(path string, onEvent func(sshEvent)) error {
	next, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) && (path != r.path || r.file != nil) {
		// No archive yet, or between the rename and creation of messages.
		return nil
	}
	if err != nil {
		return err
	}
	info, err := next.Stat()
	if err != nil || os.SameFile(r.info, info) {
		next.Close()
		return err
	}
	if r.file != nil {
		if err := r.read(onEvent); err != nil {
			next.Close()
			return err
		}
		r.file.Close()
	}
	r.file, r.info, r.offset = next, info, 0
	return nil
}

func (r *syslogReader) poll(onEvent func(sshEvent)) error {
	current, err := os.Stat(r.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if !os.SameFile(r.info, current) {
		// At startup include login history. If two rotations happened
		// between polls, the intermediate file is still in messages.0.
		if err := r.advance(r.path+".0", onEvent); err != nil {
			return err
		}
		if err := r.advance(r.path, onEvent); err != nil {
			return err
		}
	}
	return r.read(onEvent)
}

func (r *syslogReader) follow(onEvent func(sshEvent)) error {
	r.live = true
	defer func() { r.file.Close() }()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for range tick.C {
		if err := r.poll(onEvent); err != nil {
			return err
		}
	}
	return nil
}
