package backupjobs

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // the zones of the nodes, on a server that has none
)

// logLine is a line of a task log as Proxmox gives it.
type logLine struct {
	N int    `json:"n"`
	T string `json:"t"`
}

// States of the backup of a guest.
const (
	ok             = "ok"
	okWarnings     = "ok_warnings"
	postStepFailed = "post_step_failed" // the data is safe, what came after failed
	failed         = "failed"
	running        = "running"
)

// result is what the history needs to know of the backup of one guest.
type result struct {
	VMID   int     `json:"vmid"`
	Status string  `json:"status"`
	Step   *string `json:"step"`
	Reason *string `json:"reason"`
}

// section is the part of a log about one guest.
type section struct {
	result
	Type          *string   `json:"type"`
	Name          *string   `json:"name"`
	Start         *int64    `json:"start"`
	End           *int64    `json:"end"`
	Duration      *int64    `json:"durationSec"`
	Archive       *string   `json:"archive"`
	Namespace     *string   `json:"namespace"`
	Transferred   *float64  `json:"transferredBytes"`
	Reused        *float64  `json:"reusedBytes"`
	ReusedPercent *float64  `json:"reusedPercent"`
	Zero          *float64  `json:"zeroBytes"`
	ArchiveSize   *float64  `json:"archiveSizeBytes"`
	Warnings      []string  `json:"warnings"`
	Errors        []string  `json:"errors"`
	Lines         []logLine `json:"lines"`

	closed             string // ok or failed, once the log says how it ended
	written            bool
	startText, endText *int64 // read as if they were UTC
	reusedLines        int
	percentLine        float64
	archived           *float64 // of the parts of a container
}

type taskLog struct {
	Command  *string    `json:"commandLine"`
	Guests   []*section `json:"guests"`
	JobLines []logLine  `json:"jobLines"`
	Error    *string    `json:"taskError"`
	Warnings int        `json:"taskWarnings"`
}

// summary is the part of a log the history keeps.
type summary struct {
	guests []result
	err    *string
}

func (l *taskLog) summary() summary {
	s := summary{err: l.Error}
	for _, g := range l.Guests {
		s.guests = append(s.guests, g.result)
	}
	return s
}

// logOptions say what the log itself does not.
type logOptions struct {
	Start   int64  // of the task, 0 when it is not known
	Running bool   // the task goes on
	Exit    string // how the task ended
	Offset  *int64 // of the clock of the node from UTC
}

const logTime = `(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})`

var (
	reStart         = regexp.MustCompile(`Starting Backup of VM (\d+) \((qemu|lxc)\)`)
	reFinish        = regexp.MustCompile(`Finished Backup of VM (\d+) \((\d+):(\d{2}):(\d{2})\)`)
	reFail          = regexp.MustCompile(`Backup of VM (\d+) failed - (.*)$`)
	reStartedAt     = regexp.MustCompile(`Backup started at ` + logTime)
	reEndedAt       = regexp.MustCompile(`(?:Backup finished at|Failed at) ` + logTime)
	reName          = regexp.MustCompile(`(?:VM|CT) Name: (.*)$`)
	reServerArchive = regexp.MustCompile(`creating Proxmox Backup Server archive '([^']+)'`)
	reFileArchive   = regexp.MustCompile(`creating vzdump archive '([^']+)'`)
	reNamespace     = regexp.MustCompile(`Starting backup: \[([^\]]*)\]:`)
	reTransferred   = regexp.MustCompile(`transferred ([\d.]+) (\w+) in \d+ seconds`)
	reContainer     = regexp.MustCompile(`: had to backup [\d.]+ \w+ of ([\d.]+) (\w+)`)
	reReused        = regexp.MustCompile(`backup was done incrementally, reused ([\d.]+) (\w+) \(([\d.]+)%\)`)
	reZero          = regexp.MustCompile(`backup is sparse: ([\d.]+) (\w+) \([\d.]+%\) total zero data`)
	reArchiveSize   = regexp.MustCompile(`archive file size: ([\d.]+)\s*(\w+)`)
	reTotal         = regexp.MustCompile(`Total bytes written: (\d+)`)
	reWritten       = regexp.MustCompile(`transferred [\d.]+ \w+ in \d+ seconds|archive file size:|had to backup|Total bytes written:|End Time:`)
	reTaskError     = regexp.MustCompile(`^TASK ERROR: (.*)$`)
	reTaskWarnings  = regexp.MustCompile(`^TASK WARNINGS: (\d+)`)
	reWarning       = regexp.MustCompile(`^WARN(?:ING)?: `)
)

var units = map[string]float64{"B": 1, "KIB": 1 << 10, "KB": 1 << 10, "MIB": 1 << 20, "MB": 1 << 20, "GIB": 1 << 30, "GB": 1 << 30, "TIB": 1 << 40, "TB": 1 << 40}

// parseSize reads a size as vzdump prints it, where a kilobyte is 1024 bytes.
func parseSize(number, unit string) *float64 {
	n, err := strconv.ParseFloat(number, 64)
	factor := units[strings.ToUpper(unit)]
	if err != nil || factor == 0 {
		return nil
	}
	n = math.Floor(n*factor + 0.5)
	return &n
}

func plus(sum, n *float64) *float64 {
	if n == nil {
		return sum
	}
	if sum != nil {
		return new(*sum + *n)
	}
	return n
}

func clock(text string) *int64 {
	var n [6]int
	for i, part := range strings.FieldsFunc(text, func(r rune) bool { return r == '-' || r == ' ' || r == ':' }) {
		n[i], _ = strconv.Atoi(part)
	}
	return new(time.Date(n[0], time.Month(n[1]), n[2], n[3], n[4], n[5], 0, time.UTC).Unix())
}

// read takes what a line says about the guest.
func (s *section) read(t string) {
	if m := reName.FindStringSubmatch(t); m != nil && s.Name == nil {
		s.Name = new(strings.TrimSpace(m[1]))
	}
	for _, re := range []*regexp.Regexp{reServerArchive, reFileArchive} {
		if m := re.FindStringSubmatch(t); m != nil {
			s.Archive = &m[1]
		}
	}
	if m := reNamespace.FindStringSubmatch(t); m != nil {
		if s.Namespace = nil; m[1] != "" {
			s.Namespace = &m[1]
		}
	}
	if m := reTransferred.FindStringSubmatch(t); m != nil {
		s.Transferred = parseSize(m[1], m[2])
	}
	if m := reContainer.FindStringSubmatch(t); m != nil {
		s.archived = plus(s.archived, parseSize(m[1], m[2]))
	}
	if m := reReused.FindStringSubmatch(t); m != nil {
		s.Reused = plus(s.Reused, parseSize(m[1], m[2]))
		s.reusedLines++
		s.percentLine, _ = strconv.ParseFloat(m[3], 64)
	}
	if m := reZero.FindStringSubmatch(t); m != nil {
		s.Zero = parseSize(m[1], m[2])
	}
	if m := reArchiveSize.FindStringSubmatch(t); m != nil {
		s.ArchiveSize = parseSize(m[1], m[2])
	}
	if m := reTotal.FindStringSubmatch(t); m != nil {
		s.Transferred = parseSize(m[1], "B")
	}
	if m := reStartedAt.FindStringSubmatch(t); m != nil {
		s.startText = clock(m[1])
	}
	s.written = s.written || reWritten.MatchString(t)
	if reWarning.MatchString(t) {
		s.Warnings = append(s.Warnings, t)
	}
	if strings.HasPrefix(t, "ERROR: ") {
		s.Errors = append(s.Errors, t)
	}
}

func postStep(reason string, errors []string) string {
	pruned := strings.Contains(reason, "error pruning backups")
	for _, e := range errors {
		pruned = pruned || strings.HasPrefix(e, "ERROR: prune '")
	}
	switch {
	case pruned:
		return "prune"
	case strings.Contains(reason, "protected flag"):
		return "protected"
	case strings.Contains(strings.ToLower(reason), "hook"):
		return "hook"
	}
	return "other"
}

// finish works out what the lines together mean.
func (s *section) finish(offset *int64, o logOptions) {
	if s.Transferred == nil {
		s.Transferred = s.archived
	}
	if s.Reused != nil {
		if s.reusedLines == 1 {
			s.ReusedPercent = &s.percentLine
		} else if s.Transferred != nil && *s.Transferred != 0 {
			s.ReusedPercent = new(math.Floor(*s.Reused / *s.Transferred * 1000 + 0.5) / 10)
		}
	}
	if offset != nil {
		if s.startText != nil {
			s.Start = new(*s.startText - *offset)
		}
		if s.endText != nil {
			s.End = new(*s.endText - *offset)
		}
	}
	if s.Duration == nil && s.Start != nil && s.End != nil {
		s.Duration = new(*s.End - *s.Start)
	}
	switch {
	case s.closed == ok && len(s.Warnings) > 0:
		s.Status = okWarnings
	case s.closed == ok:
		s.Status = ok
	case s.closed == failed && s.written:
		// vzdump prunes after the archive is complete.
		s.Status, s.Step = postStepFailed, new(postStep(*s.Reason, s.Errors))
	case s.closed == failed:
		s.Status = failed
	case o.Running:
		s.Status = running
	default:
		s.Status, s.Reason = failed, new("unknown")
		if o.Exit != "" {
			s.Reason = &o.Exit
		}
	}
}

// parseLog splits the log of a vzdump task into the parts of its guests.
func parseLog(lines []logLine, o logOptions) *taskLog {
	log := &taskLog{Guests: []*section{}, JobLines: []logLine{}}
	var current, last *section
	begin := func(vmid, kind string) *section {
		n, _ := strconv.Atoi(vmid)
		s := &section{result: result{VMID: n}, Warnings: []string{}, Errors: []string{}, Lines: []logLine{}}
		if kind != "" {
			s.Type = &kind
		}
		log.Guests = append(log.Guests, s)
		return s
	}
	isCurrent := func(vmid string) bool { return current != nil && strconv.Itoa(current.VMID) == vmid }
	for _, line := range lines {
		t := line.T
		if log.Command == nil && strings.Contains(t, startMarker) {
			log.Command = &t
		}
		if m := reStart.FindStringSubmatch(t); m != nil {
			current = begin(m[1], m[2])
			current.Lines = append(current.Lines, line)
			continue
		}
		if m := reFail.FindStringSubmatch(t); m != nil {
			if !isCurrent(m[1]) { // a guest that never started has only this line
				current = begin(m[1], "")
			}
			current.Lines, current.Errors = append(current.Lines, line), append(current.Errors, t)
			current.Reason, current.closed = new(strings.TrimSpace(m[2])), failed
			current, last = nil, current
			continue
		}
		if m := reFinish.FindStringSubmatch(t); m != nil && isCurrent(m[1]) {
			current.Lines = append(current.Lines, line)
			var n [3]int64
			for i := range n {
				n[i], _ = strconv.ParseInt(m[i+2], 10, 64)
			}
			current.Duration, current.closed = new(n[0]*3600+n[1]*60+n[2]), ok
			current, last = nil, current
			continue
		}
		if m := reEndedAt.FindStringSubmatch(t); m != nil && current == nil && last != nil {
			last.Lines, last.endText = append(last.Lines, line), clock(m[1])
			continue
		}
		if current != nil {
			current.Lines = append(current.Lines, line)
			current.read(t)
			continue
		}
		log.JobLines = append(log.JobLines, line)
		if m := reTaskError.FindStringSubmatch(t); m != nil {
			log.Error = new(strings.TrimSpace(m[1]))
		}
		if m := reTaskWarnings.FindStringSubmatch(t); m != nil {
			log.Warnings, _ = strconv.Atoi(m[1])
		}
	}

	offset := o.Offset
	for _, s := range log.Guests {
		if offset != nil || o.Start == 0 {
			break
		}
		if s.startText != nil {
			// The clock of the node is a number of quarters from UTC. Rounded
			// down, because a guest starts after the task and never before it.
			offset = new(int64(math.Floor(float64(*s.startText-o.Start)/900)) * 900)
		}
	}
	for _, s := range log.Guests {
		s.finish(offset, o)
	}
	return log
}

// zoneOffset is how far a time zone is from UTC at a time. ok is false for a
// zone that is not known.
func zoneOffset(zone string, at int64) (seconds int64, known bool) {
	if zone == "" || zone == "Local" {
		return 0, false
	}
	z, err := time.LoadLocation(zone)
	if err != nil {
		return 0, false
	}
	_, offset := time.Unix(at, 0).In(z).Zone()
	return int64(offset), true
}
