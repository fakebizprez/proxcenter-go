package tasks

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// progress is how far a task is. Every text is "" when the log does not say.
type progress struct {
	percent             float64
	message, speed, eta string
}

// leading reads the number a text starts with, as parseFloat does.
func leading(s string) float64 {
	n, _ := strconv.ParseFloat(leadingNumber.FindString(s), 64)
	return n
}

var leadingNumber = regexp.MustCompile(`^\d*\.?\d*`)

var powers = map[string]float64{"b": 0, "k": 1, "m": 2, "g": 3, "t": 4, "p": 5}

// size is a size in a log, such as "512.0" and "MiB". All units are binary.
func size(value, unit string) float64 {
	unit = strings.ToLower(unit)
	letter := strings.TrimSuffix(strings.TrimSuffix(unit, "b"), "i")
	if power, ok := powers[letter]; ok && letter != "p" {
		return leading(value) * math.Pow(1024, power)
	}
	return leading(value) // bytes, or a unit nobody knows
}

func speed(perSecond float64) string {
	for _, u := range []struct {
		name string
		size float64
	}{{"GiB/s", 1 << 30}, {"MiB/s", 1 << 20}, {"KiB/s", 1 << 10}} {
		if perSecond >= u.size || u.name == "KiB/s" && perSecond > 0 {
			return loose.Fixed(perSecond/u.size, 1) + " " + u.name
		}
	}
	return ""
}

// left is a time in its two largest units.
func left(seconds float64) string {
	whole := func(x float64) int64 { return int64(math.Floor(x)) }
	rounded := func(x float64) int64 { return int64(math.Floor(x + 0.5)) }
	switch {
	case seconds < 0:
		return "—"
	case seconds < 60:
		return fmt.Sprintf("%ds", rounded(seconds))
	case seconds < 3600:
		return fmt.Sprintf("%dm %ds", whole(seconds/60), rounded(math.Mod(seconds, 60)))
	}
	return fmt.Sprintf("%dh %dm", whole(seconds/3600), whole(math.Mod(seconds, 3600)/60))
}

func transfer(done, total float64) string {
	return "Transfer: " + loose.Bytes(done) + " / " + loose.Bytes(total)
}

// What a migration writes. The second group is about containers and machines
// that are off: zfs announces a size, and the import tells when a disk is over.
var (
	diskCopied    = regexp.MustCompile(`(?i)(drive-\S+|scsi\d+|virtio\d+|ide\d+|sata\d+|efidisk\d+):\s*transferred\s+([\d.]+)\s*([a-z_]\w*)\s+of\s+([\d.]+)\s*([a-z_]\w*)\s*\(([\d.]+)%\)(?:\s+in\s+(\d+)s)?`)
	diskReady     = regexp.MustCompile(`(?i)(?:(drive-\S+)\s\D*|((?:scsi|virtio|ide|sata|efidisk)\d+)\D+)(\d[\d.]*)\s*([a-z_]\w*)\b.*ready$`)
	memoryCopied  = regexp.MustCompile(`(?i)migration active.*?transferred\s+([\d.]+)\s*([a-z_]\w*)\s+of\s+([\d.]+)\s*([a-z_]\w*)\s+VM-state,?\s*([\d.]+)\s*([a-z_]\w*)/s`)
	averageSpeed  = regexp.MustCompile(`(?i)average migration speed:\s*([\d.]+)\s*([a-z_]\w*)/s`)
	migrated      = regexp.MustCompile(`(?i)migration finished successfully`)
	memoryStarts  = regexp.MustCompile(`(?i)starting online/live migration`)
	memoryDone    = regexp.MustCompile(`(?i)migration (completed|status: completed)`)
	mirrorsReady  = regexp.MustCompile(`(?i)all 'mirror' jobs are ready`)
	mirrorsSwitch = regexp.MustCompile(`(?i)switching mirror jobs to actively synced mode`)

	zfsSize      = regexp.MustCompile(`(?i)(?:full|incremental) send of \S+/(?:vm|base|subvol)-\d+-(disk-\d+)(?:@\S+)? estimated size is\s+([\d.]+)\s*([KMGT]?)`)
	zfsCopied    = regexp.MustCompile(`(?i)^\d{2}:\d{2}:\d{2}\s+([\d.]+)(?:\s*([KMGT]))?\s+\S+/(?:vm|base|subvol)-\d+-(disk-\d+)`)
	diskImported = regexp.MustCompile(`(?i)volume\s+'[^']*:(?:vm|base|subvol)-\d+-(disk-\d+)'\s+is\s+'[^']+'\s+on the target`)
	copyStarts   = regexp.MustCompile(`(?i)starting (?:remote )?(?:storage )?migration`)
)

type disk struct {
	name               string
	total, sent, speed float64
}

type phase int

const (
	begins phase = iota
	copiesDisks
	copiesMemory
	finalizes
	migrationDone
)

// migrationProgress reads the log of a migration. The disks and the memory
// count together, by size.
func migrationProgress(log []logLine) progress {
	const starting = "Starting..."
	if len(log) == 0 {
		return progress{message: starting}
	}
	var (
		disks                       []*disk
		now                         phase
		message                     = starting
		memory, memorySent, average float64
		current                     float64
	)
	find := func(name string) *disk {
		if i := slices.IndexFunc(disks, func(d *disk) bool { return d.name == name }); i >= 0 {
			return disks[i]
		}
		return nil
	}
	open := func(name string) *disk {
		d := find(name)
		if d == nil {
			d = &disk{name: name}
			disks = append(disks, d)
		}
		return d
	}
	for _, l := range log {
		text := l.Text
		if migrated.MatchString(text) {
			now, message = migrationDone, "Migration completed successfully"
			continue
		}
		if m := diskCopied.FindStringSubmatch(text); m != nil {
			d := open(m[1])
			d.sent, d.total, d.speed = size(m[2], m[3]), size(m[4], m[5]), 0
			if seconds := leading(m[7]); seconds > 0 {
				d.speed = d.sent / seconds
			}
			now, current, message = copiesDisks, d.speed, d.name+": "+loose.Bytes(d.sent)+" / "+loose.Bytes(d.total)
			continue
		}
		if m := diskReady.FindStringSubmatch(text); m != nil {
			if d := find(m[1] + m[2]); d != nil {
				d.sent = d.total
			}
			continue
		}
		switch {
		case mirrorsReady.MatchString(text):
			message = "Disks synchronized"
			continue
		case mirrorsSwitch.MatchString(text):
			message = "Active sync..."
			continue
		case memoryStarts.MatchString(text):
			now, message = copiesMemory, "Live memory migration..."
			continue
		}
		if m := memoryCopied.FindStringSubmatch(text); m != nil {
			memorySent, memory, current = size(m[1], m[2]), size(m[3], m[4]), size(m[5], m[6])
			now, message = copiesMemory, "Memory: "+loose.Bytes(memorySent)+" / "+loose.Bytes(memory)
			continue
		}
		if m := averageSpeed.FindStringSubmatch(text); m != nil {
			average = size(m[1], m[2])
			continue
		}
		if memoryDone.MatchString(text) {
			now, message = finalizes, "Finalizing..."
			continue
		}
		switch {
		case strings.Contains(text, "starting migration of VM"):
			message = "Starting migration..."
		case strings.Contains(text, "starting storage migration"):
			now, message = copiesDisks, "Storage migration..."
		case strings.Contains(text, "stopping NBD"):
			now, message = finalizes, "Cleaning up..."
		}
		if m := zfsSize.FindStringSubmatch(text); m != nil {
			d := open(m[1])
			d.total = size(m[2], m[3])
			now, message = copiesDisks, d.name+": starting ("+loose.Bytes(d.total)+")"
		} else if m := zfsCopied.FindStringSubmatch(text); m != nil {
			if d, sent := find(m[3]), size(m[1], m[2]); d != nil && sent > d.sent {
				d.sent = sent
				now, message = copiesDisks, d.name+": "+loose.Bytes(sent)+" / "+loose.Bytes(d.total)
			}
		} else if m := diskImported.FindStringSubmatch(text); m != nil {
			d := open(m[1])
			d.total = max(d.total, 1) // not every storage tells the size
			d.sent = d.total
			now, message = copiesDisks, d.name+" imported on target"
		} else if copyStarts.MatchString(text) {
			now = copiesDisks
			if message == starting {
				message = "Storage migration..."
			}
		}
	}

	var total, sent, speeds, moving float64
	for _, d := range disks {
		total, sent = total+d.total, sent+d.sent
		if d.speed > 0 {
			speeds, moving = speeds+d.speed, moving+1
		}
	}
	if now >= copiesMemory && memory > 0 {
		total, sent = total+memory, sent+memorySent
	}
	p := progress{message: message}
	switch {
	case now == migrationDone:
		p.percent = 100
	case total > 0 && now == finalizes:
		p.percent = max(sent/total*100, 95)
	case total > 0:
		p.percent = sent / total * 100 * 0.95 // the last steps take the rest
	}
	p.percent = min(loose.Round(p.percent, 1), 100)
	if average > 0 {
		current = average
	} else if moving > 0 {
		current = speeds / moving
	}
	p.speed = speed(current)
	if current > 0 && total > sent {
		p.eta = left((total - sent) / current)
	}
	if (now == copiesDisks || now == copiesMemory) && total > 0 {
		p.message = transfer(sent, total)
	}
	return p
}

// move is the progress of a move of a disk. All but the percentage is null when
// the log only has that. Left is 0 when all is copied.
type move struct {
	Percent float64  `json:"percent"`
	Sent    *float64 `json:"doneBytes"`
	Total   *float64 `json:"totalBytes"`
	Speed   *float64 `json:"bytesPerSec"`
	Left    *float64 `json:"etaSec"`
}

var (
	moved     = regexp.MustCompile(`(?i)transferred\s+(\d+(?:\.\d+)?)\s*([a-z]+)\s+of\s+(\d+(?:\.\d+)?)\s*([a-z]+)\s*\((\d+(?:\.\d+)?)%\)(?:\s+in\s+(?:(\d+)h\s*)?(?:(\d+)m\s*)?(\d+)s)?`)
	percentIn = regexp.MustCompile(`(?:^|[^\d.,])(\d{1,3}(?:\.\d+)?)%`)
	unitOf    = regexp.MustCompile(`(?i)^([bkmgtp])(?:i?b)?$`)
)

// moveProgress reads the last line of a log that tells about progress. A mirror
// says how long it has been copying. For another copy the age of the task, or
// 0, counts.
func moveProgress(log []logLine, age int64) *move {
	for _, l := range slices.Backward(log) {
		if m := moved.FindStringSubmatch(l.Text); m != nil {
			p := &move{Percent: min(100, leading(m[5]))}
			from, to := unitOf.FindStringSubmatch(m[2]), unitOf.FindStringSubmatch(m[4])
			if from == nil || to == nil {
				return p
			}
			sent, total := leading(m[1])*math.Pow(1024, powers[strings.ToLower(from[1])]), leading(m[3])*math.Pow(1024, powers[strings.ToLower(to[1])])
			p.Sent, p.Total = &sent, &total
			seconds := float64(age)
			if m[8] != "" {
				seconds = leading(m[6])*3600 + leading(m[7])*60 + leading(m[8])
			}
			if seconds > 0 && sent > 0 {
				p.Speed = new(sent / seconds)
			}
			if sent >= total {
				p.Left = new(0.0)
			} else if p.Speed != nil {
				p.Left = new(loose.Round((total-sent) / *p.Speed, 0))
			}
			return p
		}
		if m := percentIn.FindStringSubmatch(l.Text); m != nil {
			return &move{Percent: min(100, leading(m[1]))}
		}
	}
	return nil
}

func (m *move) progress() (p progress) {
	if m == nil {
		return p
	}
	p.percent = loose.Round(m.Percent, 1)
	if m.Sent != nil {
		p.message = transfer(*m.Sent, *m.Total)
	}
	if m.Speed != nil {
		p.speed = speed(*m.Speed)
	}
	if m.Left != nil && *m.Left != 0 {
		p.eta = left(*m.Left)
	}
	return p
}

var (
	anyPercent  = regexp.MustCompile(`(\d+(?:\.\d+)?)\s*%`)
	anyTransfer = regexp.MustCompile(`(?i)transferred\s+([\d.]+)\s*([a-z_]\w*)\s+of\s+([\d.]+)\s*([a-z_]\w*)`)
	anySpeed    = regexp.MustCompile(`([\d.]+)\s*([A-Za-z_]\w*)/s`)
	download    = regexp.MustCompile(`(\d+)%\s+([\d.]+)([KMG])\s+(\d+[hm]\d+[ms]|\d+[hms])`) // "5% 2.22M 4m16s"
)

// otherProgress reads the log of any other task. Most say nothing, and then the
// message is empty so that no bar is shown.
func otherProgress(log []logLine) (p progress) {
	for _, l := range log {
		if m := anyPercent.FindStringSubmatch(l.Text); m != nil {
			p.percent = max(p.percent, leading(m[1]))
		}
		if m := anyTransfer.FindStringSubmatch(l.Text); m != nil {
			p.message = fmt.Sprintf("Transfer: %s %s / %s %s", m[1], m[2], m[3], m[4])
		}
		if m := anySpeed.FindStringSubmatch(l.Text); m != nil {
			p.speed = m[1] + " " + m[2] + "/s"
		}
		if m := download.FindStringSubmatch(l.Text); m != nil {
			p.speed, p.eta = m[2]+" "+m[3]+"iB/s", m[4]
		}
		if strings.Contains(l.Text, "TASK OK") {
			p.percent, p.message = 100, "Completed successfully"
		}
	}
	return p
}
