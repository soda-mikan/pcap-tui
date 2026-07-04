package tshark

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"sort"
	"strconv"
	"strings"
)

type Packet struct {
	No          string
	Time        string
	Source      string
	Destination string
	Protocol    string
	Length      string
	Info        string
}

type Stream struct {
	ID              string
	Filter          string
	Source          string
	SourcePort      string
	Destination     string
	DestinationPort string
	PacketCount     int
}

type PacketInspect struct {
	Details string
	Hex     string
}

type Runner struct {
	path     string
	readPath string
}

type CommandError struct {
	Args   []string
	Stderr string
	Err    error
}

func (e *CommandError) Error() string {
	detail := strings.TrimSpace(e.Stderr)
	if detail == "" {
		detail = e.Err.Error()
	}
	return detail
}

func (e *CommandError) Unwrap() error {
	return e.Err
}

func NewRunner(readPath string) (*Runner, error) {
	path, err := exec.LookPath("tshark")
	if err != nil {
		return nil, errors.New("tshark was not found in PATH; install Wireshark/tshark and try again")
	}
	return &Runner{path: path, readPath: readPath}, nil
}

func (r *Runner) Packets(ctx context.Context, filter string) ([]Packet, error) {
	args := PacketArgs(r.readPath, filter)
	out, err := r.run(ctx, args...)
	if err != nil {
		return nil, err
	}
	return ParsePackets(out), nil
}

func (r *Runner) StreamPackets(ctx context.Context, streamID string) ([]Packet, error) {
	args := StreamPacketArgs(r.readPath, streamID)
	out, err := r.run(ctx, args...)
	if err != nil {
		return nil, err
	}
	return ParseStreamPackets(out, streamID), nil
}

func (r *Runner) Streams(ctx context.Context, filter string) ([]Stream, error) {
	args := StreamArgs(r.readPath, filter)
	out, err := r.run(ctx, args...)
	if err != nil {
		return nil, err
	}
	return ParseStreams(out), nil
}

func (r *Runner) InspectPacket(ctx context.Context, frameNo string) (PacketInspect, error) {
	args := PacketInspectArgs(r.readPath, frameNo)
	out, err := r.run(ctx, args...)
	if err != nil {
		return PacketInspect{}, err
	}
	return SplitPacketInspect(out), nil
}

func (r *Runner) StreamIDForFrame(ctx context.Context, frameNo string) (string, error) {
	args := StreamIDForFrameArgs(r.readPath, frameNo)
	out, err := r.run(ctx, args...)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

func (r *Runner) Follow(ctx context.Context, streamID string) (string, error) {
	args := FollowArgs(r.readPath, streamID)
	out, err := r.run(ctx, args...)
	if err != nil {
		return "", err
	}
	return out, nil
}

func (r *Runner) run(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, r.path, args...)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", &CommandError{Args: args, Stderr: stderr.String(), Err: err}
	}
	return stdout.String(), nil
}

func PacketArgs(readPath, filter string) []string {
	args := []string{
		"-r", readPath,
	}
	if strings.TrimSpace(filter) != "" {
		args = append(args, "-Y", filter)
	}
	return appendPacketFields(args)
}

func StreamPacketArgs(readPath, streamID string) []string {
	return []string{
		"-r", readPath,
		"-Y", "tcp",
		"-T", "fields",
		"-E", "occurrence=f",
		"-e", "tcp.stream",
		"-e", "frame.number",
		"-e", "frame.time_relative",
		"-e", "ip.src",
		"-e", "ipv6.src",
		"-e", "_ws.col.Source",
		"-e", "ip.dst",
		"-e", "ipv6.dst",
		"-e", "_ws.col.Destination",
		"-e", "_ws.col.Protocol",
		"-e", "frame.len",
		"-e", "_ws.col.Info",
	}
}

func appendPacketFields(args []string) []string {
	return append(args,
		"-T", "fields",
		"-E", "occurrence=f",
		"-e", "frame.number",
		"-e", "frame.time_relative",
		"-e", "ip.src",
		"-e", "ipv6.src",
		"-e", "_ws.col.Source",
		"-e", "ip.dst",
		"-e", "ipv6.dst",
		"-e", "_ws.col.Destination",
		"-e", "_ws.col.Protocol",
		"-e", "frame.len",
		"-e", "_ws.col.Info",
	)
}

func StreamArgs(readPath, filter string) []string {
	return []string{
		"-r", readPath,
		"-Y", andFilter(filter, "tcp"),
		"-T", "fields",
		"-E", "occurrence=f",
		"-e", "tcp.stream",
		"-e", "ip.src",
		"-e", "ipv6.src",
		"-e", "tcp.srcport",
		"-e", "ip.dst",
		"-e", "ipv6.dst",
		"-e", "tcp.dstport",
	}
}

func PacketInspectArgs(readPath, frameNo string) []string {
	return []string{
		"-r", readPath,
		"-Y", "frame.number == " + frameNo,
		"-V",
		"-x",
	}
}

func StreamIDForFrameArgs(readPath, frameNo string) []string {
	return []string{
		"-r", readPath,
		"-Y", "frame.number == " + frameNo + " && tcp",
		"-T", "fields",
		"-e", "tcp.stream",
	}
}

func FollowArgs(readPath, streamID string) []string {
	return []string{
		"-r", readPath,
		"-q",
		"-z", "follow,tcp,ascii," + streamID,
	}
}

func PacketCommand(readPath, filter string) string {
	return ShellCommand("tshark", PacketArgs(readPath, filter))
}

func StreamPacketCommand(readPath, streamID string) string {
	return ShellCommand("tshark", StreamPacketArgs(readPath, streamID))
}

func StreamCommand(readPath, filter string) string {
	return ShellCommand("tshark", StreamArgs(readPath, filter))
}

func PacketInspectCommand(readPath, frameNo string) string {
	return ShellCommand("tshark", PacketInspectArgs(readPath, frameNo))
}

func StreamIDForFrameCommand(readPath, frameNo string) string {
	return ShellCommand("tshark", StreamIDForFrameArgs(readPath, frameNo))
}

func FollowCommand(readPath, streamID string) string {
	return ShellCommand("tshark", FollowArgs(readPath, streamID))
}

func ShellCommand(name string, args []string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, name)
	for _, arg := range args {
		parts = append(parts, shellQuote(arg))
	}
	return strings.Join(parts, " ")
}

func ParsePackets(out string) []Packet {
	lines := splitLines(out)
	packets := make([]Packet, 0, len(lines))
	for _, line := range lines {
		fields := splitFields(line, 11)
		packets = append(packets, Packet{
			No:          fields[0],
			Time:        fields[1],
			Source:      firstNonEmpty(fields[2], fields[3], fields[4]),
			Destination: firstNonEmpty(fields[5], fields[6], fields[7]),
			Protocol:    fields[8],
			Length:      fields[9],
			Info:        fields[10],
		})
	}
	return packets
}

func ParseStreamPackets(out, streamID string) []Packet {
	lines := splitLines(out)
	packets := make([]Packet, 0, len(lines))
	for _, line := range lines {
		fields := splitFields(line, 12)
		if fields[0] != streamID {
			continue
		}
		packets = append(packets, Packet{
			No:          fields[1],
			Time:        fields[2],
			Source:      firstNonEmpty(fields[3], fields[4], fields[5]),
			Destination: firstNonEmpty(fields[6], fields[7], fields[8]),
			Protocol:    fields[9],
			Length:      fields[10],
			Info:        fields[11],
		})
	}
	return packets
}

func ParseStreams(out string) []Stream {
	type aggregate struct {
		stream Stream
	}

	streams := map[string]*aggregate{}
	for _, line := range splitLines(out) {
		fields := splitFields(line, 7)
		id := fields[0]
		if id == "" {
			continue
		}
		item, ok := streams[id]
		if !ok {
			item = &aggregate{stream: Stream{ID: id, Filter: "tcp.stream eq " + id}}
			streams[id] = item
		}
		item.stream.PacketCount++
		if item.stream.Source == "" {
			item.stream.Source = firstNonEmpty(fields[1], fields[2])
		}
		if item.stream.SourcePort == "" {
			item.stream.SourcePort = fields[3]
		}
		if item.stream.Destination == "" {
			item.stream.Destination = firstNonEmpty(fields[4], fields[5])
		}
		if item.stream.DestinationPort == "" {
			item.stream.DestinationPort = fields[6]
		}
	}

	result := make([]Stream, 0, len(streams))
	for _, item := range streams {
		result = append(result, item.stream)
	}
	sort.Slice(result, func(i, j int) bool {
		left, leftErr := strconv.Atoi(result[i].ID)
		right, rightErr := strconv.Atoi(result[j].ID)
		if leftErr == nil && rightErr == nil {
			return left < right
		}
		return result[i].ID < result[j].ID
	})
	return result
}

func SplitPacketInspect(out string) PacketInspect {
	var details []string
	var hex []string
	for _, line := range splitLines(out) {
		if isHexDumpLine(line) {
			hex = append(hex, line)
			continue
		}
		details = append(details, line)
	}
	return PacketInspect{
		Details: strings.TrimSpace(strings.Join(details, "\n")),
		Hex:     strings.TrimSpace(strings.Join(hex, "\n")),
	}
}

func andFilter(filter, required string) string {
	filter = strings.TrimSpace(filter)
	if filter == "" {
		return required
	}
	return "(" + filter + ") && " + required
}

func splitLines(out string) []string {
	out = strings.ReplaceAll(out, "\r\n", "\n")
	out = strings.TrimRight(out, "\n")
	if out == "" {
		return nil
	}
	return strings.Split(out, "\n")
}

func isHexDumpLine(line string) bool {
	line = strings.TrimLeft(line, " \t")
	if len(line) < 5 {
		return false
	}
	for _, r := range line[:4] {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	if line[4] != ' ' && line[4] != '\t' {
		return false
	}
	rest := strings.TrimLeft(line[4:], " \t")
	if len(rest) < 2 || !isHexDigit(rest[0]) || !isHexDigit(rest[1]) {
		return false
	}
	return len(rest) == 2 || rest[2] == ' ' || rest[2] == '\t'
}

func isHexDigit(char byte) bool {
	return (char >= '0' && char <= '9') || (char >= 'a' && char <= 'f') || (char >= 'A' && char <= 'F')
}

func splitFields(line string, count int) []string {
	fields := strings.SplitN(line, "\t", count)
	for len(fields) < count {
		fields = append(fields, "")
	}
	return fields
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func shellQuote(value string) string {
	if value == "" {
		return "''"
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			continue
		}
		switch r {
		case '_', '-', '.', '/', ':', '=', ',':
			continue
		}
		return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
	}
	return value
}
