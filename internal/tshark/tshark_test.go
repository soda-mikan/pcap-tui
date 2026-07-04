package tshark

import "testing"

func TestParsePacketsFallsBackAcrossAddressFields(t *testing.T) {
	out := "1\t0.000000\t\t2001:db8::1\t2001:db8::1\t\t2001:db8::2\t2001:db8::2\tTCP\t74\t443 -> 55555 [SYN, ACK]\n" +
		"2\t0.010000\t\t\tARP host\t\t\tBroadcast\tARP\t42\tWho has 10.0.0.1?\n"

	packets := ParsePackets(out)
	if len(packets) != 2 {
		t.Fatalf("len(ParsePackets()) = %d, want 2", len(packets))
	}
	if packets[0].Source != "2001:db8::1" || packets[0].Destination != "2001:db8::2" {
		t.Fatalf("IPv6 fallback failed: %#v", packets[0])
	}
	if packets[1].Source != "ARP host" || packets[1].Destination != "Broadcast" {
		t.Fatalf("column fallback failed: %#v", packets[1])
	}
}

func TestParseStreamsAggregatesByStreamID(t *testing.T) {
	out := "1\t10.0.0.2\t\t55555\t93.184.216.34\t\t443\n" +
		"0\t10.0.0.1\t\t44444\t93.184.216.34\t\t80\n" +
		"1\t93.184.216.34\t\t443\t10.0.0.2\t\t55555\n"

	streams := ParseStreams(out)
	if len(streams) != 2 {
		t.Fatalf("len(ParseStreams()) = %d, want 2", len(streams))
	}
	if streams[0].ID != "0" || streams[0].PacketCount != 1 {
		t.Fatalf("stream 0 aggregation failed: %#v", streams[0])
	}
	if streams[1].ID != "1" || streams[1].PacketCount != 2 {
		t.Fatalf("stream 1 aggregation failed: %#v", streams[1])
	}
	if streams[1].Filter != "tcp.stream eq 1" {
		t.Fatalf("stream filter = %q, want tcp.stream eq 1", streams[1].Filter)
	}
	if streams[1].Source != "10.0.0.2" || streams[1].DestinationPort != "443" {
		t.Fatalf("stream endpoint capture failed: %#v", streams[1])
	}
}

func TestStreamCommandCombinesDisplayFilterWithTCP(t *testing.T) {
	got := StreamCommand("sample.pcap", "http")
	want := "tshark -r sample.pcap -Y '(http) && tcp'"
	if len(got) < len(want) || got[:len(want)] != want {
		t.Fatalf("StreamCommand() = %q, want prefix %q", got, want)
	}
}

func TestStreamIDForFrameCommand(t *testing.T) {
	got := StreamIDForFrameCommand("sample.pcap", "42")
	want := "tshark -r sample.pcap -Y 'frame.number == 42 && tcp' -T fields -e tcp.stream"
	if got != want {
		t.Fatalf("StreamIDForFrameCommand() = %q, want %q", got, want)
	}
}

func TestStreamPacketCommandUsesTwoPassReadFilter(t *testing.T) {
	got := StreamPacketCommand("sample.pcap", "42")
	want := "tshark -r sample.pcap -Y tcp -T fields -E occurrence=f -e tcp.stream"
	if len(got) < len(want) || got[:len(want)] != want {
		t.Fatalf("StreamPacketCommand() = %q, want prefix %q", got, want)
	}
}

func TestParseStreamPacketsKeepsOriginalFrameNumbers(t *testing.T) {
	out := "59\t13081\t17.494467000\t192.168.1.250\t\t192.168.1.250\t150.60.86.80\t\t150.60.86.80\tTCP\t66\t18132->80 [SYN]\n" +
		"60\t13082\t17.500000000\t10.0.0.1\t\t10.0.0.1\t10.0.0.2\t\t10.0.0.2\tTCP\t54\tother\n"

	packets := ParseStreamPackets(out, "59")
	if len(packets) != 1 {
		t.Fatalf("len(ParseStreamPackets()) = %d, want 1", len(packets))
	}
	if packets[0].No != "13081" || packets[0].Source != "192.168.1.250" || packets[0].Destination != "150.60.86.80" {
		t.Fatalf("stream packet parse failed: %#v", packets[0])
	}
}

func TestSplitPacketInspectSeparatesDetailsAndHex(t *testing.T) {
	out := "Frame 1: 74 bytes on wire\n" +
		"Ethernet II, Src: 00:11:22:33:44:55\n" +
		"        0000 00.. = Differentiated Services Codepoint: Default (0x00)\n" +
		"0000  00 11 22 33 44 55 66 77  16 01 02 03 04 05 06 07\n" +
		"0010  08 09 0a 0b 0c 0d 0e 0f\n"

	inspect := SplitPacketInspect(out)
	if inspect.Details != "Frame 1: 74 bytes on wire\nEthernet II, Src: 00:11:22:33:44:55\n        0000 00.. = Differentiated Services Codepoint: Default (0x00)" {
		t.Fatalf("Details = %q", inspect.Details)
	}
	if inspect.Hex != "0000  00 11 22 33 44 55 66 77  16 01 02 03 04 05 06 07\n0010  08 09 0a 0b 0c 0d 0e 0f" {
		t.Fatalf("Hex = %q", inspect.Hex)
	}
}

func TestShellCommandQuotesDisplayFilters(t *testing.T) {
	got := PacketCommand("sample capture.pcap", "tcp.port == 443")
	want := "tshark -r 'sample capture.pcap' -Y 'tcp.port == 443'"
	if len(got) < len(want) || got[:len(want)] != want {
		t.Fatalf("PacketCommand() = %q, want prefix %q", got, want)
	}
}
