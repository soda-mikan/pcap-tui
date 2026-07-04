package ui

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"unicode"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"pcap-tui/internal/tshark"
)

type viewMode int

const (
	viewPackets viewMode = iota
	viewStreams
	viewFollow
)

type UI struct {
	app       *tview.Application
	appPages  *tview.Pages
	mainPages *tview.Pages

	title       *tview.TextView
	statusPages *tview.Pages
	statusLine  *tview.TextView
	filterInput *tview.InputField
	commandLine *tview.TextView
	keysLine    *tview.TextView

	packetPage   *tview.Flex
	packetLower  *tview.Flex
	packetTable  *tview.Table
	packetDetail *tview.TextView
	packetBytes  *tview.TextView
	followView   *tview.TextView

	appName            string
	readPath           string
	runner             *tshark.Runner
	mode               viewMode
	displayFilter      string
	activeFilter       string
	message            string
	messageOK          bool
	packets            []tshark.Packet
	packetInspectCache map[string]tshark.PacketInspect
	inspectedFrame     string
	followID           string
	streamID           string
	detailVisible      bool
	filtering          bool
	helpOpen           bool
}

func Run(appName, readPath string, runner *tshark.Runner) error {
	ui := newUI(appName, readPath, runner)
	ui.loadPackets("")
	stopOnSignal(ui.app)
	return ui.app.Run()
}

func newUI(appName, readPath string, runner *tshark.Runner) *UI {
	u := &UI{
		app:       tview.NewApplication(),
		appPages:  tview.NewPages(),
		mainPages: tview.NewPages(),
		appName:   appName,
		readPath:  readPath,
		runner:    runner,
		mode:      viewPackets,
	}

	u.title = tview.NewTextView().
		SetDynamicColors(true).
		SetTextColor(tcell.ColorWhite)

	u.statusLine = tview.NewTextView().
		SetDynamicColors(true).
		SetTextColor(tcell.ColorWhite)

	u.filterInput = tview.NewInputField().
		SetLabel("Filter: ").
		SetFieldWidth(0)
	u.filterInput.SetDoneFunc(func(key tcell.Key) {
		switch key {
		case tcell.KeyEnter:
			u.applyFilter(u.filterInput.GetText())
		case tcell.KeyEsc:
			u.cancelFilter()
		}
	})

	u.statusPages = tview.NewPages().
		AddPage("status", u.statusLine, true, true).
		AddPage("filter", u.filterInput, true, false)

	u.commandLine = tview.NewTextView().
		SetDynamicColors(true).
		SetTextColor(tcell.ColorWhite)
	u.keysLine = tview.NewTextView().
		SetDynamicColors(true).
		SetTextColor(tcell.ColorWhite)

	u.packetTable = newTable()
	u.packetTable.SetSelectionChangedFunc(func(row, _ int) {
		u.inspectPacketAtRow(row)
	})
	u.packetDetail = newTextPane("Packet Details")
	u.packetBytes = newTextPane("Packet Bytes")
	u.packetLower = tview.NewFlex().SetDirection(tview.FlexColumn).
		AddItem(u.packetDetail, 0, 1, false).
		AddItem(u.packetBytes, 0, 1, false)
	u.packetPage = tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(u.packetTable, 0, 1, true).
		AddItem(u.packetLower, 0, 0, false)

	u.followView = tview.NewTextView().
		SetScrollable(true).
		SetWrap(false).
		SetTextColor(tcell.ColorWhite)

	u.mainPages.
		AddPage("packets", u.packetPage, true, true).
		AddPage("follow", u.followView, true, false)

	mainFlex := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(u.title, 1, 0, false).
		AddItem(u.mainPages, 0, 1, true).
		AddItem(u.statusPages, 1, 0, false).
		AddItem(u.commandLine, 1, 0, false).
		AddItem(u.keysLine, 1, 0, false)

	u.appPages.AddPage("main", mainFlex, true, true)
	u.appPages.AddPage("help", u.helpModal(), true, false)
	u.app.SetRoot(u.appPages, true)
	u.app.SetInputCapture(u.handleKey)
	mainFlex.SetInputCapture(u.handleKey)
	u.mainPages.SetInputCapture(u.handleKey)
	u.packetPage.SetInputCapture(u.handleKey)
	u.packetLower.SetInputCapture(u.handleKey)
	u.packetTable.SetInputCapture(u.handleKey)
	u.packetDetail.SetInputCapture(u.handleKey)
	u.packetBytes.SetInputCapture(u.handleKey)
	u.followView.SetInputCapture(u.handleKey)
	u.filterInput.SetInputCapture(u.handleKey)
	u.renderChrome()
	return u
}

func newTable() *tview.Table {
	return tview.NewTable().
		SetBorders(false).
		SetSelectable(true, false).
		SetFixed(1, 0)
}

func newTextPane(title string) *tview.TextView {
	view := tview.NewTextView().
		SetScrollable(true).
		SetWrap(false).
		SetTextColor(tcell.ColorWhite)
	view.SetBorder(true).
		SetBorderColor(tcell.ColorGray).
		SetTitle(" " + title + " ").
		SetTitleColor(tcell.ColorAqua)
	return view
}

func (u *UI) handleKey(event *tcell.EventKey) *tcell.EventKey {
	if u.helpOpen {
		switch event.Key() {
		case tcell.KeyEsc:
			u.hideHelp()
			return nil
		}
		switch unicode.ToLower(event.Rune()) {
		case 'b', '?':
			u.hideHelp()
			return nil
		case 'q':
			u.app.Stop()
			return nil
		}
		return event
	}

	if u.filtering {
		return event
	}

	switch event.Key() {
	case tcell.KeyCtrlC:
		u.app.Stop()
		return nil
	case tcell.KeyEnter:
		if u.mode == viewStreams {
			u.openFollowStream()
			return nil
		}
	case tcell.KeyEsc:
		u.goBack()
		return nil
	}

	switch unicode.ToLower(event.Rune()) {
	case 'q':
		u.app.Stop()
		return nil
	case '/':
		u.startFilter()
		return nil
	case 's':
		u.showSelectedStream()
		return nil
	case 'p':
		u.showPackets()
		return nil
	case 'b':
		u.goBack()
		return nil
	case 'd':
		u.toggleDetails()
		return nil
	case '1':
		u.app.SetFocus(u.packetTable)
		return nil
	case '2':
		u.focusPacketDetail()
		return nil
	case '3':
		u.focusPacketBytes()
		return nil
	case '[':
		u.scrollText(u.packetDetail, -8)
		return nil
	case ']':
		u.scrollText(u.packetDetail, 8)
		return nil
	case '{':
		u.scrollText(u.packetBytes, -8)
		return nil
	case '}':
		u.scrollText(u.packetBytes, 8)
		return nil
	case '?':
		u.showHelp()
		return nil
	}

	return event
}

func (u *UI) loadPackets(filter string) {
	packets, err := u.runner.Packets(context.Background(), filter)
	if err != nil {
		u.setMessage(shortError(err), false)
		u.renderChrome()
		return
	}
	u.activeFilter = strings.TrimSpace(filter)
	u.loadPacketRows(packets)
}

func (u *UI) loadStreamPackets(streamID string) {
	packets, err := u.runner.StreamPackets(context.Background(), streamID)
	if err != nil {
		u.setMessage(shortError(err), false)
		u.renderChrome()
		return
	}
	u.activeFilter = "tcp.stream eq " + streamID
	u.loadPacketRows(packets)
}

func (u *UI) loadPacketRows(packets []tshark.Packet) {
	u.packets = packets
	u.packetInspectCache = map[string]tshark.PacketInspect{}
	u.inspectedFrame = ""
	u.fillPacketTable(packets)
	if len(packets) == 0 {
		u.clearPacketInspect("No packet selected.")
		u.setMessage("No packets matched. Press / to change the filter.", true)
	} else {
		u.clearMessage()
	}
	if u.detailVisible {
		u.inspectPacketAtRow(1)
	}
	u.renderChrome()
}

func (u *UI) applyFilter(filter string) {
	u.filtering = false
	u.statusPages.SwitchToPage("status")
	u.app.SetFocus(u.packetTable)
	u.mode = viewPackets
	u.streamID = ""
	u.mainPages.SwitchToPage("packets")
	u.displayFilter = strings.TrimSpace(filter)
	u.loadPackets(u.displayFilter)
}

func (u *UI) startFilter() {
	u.filtering = true
	u.filterInput.SetText(u.displayFilter)
	u.statusPages.SwitchToPage("filter")
	u.app.SetFocus(u.filterInput)
}

func (u *UI) cancelFilter() {
	u.filtering = false
	u.filterInput.SetText(u.displayFilter)
	u.statusPages.SwitchToPage("status")
	u.app.SetFocus(u.packetTable)
	u.renderChrome()
}

func (u *UI) showPackets() {
	u.mode = viewPackets
	u.streamID = ""
	u.mainPages.SwitchToPage("packets")
	u.app.SetFocus(u.packetTable)
	u.clearMessage()
	u.loadPackets(u.displayFilter)
}

func (u *UI) showSelectedStream() {
	frameNo := u.selectedFrameNo()
	if frameNo == "" {
		u.setMessage("No packet selected.", false)
		u.renderChrome()
		return
	}
	streamID, err := u.runner.StreamIDForFrame(context.Background(), frameNo)
	if err != nil {
		u.setMessage(shortError(err), false)
		u.renderChrome()
		return
	}
	if streamID == "" {
		u.setMessage("Selected packet is not part of a TCP stream.", true)
		u.renderChrome()
		return
	}

	u.streamID = streamID
	u.followID = streamID
	u.mode = viewStreams
	u.mainPages.SwitchToPage("packets")
	u.app.SetFocus(u.packetTable)
	u.loadStreamPackets(streamID)
}

func (u *UI) openFollowStream() {
	if u.streamID == "" {
		u.setMessage("No TCP stream selected.", false)
		u.renderChrome()
		return
	}

	out, err := u.runner.Follow(context.Background(), u.streamID)
	if err != nil {
		u.setMessage(shortError(err), false)
		u.renderChrome()
		return
	}
	if strings.TrimSpace(out) == "" {
		out = "(no stream content returned)"
	}
	u.followID = u.streamID
	u.followView.SetText(out)
	u.followView.ScrollToBeginning()
	u.mode = viewFollow
	u.mainPages.SwitchToPage("follow")
	u.app.SetFocus(u.followView)
	u.clearMessage()
	u.renderChrome()
}

func (u *UI) goBack() {
	switch u.mode {
	case viewFollow:
		if u.streamID != "" {
			u.mode = viewStreams
			u.mainPages.SwitchToPage("packets")
			u.app.SetFocus(u.packetTable)
		} else {
			u.showPackets()
			return
		}
	case viewStreams:
		u.showPackets()
		return
	}
	u.renderChrome()
}

func (u *UI) fillPacketTable(packets []tshark.Packet) {
	u.packetTable.Clear()
	setHeader(u.packetTable, []string{"No.", "Time", "Source", "Destination", "Proto", "Len", "Info"})
	if len(packets) == 0 {
		u.packetTable.SetCell(1, 0, tview.NewTableCell("No packets matched. Press / to change the filter.").
			SetTextColor(tcell.ColorYellow).
			SetSelectable(false).
			SetExpansion(1))
		return
	}
	for row, packet := range packets {
		values := []string{
			packet.No,
			packet.Time,
			packet.Source,
			packet.Destination,
			packet.Protocol,
			packet.Length,
			packet.Info,
		}
		setRow(u.packetTable, row+1, values)
	}
	if len(packets) > 0 {
		u.packetTable.Select(1, 0)
	}
}

func (u *UI) inspectPacketAtRow(row int) {
	if !u.detailVisible {
		return
	}
	if row <= 0 || row > len(u.packets) {
		return
	}
	frameNo := u.packets[row-1].No
	if frameNo == "" || frameNo == u.inspectedFrame {
		return
	}

	u.inspectedFrame = frameNo
	if cached, ok := u.packetInspectCache[frameNo]; ok {
		u.renderPacketInspect(cached)
		return
	}

	u.packetDetail.SetText("Loading frame " + frameNo + "...")
	u.packetBytes.SetText("Loading frame " + frameNo + "...")
	inspect, err := u.runner.InspectPacket(context.Background(), frameNo)
	if err != nil {
		u.clearPacketInspect(shortError(err))
		return
	}
	if inspect.Details == "" {
		inspect.Details = "(no packet details returned)"
	}
	if inspect.Hex == "" {
		inspect.Hex = "(no packet bytes returned)"
	}
	u.packetInspectCache[frameNo] = inspect
	u.renderPacketInspect(inspect)
}

func (u *UI) renderPacketInspect(inspect tshark.PacketInspect) {
	u.packetDetail.SetText(inspect.Details)
	u.packetDetail.ScrollToBeginning()
	u.packetBytes.SetText(inspect.Hex)
	u.packetBytes.ScrollToBeginning()
}

func (u *UI) clearPacketInspect(message string) {
	u.packetDetail.SetText(message)
	u.packetBytes.SetText(message)
}

func (u *UI) selectedFrameNo() string {
	row, _ := u.packetTable.GetSelection()
	if row <= 0 || row > len(u.packets) {
		return ""
	}
	return u.packets[row-1].No
}

func (u *UI) toggleDetails() {
	u.detailVisible = !u.detailVisible
	u.applyDetailVisibility()
	if u.detailVisible {
		row, _ := u.packetTable.GetSelection()
		u.inspectPacketAtRow(row)
	} else {
		if u.packetDetail.HasFocus() || u.packetBytes.HasFocus() {
			u.app.SetFocus(u.packetTable)
		}
	}
	u.renderChrome()
}

func (u *UI) applyDetailVisibility() {
	if u.detailVisible {
		u.packetPage.ResizeItem(u.packetTable, 0, 3)
		u.packetPage.ResizeItem(u.packetLower, 0, 1)
		return
	}
	u.packetPage.ResizeItem(u.packetTable, 0, 1)
	u.packetPage.ResizeItem(u.packetLower, 0, 0)
}

func (u *UI) focusPacketDetail() {
	if !u.detailVisible {
		u.detailVisible = true
		u.applyDetailVisibility()
		row, _ := u.packetTable.GetSelection()
		u.inspectPacketAtRow(row)
	}
	u.app.SetFocus(u.packetDetail)
	u.renderChrome()
}

func (u *UI) focusPacketBytes() {
	if !u.detailVisible {
		u.detailVisible = true
		u.applyDetailVisibility()
		row, _ := u.packetTable.GetSelection()
		u.inspectPacketAtRow(row)
	}
	u.app.SetFocus(u.packetBytes)
	u.renderChrome()
}

func (u *UI) scrollText(view *tview.TextView, delta int) {
	if !u.detailVisible {
		return
	}
	row, col := view.GetScrollOffset()
	row += delta
	if row < 0 {
		row = 0
	}
	view.ScrollTo(row, col)
}

func setHeader(table *tview.Table, values []string) {
	for col, value := range values {
		table.SetCell(0, col, tview.NewTableCell(value).
			SetTextColor(tcell.ColorAqua).
			SetAttributes(tcell.AttrBold).
			SetSelectable(false).
			SetExpansion(1))
	}
}

func setRow(table *tview.Table, row int, values []string) {
	for col, value := range values {
		table.SetCell(row, col, tview.NewTableCell(tview.Escape(value)).
			SetTextColor(tcell.ColorWhite).
			SetExpansion(1))
	}
}

func (u *UI) renderChrome() {
	u.title.SetText(u.titleText())
	u.statusLine.SetText(u.statusText())
	u.commandLine.SetText("[aqua]Command:[white] " + tview.Escape(u.commandText()))
	u.keysLine.SetText("[aqua]Keys:[white] " + u.keysText())
}

func (u *UI) titleText() string {
	view := "Packet List"
	switch u.mode {
	case viewStreams:
		view = "TCP Stream " + u.streamID
	case viewFollow:
		view = "Follow TCP Stream " + u.followID
	}
	return fmt.Sprintf("[aqua]%s[white]  %s  [%s]", u.appName, tview.Escape(filepath.Base(u.readPath)), view)
}

func (u *UI) statusText() string {
	if u.message != "" {
		color := "red"
		if u.messageOK {
			color = "yellow"
		}
		return fmt.Sprintf("[%s]%s", color, tview.Escape(u.message))
	}
	filter := u.activeFilter
	if filter == "" {
		filter = "<none>"
	}
	return "[aqua]Filter:[white] " + tview.Escape(filter)
}

func (u *UI) commandText() string {
	switch u.mode {
	case viewStreams:
		return tshark.StreamPacketCommand(u.readPath, u.streamID)
	case viewFollow:
		return tshark.FollowCommand(u.readPath, u.followID)
	default:
		return tshark.PacketCommand(u.readPath, u.activeFilter)
	}
}

func (u *UI) keysText() string {
	detailKey := "d show details"
	if u.detailVisible {
		detailKey = "d hide details"
	}
	switch u.mode {
	case viewStreams:
		return "Enter follow | p packets | b back | " + detailKey + " | 1/2/3 focus | q quit | ? help"
	case viewFollow:
		return "p packets | b back | Esc back | q quit | ? help"
	default:
		return "q quit | / filter | s stream | " + detailKey + " | 1/2/3 focus | ? help"
	}
}

func (u *UI) setMessage(message string, ok bool) {
	u.message = message
	u.messageOK = ok
}

func (u *UI) clearMessage() {
	u.message = ""
	u.messageOK = false
}

func (u *UI) showHelp() {
	u.helpOpen = true
	u.appPages.ShowPage("help")
}

func (u *UI) hideHelp() {
	u.helpOpen = false
	u.appPages.HidePage("help")
	switch u.mode {
	case viewStreams:
		u.app.SetFocus(u.packetTable)
	case viewFollow:
		u.app.SetFocus(u.followView)
	default:
		u.app.SetFocus(u.packetTable)
	}
	u.renderChrome()
}

func (u *UI) helpModal() *tview.Modal {
	return tview.NewModal().
		SetText("Flowshark keys\n\nq quit\n/ display filter\ns show tcp.stream for selected packet\nd show/hide packet details and bytes\n1 focus packet list\n2 focus packet details\n3 focus packet bytes\n[ ] scroll details\n{ } scroll bytes\np packet list\nEnter follow current stream\nb back one view\nEsc back or cancel input\n? help").
		AddButtons([]string{"Close"}).
		SetDoneFunc(func(_ int, _ string) {
			u.hideHelp()
		})
}

func shortError(err error) string {
	text := strings.TrimSpace(err.Error())
	text = strings.Join(strings.Fields(text), " ")
	if text == "" {
		return "tshark command failed"
	}
	if len(text) > 240 {
		return text[:237] + "..."
	}
	return text
}

func stopOnSignal(app *tview.Application) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-signals
		signal.Stop(signals)
		app.Stop()
	}()
}
