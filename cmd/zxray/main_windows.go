package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unsafe"

	"github.com/LonUp/ZXray/internal/engine"
	"github.com/LonUp/ZXray/internal/profile"
	"github.com/LonUp/ZXray/internal/winproxy"
	"github.com/LonUp/ZXray/internal/wintunrun"
)

const (
	importID = 100 + iota
	pasteID
	fileID
	updateID
	listID
	editID
	exportID
	deleteID
	connectID
	disconnectID
	proxyID
	testID
	inputID
	targetID
	statusID
	logsID
	tunID
	repairTUNID
)

const (
	flatEdit     = 0x00800000 | 0x00010000 | 0x0080                       // border, tab, auto horizontal scroll
	multiEdit    = 0x00800000 | 0x00200000 | 0x00010000 | 0x0004 | 0x0040 // border, vscroll, tab, multiline, auto vscroll
	checkGet     = 0x00f0
	checkSet     = 0x00f1
	listSelected = 0x0188
	listSelect   = 0x0186
)

//go:embed defaults.json
var defaultJSON []byte

type defaults struct {
	SystemProxy bool   `json:"systemProxy"`
	TestURL     string `json:"testUrl"`
}

type entry struct {
	sub, index int // sub=-1 identifies a manual profile
	p          profile.Profile
}

type app struct {
	hwnd, input, list, status, target, logs, proxy uintptr
	tunMode, repairTUN                             uintptr
	buttons                                        []uintptr
	exe, dir, catalogPath                          string
	options                                        defaults
	catalog                                        profile.Catalog
	rows                                           []entry
	editing                                        *entry
	session                                        *engine.Session
	tunnel                                         *wintunrun.Session
	proxyActive                                    bool
	proxyBeforeTUN                                 uintptr
	closing                                        bool
	cancel                                         context.CancelFunc
	result                                         chan func()
	coreLogs                                       chan string
	trace                                          []string
}

func main() {
	runtime.LockOSThread()
	if handled, err := winproxy.Worker(os.Args[1:]); handled {
		if err != nil {
			os.Exit(1)
		}
		return
	}
	if handled, err := wintunrun.Worker(os.Args[1:]); handled {
		if err != nil {
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		box(0, err.Error(), 0x10)
		os.Exit(1)
	}
}

func run() (retErr error) {
	if err := winproxy.Init(); err != nil {
		return fmt.Errorf("آماده‌سازی پروکسی ویندوز انجام نشد: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, winproxy.Close()) }()
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir := filepath.Dir(exe)
	a := &app{exe: exe, dir: dir, catalogPath: filepath.Join(dir, "profiles.json"), result: make(chan func(), 1), coreLogs: make(chan string, 32)}
	a.catalog, err = profile.Load(a.catalogPath)
	if err != nil {
		return fmt.Errorf("فهرست profiles.json خوانده نشد؛ برای جلوگیری از بازنویسی، برنامه متوقف شد: %w", err)
	}
	data, err := readLimited(filepath.Join(dir, "defaults.json"), 4096)
	if errors.Is(err, os.ErrNotExist) {
		data, err = defaultJSON, nil
	}
	if err != nil {
		return fmt.Errorf("خواندن defaults.json ناموفق: %w", err)
	}
	if err = json.Unmarshal(data, &a.options); err != nil {
		return errors.New("defaults.json معتبر نیست")
	}
	if err = a.buildWindow(); err != nil {
		return fmt.Errorf("پنجره ایجاد نشد: %w", err)
	}
	defer func() {
		if a.session != nil {
			a.session.Stop()
		}
		if a.tunnel != nil {
			retErr = errors.Join(retErr, a.tunnel.Stop())
		}
	}()
	return a.messageLoop()
}

func (a *app) controls() {
	static := func(s string, x, y, w uintptr) uintptr { return widget(a, 0, "STATIC", s, 2, x, y, w, 20, 0) }
	button := func(s string, x, y, w, id uintptr) {
		a.buttons = append(a.buttons, widget(a, 0, "BUTTON", s, 0x10000, x, y, w, 26, id))
	}
	static("پیوند VLESS یا نشانی اشتراک HTTPS را اینجا وارد کنید", 12, 11, 728)
	a.input = widget(a, 0, "EDIT", "", multiEdit, 12, 32, 728, 62, inputID)
	send(a.input, 0x00c5, 2<<20, 0) // EM_SETLIMITTEXT
	button("وارد کردن / ذخیره", 568, 100, 172, importID)
	button("از کلیپ‌بورد", 431, 100, 130, pasteID)
	button("از فایل", 324, 100, 100, fileID)
	button("به‌روزرسانی اشتراک‌ها", 141, 100, 176, updateID)
	a.list = widget(a, 0, "LISTBOX", "", 0x00800000|0x00200000|0x10000|1|0x100, 12, 134, 728, 133, listID) // LBS_NOTIFY | LBS_NOINTEGRALHEIGHT
	button("اتصال / تغییر سرور", 569, 275, 171, connectID)
	button("قطع اتصال", 454, 275, 109, disconnectID)
	button("ویرایش پیوند", 311, 275, 137, editID)
	button("کپی پیوند", 182, 275, 123, exportID)
	button("حذف", 107, 275, 69, deleteID)
	a.repairTUN = widget(a, 0, "BUTTON", "بازیابی TUN", 0x10000, 12, 275, 89, 26, repairTUNID)
	a.tunMode = widget(a, 0, "BUTTON", "TUN آزمایشی (ادمین)", 0x10000|3, 428, 307, 161, 24, tunID)
	a.buttons = append(a.buttons, a.repairTUN, a.tunMode)
	a.proxy = widget(a, 0, "BUTTON", "پروکسی سیستم", 0x10000|3, 595, 307, 145, 24, proxyID)
	a.buttons = append(a.buttons, a.proxy)
	if a.options.SystemProxy {
		send(a.proxy, checkSet, 1, 0)
	}
	a.status = widget(a, 0, "STATIC", "قطع — یک سرور انتخاب کنید", 2, 12, 310, 409, 20, statusID)
	static("نشانی آزمون HTTPS", 607, 341, 132)
	a.target = widget(a, 0, "EDIT", a.options.TestURL, flatEdit, 179, 339, 421, 24, targetID)
	button("آزمون اتصال / تأخیر", 12, 337, 161, testID)
	static("گزارش اتصال (فقط در حافظه)", 12, 369, 728)
	a.logs = widget(a, 0, "EDIT", "", multiEdit|0x0800, 12, 390, 728, 112, logsID) // ES_READONLY
	a.drawList(0)
	a.syncModes()
	setFocus.Call(a.input)
}

func (a *app) drawList(selected int) {
	a.rows = a.rows[:0]
	send(a.list, 0x0184, 0, 0) // LB_RESETCONTENT
	add := func(sub, i int, p profile.Profile) {
		a.rows = append(a.rows, entry{sub, i, p})
		name := display(p.Name)
		if sub >= 0 {
			name = fmt.Sprintf("[%d] %s", sub+1, name)
		}
		sendMessage.Call(a.list, 0x0180, 0, uintptr(unsafe.Pointer(wide(name))))
	}
	for i, p := range a.catalog.Manual {
		add(-1, i, p)
	}
	for sub, s := range a.catalog.Subscriptions {
		for i, p := range s.Profiles {
			add(sub, i, p)
		}
	}
	if n := len(a.rows); n > 0 {
		send(a.list, listSelect, uintptr(min(max(selected, 0), n-1)), 0)
	}
}

func (a *app) selected() (entry, int, bool) {
	i := int(send(a.list, listSelected, 0, 0))
	if i < 0 || i >= len(a.rows) {
		return entry{}, 0, false
	}
	return a.rows[i], i, true
}

func (a *app) save(next profile.Catalog, selected int) bool {
	if err := next.Save(a.catalogPath); err != nil {
		a.problem(fmt.Errorf("ذخیرهٔ فهرست انجام نشد؛ پوشهٔ قابل نوشتن انتخاب کنید: %w", err))
		return false
	}
	a.catalog = next
	a.drawList(selected)
	return true
}

func (a *app) note(message string) {
	if len(a.trace) == 100 {
		copy(a.trace, a.trace[1:])
		a.trace = a.trace[:99]
	}
	a.trace = append(a.trace, time.Now().Format("15:04:05  ")+message)
	put(a.logs, strings.Join(a.trace, "\r\n"))
	send(a.logs, 0xb1, ^uintptr(0), ^uintptr(0))
	send(a.logs, 0xb7, 0, 0) // EM_SCROLLCARET
}
func (a *app) problem(err error) {
	a.note("عملیات انجام نشد: " + err.Error())
	box(a.hwnd, err.Error(), 0x30)
}

func (a *app) command(id uintptr) {
	if a.cancel != nil || a.closing {
		return
	}
	switch id {
	case importID:
		a.importText(text(a.input), true)
	case pasteID:
		put(a.input, "")
		send(a.input, 0x302, 0, 0) // WM_PASTE
		a.importText(text(a.input), true)
	case fileID:
		path, err := chooseFile(a.hwnd)
		if err != nil {
			a.problem(err)
			return
		}
		if path == "" {
			return
		}
		b, err := readLimited(path, 2<<20)
		if err != nil {
			a.problem(fmt.Errorf("فایل خوانده نشد: %w", err))
			return
		}
		a.importText(string(b), false)
	case updateID:
		a.update()
	case editID:
		if e, _, ok := a.selected(); ok {
			a.editing = &e
			put(a.input, e.p.URI)
			setFocus.Call(a.input)
			a.note("پیوند را ویرایش و سپس «وارد کردن / ذخیره» را بزنید")
		}
	case exportID:
		if e, _, ok := a.selected(); ok {
			if err := copyText(a.hwnd, e.p.URI); err != nil {
				a.problem(err)
			} else {
				a.note("پیوند خصوصی در کلیپ‌بورد کپی شد")
			}
		}
	case deleteID:
		a.deleteSelected()
	case connectID:
		a.connect()
	case disconnectID:
		if a.tunnel != nil {
			a.stopTunnel()
		} else {
			a.disconnect(false)
		}
	case proxyID:
		a.toggleProxy()
	case tunID:
		if a.tunSelected() {
			a.proxyBeforeTUN = send(a.proxy, checkGet, 0, 0)
			send(a.proxy, checkSet, 0, 0)
		} else {
			send(a.proxy, checkSet, a.proxyBeforeTUN, 0)
		}
		a.syncModes()
	case repairTUNID:
		a.repairTunnel()
	case testID:
		a.probe()
	}
}

func (a *app) importText(s string, fromEdit bool) {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "\uFEFF"))
	if s == "" {
		a.editing = nil
		a.note("یک پیوند یا فایل وارد کنید")
		return
	}
	if fromEdit && a.editing != nil {
		e := *a.editing
		p, err := profile.Parse(s)
		if err != nil {
			a.problem(err)
			return
		}
		next := a.catalog
		if e.sub < 0 {
			next.Manual = slices.Clone(next.Manual)
			next.Manual[e.index] = p
		} else {
			next.Subscriptions = slices.Clone(next.Subscriptions)
			current := &next.Subscriptions[e.sub]
			current.Profiles = slices.Clone(current.Profiles)
			current.Profiles[e.index] = p
		}
		_, i, _ := a.selected()
		if a.save(next, i) {
			a.clearInput()
			a.note("پیوند ویرایش و ذخیره شد")
		}
		return
	}
	if strings.HasPrefix(strings.ToLower(s), "https://") || strings.HasPrefix(strings.ToLower(s), "http://") {
		a.addSubscription(s)
		return
	}
	profiles, err := profile.ParseList(s)
	if err != nil {
		a.problem(err)
		return
	}
	next := a.catalog
	next.Manual = slices.Concat(next.Manual, profiles)
	if a.save(next, len(a.catalog.Manual)) {
		a.clearInput()
		a.note(fmt.Sprintf("%d پیوند وارد شد", len(profiles)))
	}
}

func (a *app) clearInput() { put(a.input, ""); a.editing = nil }

func (a *app) addSubscription(address string) {
	a.job(20*time.Second, func(ctx context.Context) func() {
		ps, err := profile.Fetch(ctx, address)
		return func() {
			if a.closing {
				return
			}
			if err != nil {
				a.problem(err)
				return
			}
			next := a.catalog
			next.Subscriptions = slices.Clone(next.Subscriptions)
			i := slices.IndexFunc(next.Subscriptions, func(s profile.Subscription) bool { return s.URL == address })
			item := profile.Subscription{URL: address, Profiles: ps}
			if i < 0 {
				i = len(next.Subscriptions)
				next.Subscriptions = append(next.Subscriptions, item)
			} else {
				next.Subscriptions[i] = item
			}
			selected := len(next.Manual)
			for _, s := range next.Subscriptions[:i] {
				selected += len(s.Profiles)
			}
			if a.save(next, selected) {
				a.clearInput()
				a.note(fmt.Sprintf("اشتراک ذخیره شد: %d سرور", len(ps)))
			}
		}
	})
	a.note("در حال دریافت اشتراک با HTTPS…")
}

func (a *app) update() {
	if len(a.catalog.Subscriptions) == 0 {
		a.note("اشتراکی برای به‌روزرسانی نیست")
		return
	}
	next := a.catalog
	next.Subscriptions = slices.Clone(next.Subscriptions)
	_, selected, _ := a.selected()
	a.clearInput()
	a.job(60*time.Second, func(ctx context.Context) func() {
		var success, failed int
		for i, s := range next.Subscriptions {
			ps, err := profile.Fetch(ctx, s.URL)
			if err != nil {
				failed++
				continue
			}
			next.Subscriptions[i].Profiles = ps
			success++
		}
		return func() {
			if a.closing {
				return
			}
			if success > 0 && !a.save(next, selected) {
				return
			}
			a.note(fmt.Sprintf("اشتراک‌ها: %d به‌روز شد؛ %d ناموفق (فهرست قبلی نگه داشته شد)", success, failed))
		}
	})
	a.note("در حال به‌روزرسانی اشتراک‌ها…")
}

func (a *app) deleteSelected() {
	e, i, ok := a.selected()
	if !ok {
		return
	}
	question := "این پیوند حذف شود؟"
	if e.sub >= 0 {
		question = "این اشتراک و همهٔ سرورهای آن حذف شوند؟"
	}
	if box(a.hwnd, question, 0x34) != 6 {
		return
	}
	next := a.catalog
	if e.sub < 0 {
		next.Manual = slices.Delete(slices.Clone(next.Manual), e.index, e.index+1)
	} else {
		next.Subscriptions = slices.Delete(slices.Clone(next.Subscriptions), e.sub, e.sub+1)
	}
	if a.save(next, i) {
		a.clearInput()
		a.note("حذف شد")
	}
}

func (a *app) job(timeout time.Duration, work func(context.Context) func()) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	a.cancel = cancel
	for _, b := range a.buttons {
		enableWindow.Call(b, 0)
	}
	for _, b := range []uintptr{a.input, a.list, a.target} {
		enableWindow.Call(b, 0)
	}
	go func() { a.result <- work(ctx) }()
}

func (a *app) tick() {
	select {
	case finish := <-a.result:
		a.cancel()
		a.cancel = nil
		for _, b := range a.buttons {
			enableWindow.Call(b, 1)
		}
		for _, b := range []uintptr{a.input, a.list, a.target} {
			enableWindow.Call(b, 1)
		}
		finish()
		a.syncModes()
		if a.closing {
			a.finishClose()
			return
		}
	default:
	}
	for range cap(a.coreLogs) {
		select {
		case s := <-a.coreLogs:
			a.note(s)
		default:
			goto drained
		}
	}
drained:
	a.observeTunnel()
	if a.cancel == nil && a.session != nil {
		select {
		case <-a.session.Done:
			a.session = nil
			if a.proxyActive {
				if err := winproxy.Disable(); err != nil {
					a.problem(err)
				} else {
					a.proxyActive = false
				}
			}
			put(a.status, "قطع — هسته متوقف شد")
			a.note("Xray متوقف شد؛ دوباره اتصال را بزنید")
			a.syncModes()
		default:
		}
	}
}

func (a *app) connect() {
	e, _, ok := a.selected()
	if !ok {
		a.note("ابتدا یک سرور انتخاب کنید")
		return
	}
	if a.tunSelected() {
		a.connectTunnel(e.p.URI)
		return
	}
	port, err := engine.Port()
	if err != nil {
		a.problem(err)
		return
	}
	cfg, err := e.p.Config(port)
	if err != nil {
		a.problem(err)
		return
	}
	// Keep the existing connection available if the new core rejects its config.
	wantProxy := send(a.proxy, checkGet, 0, 0) == 1
	a.note("در حال آماده‌سازی Xray…")
	a.job(8*time.Second, func(ctx context.Context) func() {
		s, err := engine.Start(ctx, filepath.Join(a.dir, "xray.exe"), port, cfg, a.logCore)
		return func() {
			if a.closing {
				if s != nil {
					s.Stop()
				}
				return
			}
			if err != nil {
				a.problem(err)
				return
			}
			if !a.disconnect(false) {
				s.Stop()
				return
			}
			a.session = s
			put(a.status, fmt.Sprintf("پروکسی محلی آماده: 127.0.0.1:%d", s.Port))
			a.note("Xray آماده است؛ برای بررسی ارتباط با سرور، آزمون HTTPS را اجرا کنید")
			if wantProxy {
				a.toggleProxy()
			}
		}
	})
}

func (a *app) toggleProxy() {
	if a.tunSelected() {
		return
	}
	if a.session == nil {
		return
	}
	want := send(a.proxy, checkGet, 0, 0) == 1
	if want == a.proxyActive {
		return
	}
	var err error
	if want {
		err = winproxy.Enable(a.session.Port)
	} else {
		err = winproxy.Disable()
	}
	if err != nil {
		if want {
			send(a.proxy, checkSet, 0, 0)
		} else {
			send(a.proxy, checkSet, 1, 0)
		}
		a.problem(fmt.Errorf("تغییر پروکسی ویندوز ناموفق: %w", err))
		return
	}
	a.proxyActive = want
	if want {
		a.note("پروکسی سیستم فعال شد")
	} else {
		a.note("تنظیمات پیشین پروکسی بازیابی شد")
	}
}

func (a *app) disconnect(exiting bool) bool {
	if a.proxyActive {
		if err := winproxy.Disable(); err != nil {
			a.problem(fmt.Errorf("بازیابی پروکسی ویندوز انجام نشد: %w", err))
			if !exiting {
				return false
			}
		} else {
			a.proxyActive = false
			a.note("تنظیمات پیشین پروکسی بازیابی شد")
		}
	}
	if a.session != nil {
		a.session.Stop()
		a.session = nil
		put(a.status, "قطع")
		a.note("اتصال قطع شد")
		a.syncModes()
	}
	return true
}

func (a *app) probe() {
	if a.session == nil && a.tunnel == nil {
		a.note("ابتدا اتصال را بزنید")
		return
	}
	tunnel := a.tunnel
	port := uint16(0)
	if a.session != nil {
		port = a.session.Port
	}
	target := strings.TrimSpace(text(a.target))
	a.note("در حال آزمون HTTPS…")
	a.job(13*time.Second, func(ctx context.Context) func() {
		var duration time.Duration
		var code int
		var err error
		if tunnel != nil {
			duration, code, err = probeTunnel(ctx, tunnel, target)
		} else {
			duration, code, err = engine.Probe(ctx, port, target)
		}
		return func() {
			if a.closing {
				return
			}
			if err != nil {
				a.problem(err)
				return
			}
			a.note(fmt.Sprintf("پاسخ HTTPS دریافت شد: HTTP %d — %d ms تا سرآیند پاسخ", code, duration.Milliseconds()))
		}
	})
}

func (a *app) beginClose() {
	if a.closing {
		return
	}
	a.closing = true
	if a.cancel != nil {
		a.cancel()
		return
	}
	a.finishClose()
}
func (a *app) finishClose() {
	if a.tunnel != nil {
		a.stopTunnel()
		return
	}
	a.disconnect(true)
	u32.NewProc("DestroyWindow").Call(a.hwnd)
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("حجم فایل از حد مجاز بیشتر است")
	}
	return b, nil
}
