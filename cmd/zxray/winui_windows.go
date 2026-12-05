package main

import (
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

var k32 = syscall.NewLazyDLL("kernel32.dll") // KnownDLL

func systemDLL(name string) *syscall.LazyDLL {
	var dir [260]uint16
	n, _, e := k32.NewProc("GetSystemDirectoryW").Call(uintptr(unsafe.Pointer(&dir[0])), uintptr(len(dir)))
	if n == 0 || n >= uintptr(len(dir)) {
		panic(e)
	}
	return syscall.NewLazyDLL(filepath.Join(syscall.UTF16ToString(dir[:n]), name))
}

var (
	u32          = systemDLL("user32.dll")
	gdi          = systemDLL("gdi32.dll")
	dialogs      = systemDLL("comdlg32.dll")
	instance     uintptr
	defaultFont  uintptr
	wndClass     = "ZXray.Win7.Window"
	makeWindow   = u32.NewProc("CreateWindowExW")
	sendMessage  = u32.NewProc("SendMessageW")
	setText      = u32.NewProc("SetWindowTextW")
	setFocus     = u32.NewProc("SetFocus")
	enableWindow = u32.NewProc("EnableWindow")
	getText      = u32.NewProc("GetWindowTextW")
	getTextLen   = u32.NewProc("GetWindowTextLengthW")
	msgbox       = u32.NewProc("MessageBoxW")
)

type point struct{ x, y int32 }
type message struct {
	hwnd           uintptr
	message        uint32
	wParam, lParam uintptr
	at             uint32
	pt             point
	private        uint32
}

type windowClass struct {
	style                              uint32
	proc                               uintptr
	classExtra, wndExtra               int32
	instance, icon, cursor, background uintptr
	menu, name                         *uint16
}

func wide(s string) *uint16 {
	p, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		panic(err)
	}
	return p
}
func put(h uintptr, s string) { setText.Call(h, uintptr(unsafe.Pointer(wide(s)))) }
func text(h uintptr) string {
	n, _, _ := getTextLen.Call(h)
	if n == 0 {
		return ""
	}
	buf := make([]uint16, n+1)
	getText.Call(h, uintptr(unsafe.Pointer(&buf[0])), n+1)
	return syscall.UTF16ToString(buf)
}
func send(h, m, w, l uintptr) uintptr { r, _, _ := sendMessage.Call(h, m, w, l); return r }
func box(h uintptr, s string, style uintptr) uintptr {
	r, _, _ := msgbox.Call(h, uintptr(unsafe.Pointer(wide(s))), uintptr(unsafe.Pointer(wide("ZXray"))), style|0x100000)
	return r
}

func window(ex uintptr, cls, label string, style, x, y, w, h, parent, id uintptr) (uintptr, error) {
	r, _, err := makeWindow.Call(ex, uintptr(unsafe.Pointer(wide(cls))), uintptr(unsafe.Pointer(wide(label))), style, x, y, w, h, parent, id, instance, 0)
	if r == 0 {
		return 0, err
	}
	return r, nil
}

func widget(a *app, ex uintptr, cls, label string, style, x, y, w, h, id uintptr) uintptr {
	r, e := window(ex, cls, label, style|0x50000000, x, y, w, h, a.hwnd, id) // WS_CHILD | WS_VISIBLE
	if e != nil {
		panic(e)
	}
	send(r, 0x30, defaultFont, 1) // WM_SETFONT
	return r
}

func (a *app) buildWindow() error {
	instance, _, _ = k32.NewProc("GetModuleHandleW").Call(0)
	defaultFont, _, _ = gdi.NewProc("GetStockObject").Call(17) // DEFAULT_GUI_FONT
	cursor, _, _ := u32.NewProc("LoadCursorW").Call(0, 32512)
	icon, _, _ := u32.NewProc("LoadIconW").Call(0, 32512)
	wc := windowClass{proc: syscall.NewCallback(a.wndProc), instance: instance, icon: icon, cursor: cursor, background: 16, name: wide(wndClass)}
	if r, _, e := u32.NewProc("RegisterClassW").Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return e
	}
	h, err := window(0, wndClass, "ZXray — Windows 7", 0x00CA0000, 0x80000000, 0x80000000, 770, 549, 0, 0)
	if err != nil {
		return err
	}
	a.hwnd = h
	u32.NewProc("ShowWindow").Call(h, 5)
	u32.NewProc("UpdateWindow").Call(h)
	if r, _, e := u32.NewProc("SetTimer").Call(h, 1, 100, 0); r == 0 {
		return e
	}
	return nil
}

func (a *app) messageLoop() error {
	get := u32.NewProc("GetMessageW")
	dispatch := u32.NewProc("DispatchMessageW")
	translate := u32.NewProc("TranslateMessage")
	dialog := u32.NewProc("IsDialogMessageW")
	var m message
	for {
		r, _, e := get.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) == -1 {
			return e
		}
		if r == 0 {
			return nil
		}
		if d, _, _ := dialog.Call(a.hwnd, uintptr(unsafe.Pointer(&m))); d == 0 {
			translate.Call(uintptr(unsafe.Pointer(&m)))
			dispatch.Call(uintptr(unsafe.Pointer(&m)))
		}
	}
}

func (a *app) wndProc(h, msg, w, l uintptr) uintptr {
	switch msg {
	case 0x0001:
		a.hwnd = h
		a.controls()
		return 0 // WM_CREATE
	case 0x0111:
		if uint16(w>>16) == 0 {
			a.command(w & 0xffff)
		}
		if w&0xffff == listID && uint16(w>>16) == 2 {
			a.command(connectID)
		}
		return 0
	case 0x0113:
		a.tick()
		return 0 // WM_TIMER
	case 0x0010:
		a.beginClose()
		return 0 // WM_CLOSE
	case 0x0011:
		return 1 // WM_QUERYENDSESSION: durable proxy journal handles termination
	case 0x0016:
		if w != 0 {
			a.beginClose()
		}
		return 0
	case 0x0002:
		u32.NewProc("PostQuitMessage").Call(0)
		return 0
	}
	r, _, _ := u32.NewProc("DefWindowProcW").Call(h, msg, w, l)
	return r
}

type openFileName struct {
	size                   uint32
	owner, instance        uintptr
	filter, customFilter   *uint16
	maxCustom, filterIndex uint32
	file                   *uint16
	maxFile                uint32
	fileTitle              *uint16
	maxFileTitle           uint32
	initialDir, title      *uint16
	flags                  uint32
	fileOffset, extension  uint16
	defaultExt             *uint16
	customData, hook       uintptr
	templateName           *uint16
	reserved               uintptr
	reserved32, flagsEx    uint32
}

func chooseFile(owner uintptr) (string, error) {
	var path [32768]uint16
	filter := syscall.StringToUTF16("All files (*.*)\x01*.*\x01")
	for i := range filter {
		if filter[i] == 1 {
			filter[i] = 0
		}
	}
	opts := openFileName{owner: owner, filter: &filter[0], file: &path[0], maxFile: uint32(len(path)), flags: 0x1000 | 0x800 | 0x8 | 0x80000}
	opts.size = uint32(unsafe.Sizeof(opts))
	ok, _, _ := dialogs.NewProc("GetOpenFileNameW").Call(uintptr(unsafe.Pointer(&opts)))
	runtime.KeepAlive(&opts)
	if ok != 0 {
		return syscall.UTF16ToString(path[:]), nil
	}
	if code, _, _ := dialogs.NewProc("CommDlgExtendedError").Call(); code != 0 {
		return "", errors.New("پنجرهٔ انتخاب فایل باز نشد")
	}
	return "", nil
}

func copyText(h uintptr, s string) error {
	data := syscall.StringToUTF16(s)
	bytes := uintptr(len(data) * 2)
	fail := errors.New("کپی انجام نشد؛ برنامهٔ دیگری ممکن است کلیپ‌بورد را قفل کرده باشد")
	if ok, _, _ := u32.NewProc("OpenClipboard").Call(h); ok == 0 {
		return fail
	}
	defer u32.NewProc("CloseClipboard").Call()
	mem, _, _ := k32.NewProc("GlobalAlloc").Call(2, bytes) // GMEM_MOVEABLE
	if mem == 0 {
		return fail
	}
	defer func() {
		if mem != 0 {
			k32.NewProc("GlobalFree").Call(mem)
		}
	}()
	p, _, _ := k32.NewProc("GlobalLock").Call(mem)
	if p == 0 {
		return fail
	}
	syscall.NewLazyDLL("ntdll.dll").NewProc("RtlMoveMemory").Call(p, uintptr(unsafe.Pointer(&data[0])), bytes)
	k32.NewProc("GlobalUnlock").Call(mem)
	if ok, _, _ := u32.NewProc("EmptyClipboard").Call(); ok == 0 {
		return fail
	}
	if ok, _, _ := u32.NewProc("SetClipboardData").Call(13, mem); ok == 0 {
		return fail
	} // CF_UNICODETEXT
	mem = 0 // clipboard owns the block
	return nil
}

func display(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return ' '
		}
		return r
	}, s)
}
