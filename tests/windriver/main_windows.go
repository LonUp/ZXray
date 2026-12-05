// Test-only Win32 driver. Reads and operates the public controls of the GUI;
// it does not read or write the application's memory or profile files.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"
)

var user = syscall.NewLazyDLL("user32.dll")
var kernel = syscall.NewLazyDLL("kernel32.dll")

func send(hwnd, msg, w, l uintptr) uintptr {
	r, _, _ := user.NewProc("SendMessageW").Call(hwnd, msg, w, l)
	return r
}
func post(hwnd, msg, w, l uintptr) {
	if ok, _, e := user.NewProc("PostMessageW").Call(hwnd, msg, w, l); ok == 0 {
		panic(e)
	}
}
func getText(h uintptr) string {
	n := send(h, 0x0e, 0, 0)
	buf := make([]uint16, n+1)
	user.NewProc("SendMessageW").Call(h, 0x0d, n+1, uintptr(unsafe.Pointer(&buf[0])))
	return syscall.UTF16ToString(buf)
}

func main() {
	op := os.Args[1]
	switch op {
	case "proxy":
		if err := json.NewEncoder(os.Stdout).Encode(proxy(false)); err != nil {
			panic(err)
		}
		return
	case "set-proxy-fixture":
		proxy(true)
		return
	case "trust-fixture-ca":
		ca, err := os.ReadFile(os.Args[2])
		if err != nil {
			panic(err)
		}
		dll := syscall.NewLazyDLL("crypt32.dll")
		root, _, e := dll.NewProc("CertOpenSystemStoreW").Call(0, uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr("ROOT"))))
		if root == 0 {
			panic(e)
		}
		defer dll.NewProc("CertCloseStore").Call(root, 0)
		if ok, _, e := dll.NewProc("CertAddEncodedCertificateToStore").Call(root, 1, uintptr(unsafe.Pointer(&ca[0])), uintptr(len(ca)), 2, 0); ok == 0 {
			panic(e)
		}
		return
	case "clipboard":
		if ok, _, e := user.NewProc("OpenClipboard").Call(0); ok == 0 {
			panic(e)
		}
		defer user.NewProc("CloseClipboard").Call()
		h, _, e := user.NewProc("GetClipboardData").Call(13)
		if h == 0 {
			panic(e)
		}
		offset, _, e := kernel.NewProc("GlobalLock").Call(h)
		if offset == 0 {
			panic(e)
		}
		defer kernel.NewProc("GlobalUnlock").Call(h)
		length, _, _ := kernel.NewProc("GlobalSize").Call(h)
		data := make([]uint16, length/2)
		syscall.NewLazyDLL("ntdll.dll").NewProc("RtlMoveMemory").Call(uintptr(unsafe.Pointer(&data[0])), offset, length)
		fmt.Print(syscall.UTF16ToString(data))
		return
	}
	hwnd, _, _ := user.NewProc("FindWindowW").Call(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr("ZXray.Win7.Window"))), 0)
	if hwnd == 0 {
		os.Exit(3)
	}
	switch op {
	case "show":
		return
	case "close":
		post(hwnd, 0x10, 0, 0)
		return
	case "crash":
		var pid uint32
		user.NewProc("GetWindowThreadProcessId").Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		ph, err := syscall.OpenProcess(1, false, pid)
		if err != nil {
			panic(err)
		}
		defer syscall.CloseHandle(ph)
		if err = syscall.TerminateProcess(ph, 15); err != nil {
			panic(err)
		}
		return
	}
	id, err := strconv.Atoi(os.Args[2])
	if err != nil {
		panic(err)
	}
	control, _, _ := user.NewProc("GetDlgItem").Call(hwnd, uintptr(id))
	if control == 0 {
		panic("missing control")
	}
	switch op {
	case "text":
		fmt.Print(getText(control))
	case "checked":
		fmt.Print(send(control, 0x00f0, 0, 0))
	case "enabled":
		ok, _, _ := user.NewProc("IsWindowEnabled").Call(control)
		fmt.Print(ok)
	case "type":
		user.NewProc("SendMessageW").Call(control, 0x0c, 0, uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(os.Args[3]))))
	case "click":
		post(control, 0x00f5, 0, 0)
	case "select":
		n, err := strconv.Atoi(os.Args[3])
		if err != nil {
			panic(err)
		}
		if int(send(control, 0x0186, uintptr(n), 0)) == -1 {
			panic("selection failed")
		}
	case "count":
		fmt.Print(send(control, 0x018b, 0, 0))
	default:
		panic("unknown operation")
	}
}

// Use the documented WinINet options, not the registry's private encoding.
// Driver is built as amd64 even when the target GUI is x86.
func proxy(set bool) []any {
	type option struct {
		kind  uint32
		value uintptr
	}
	opts := []option{{1, 0}, {2, 0}, {3, 0}, {4, 0}}
	list := struct {
		size       uint32
		name       *uint16
		count, bad uint32
		option     *option
	}{count: 4, option: &opts[0]}
	list.size = uint32(unsafe.Sizeof(list))
	lib := syscall.NewLazyDLL("wininet.dll")
	if set {
		opts[0].value = 3 // DIRECT | PROXY
		strs := []*uint16{syscall.StringToUTF16Ptr("127.0.0.1:9"), syscall.StringToUTF16Ptr("localhost;<local>"), syscall.StringToUTF16Ptr("http://127.0.0.1:9/unused.pac")}
		for i, s := range strs {
			opts[i+1].value = uintptr(unsafe.Pointer(s))
		}
		ok, _, e := lib.NewProc("InternetSetOptionW").Call(0, 75, uintptr(unsafe.Pointer(&list)), uintptr(list.size))
		runtime.KeepAlive(strs)
		if ok == 0 {
			panic(e)
		}
		return nil
	}
	ok, _, e := lib.NewProc("InternetQueryOptionW").Call(0, 75, uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&list.size)))
	if ok == 0 {
		panic(e)
	}
	out := []any{uint32(opts[0].value)}
	for _, opt := range opts[1:] {
		s := ""
		if opt.value != 0 {
			n, _, _ := kernel.NewProc("lstrlenW").Call(opt.value)
			b := make([]uint16, n+1)
			syscall.NewLazyDLL("ntdll.dll").NewProc("RtlMoveMemory").Call(uintptr(unsafe.Pointer(&b[0])), opt.value, 2*n)
			s = syscall.UTF16ToString(b)
			kernel.NewProc("GlobalFree").Call(opt.value)
		}
		out = append(out, s)
	}
	return out
}
