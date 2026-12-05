package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/LonUp/ZXray/internal/engine"
	"github.com/LonUp/ZXray/internal/wintunrun"
)

func (a *app) tunSelected() bool { return send(a.tunMode, checkGet, 0, 0) == 1 }

func (a *app) syncModes() {
	set := func(control uintptr, enabled bool) {
		var state uintptr
		if enabled {
			state = 1
		}
		enableWindow.Call(control, state)
	}
	idle := a.cancel == nil && !a.closing
	connected := a.session != nil || a.tunnel != nil
	set(a.tunMode, idle && !connected)
	set(a.proxy, idle && !a.tunSelected() && a.tunnel == nil)
	set(a.repairTUN, idle && !connected)
}

func (a *app) logCore(msg string) {
	select {
	case a.coreLogs <- msg:
	default:
	}
}

func (a *app) connectTunnel(uri string) {
	// Never put a TUN over an active ZXray WinINet proxy: clients would
	// continue connecting to a stale loopback listener instead of the tunnel.
	if !a.disconnect(false) {
		return
	}
	old := a.tunnel
	put(a.status, "در حال راه‌اندازی TUN…")
	a.note("TUN آزمایشی است؛ برای شروع، مجوز ادمین را تأیید کنید")
	a.job(90*time.Second, func(ctx context.Context) func() {
		var s *wintunrun.Session
		var err error
		if old != nil {
			err = old.Stop()
		}
		if err == nil {
			err = ctx.Err()
		}
		if err == nil {
			s, err = wintunrun.Start(ctx, a.exe, uri, a.logCore)
		}
		return func() {
			a.tunnel = s
			if a.closing && err == nil {
				return // finishClose will stop the newly owned session.
			}
			if err != nil {
				put(a.status, "قطع — TUN فعال نشد")
				if !a.closing || !errors.Is(err, context.Canceled) {
					a.problem(fmt.Errorf("TUN فعال نشد: %w", err))
				}
				return
			}
			put(a.status, "آداپتور TUN آماده است")
			a.note("مسیرهای TUN اعمال شد؛ برای بررسی اتصال سرور، آزمون HTTPS را اجرا کنید")
		}
	})
}

func (a *app) stopTunnel() {
	s := a.tunnel
	a.tunnel = nil
	put(a.status, "در حال توقف TUN…")
	a.job(30*time.Second, func(context.Context) func() {
		err := s.Stop()
		return func() {
			if err != nil {
				put(a.status, "TUN متوقف شد — بازیابی را بررسی کنید")
				a.problem(fmt.Errorf("توقف یا بازیابی TUN کامل نشد؛ «بازیابی TUN» را اجرا کنید: %w", err))
				return
			}
			put(a.status, "قطع")
			a.note("TUN متوقف و تنظیمات مربوط به آن بازیابی شد")
		}
	})
}

func (a *app) repairTunnel() {
	if a.session != nil || a.tunnel != nil {
		return
	}
	a.note("بررسی تنظیمات باقی‌ماندهٔ TUN به مجوز ادمین نیاز دارد")
	a.job(60*time.Second, func(ctx context.Context) func() {
		err := wintunrun.Repair(ctx, a.exe, a.logCore)
		return func() {
			if err != nil {
				if !a.closing || !errors.Is(err, context.Canceled) {
					a.problem(fmt.Errorf("بازیابی TUN ناموفق: %w", err))
				}
				return
			}
			put(a.status, "قطع")
			a.note("بررسی بازیابی TUN کامل شد")
		}
	})
}

func (a *app) observeTunnel() {
	if a.cancel != nil || a.tunnel == nil {
		return
	}
	select {
	case <-a.tunnel.Done:
		err := a.tunnel.Err()
		a.tunnel = nil
		put(a.status, "قطع — TUN متوقف شد")
		a.syncModes()
		if err != nil {
			a.problem(fmt.Errorf("TUN متوقف شد: %w", err))
		} else {
			a.note("TUN متوقف شد")
		}
	default:
	}
}

func probeTunnel(ctx context.Context, s *wintunrun.Session, target string) (time.Duration, int, error) {
	stopped := errors.New("TUN در زمان آزمون فعال نبود")
	select {
	case <-s.Done:
		return 0, 0, stopped
	default:
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-s.Done:
			cancel()
		case <-ctx.Done():
		}
	}()
	duration, code, err := engine.ProbeTUN(ctx, target)
	select {
	case <-s.Done:
		return 0, 0, stopped
	default:
		return duration, code, err
	}
}
