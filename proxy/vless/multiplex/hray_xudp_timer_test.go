package multiplex

import (
	"testing"
	"time"
)

func TestHrayXUDPSweepIsLazy(t *testing.T) {
	XUDPManager.Lock()
	previousMap, previousScheduled, previousTimer := XUDPManager.Map, XUDPManager.sweepScheduled, XUDPManager.sweepTimer
	XUDPManager.Map = make(map[[8]byte]*inboundFlow)
	XUDPManager.sweepScheduled = false
	XUDPManager.sweepTimer = nil
	XUDPManager.Unlock()
	t.Cleanup(func() {
		XUDPManager.Lock()
		if XUDPManager.sweepTimer != nil {
			XUDPManager.sweepTimer.Stop()
		}
		XUDPManager.Map, XUDPManager.sweepScheduled, XUDPManager.sweepTimer = previousMap, previousScheduled, previousTimer
		XUDPManager.Unlock()
	})

	XUDPManager.Lock()
	ensureXUDPSweepLocked()
	if XUDPManager.sweepScheduled || XUDPManager.sweepTimer != nil {
		XUDPManager.Unlock()
		t.Fatal("an empty XUDP table armed the cleanup timer")
	}
	XUDPManager.Map[[8]byte{1}] = &inboundFlow{Expire: time.Now().Add(time.Hour)}
	ensureXUDPSweepLocked()
	if !XUDPManager.sweepScheduled || XUDPManager.sweepTimer == nil {
		XUDPManager.Unlock()
		t.Fatal("an XUDP route did not arm cleanup")
	}
	first := XUDPManager.sweepTimer
	ensureXUDPSweepLocked()
	duplicate := XUDPManager.sweepTimer != first
	XUDPManager.Unlock()
	if duplicate {
		t.Fatal("duplicate cleanup timer")
	}
}
