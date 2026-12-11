//go:build darwin && cgo

package quiet

/*
#cgo LDFLAGS: -framework CoreGraphics -framework CoreFoundation -framework IOKit
#include <CoreGraphics/CoreGraphics.h>
#include <IOKit/IOKitLib.h>

// seconds since the last keyboard or mouse input, from IOHIDSystem's
// HIDIdleTime (what ioreg shows; needs no permission, unlike reading
// event sources); -1 when it cannot be read
static double trafend_idle(void) {
	io_service_t s = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOHIDSystem"));
	if (!s) return -1;
	double secs = -1;
	CFTypeRef v = IORegistryEntryCreateCFProperty(s, CFSTR("HIDIdleTime"), kCFAllocatorDefault, 0);
	if (v != NULL) {
		int64_t ns = 0;
		if (CFGetTypeID(v) == CFNumberGetTypeID() && CFNumberGetValue((CFNumberRef)v, kCFNumberSInt64Type, &ns)) {
			secs = (double)ns / 1e9;
		}
		CFRelease(v);
	}
	IOObjectRelease(s);
	return secs;
}

static int trafend_locked(void) {
	CFDictionaryRef d = CGSessionCopyCurrentDictionary();
	if (d == NULL) return 0;
	int locked = 0;
	CFBooleanRef v = CFDictionaryGetValue(d, CFSTR("CGSSessionScreenIsLocked"));
	if (v != NULL && CFGetTypeID(v) == CFBooleanGetTypeID() && CFBooleanGetValue(v)) locked = 1;
	CFRelease(d);
	return locked;
}
*/
import "C"

import "time"

// Idle is the time since the last keyboard or mouse input (0 when unknown).
func Idle() time.Duration {
	return time.Duration(max(0, float64(C.trafend_idle())) * float64(time.Second))
}

// Reason says why the prompt panel should not pop up now: the screen is
// locked or nobody has touched the keyboard or mouse for three minutes
// ("away"). Full-screen apps and Focus are not told apart on macOS yet.
func Reason() string {
	if C.trafend_locked() != 0 {
		return "away"
	}
	if idle := float64(C.trafend_idle()); idle >= 0 && time.Duration(idle*float64(time.Second)) > 3*time.Minute {
		return "away"
	}
	return ""
}
