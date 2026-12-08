package wireorder

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type witnessVerdict uint8

const (
	verdictOrder witnessVerdict = iota
	verdictUnwitnessed
	verdictAmbiguous // the law leaves the order open and its outcomes hold the capture
	// verdictLate: the law orders it as the late generation, not as captured: HYPOTHESIS(webkit_early_falls_back_to_late).
	verdictLate
)

// witness is a real browser request, header names in received order; id is capture#entry.
type witness struct {
	id      string
	verdict witnessVerdict
	ua      string
	r       Request
	want    []string
	pseudo  []string
}

var witnesses = []witness{
	// Chrome 154/155 on macOS (powhttp).
	{
		id: "chrome155-1#18", verdict: verdictOrder,
		ua:     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
		r:      Request{Engine: Engine{Kind: Chromium, Major: 155}, Class: ClassNavigation, Method: "GET", HTTP2: true, Redirected: true, Added: Added{ClientHints: []string{"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"}, Priority: true, FetchUser: true}},
		want:   []string{"upgrade-insecure-requests", "user-agent", "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "accept-encoding", "accept-language", "priority"},
		pseudo: []string{":method", ":authority", ":scheme", ":path"},
	},
	{
		id: "chrome155-1#50", verdict: verdictOrder,
		ua:     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
		r:      Request{Engine: Engine{Kind: Chromium, Major: 155}, Class: ClassScript, Method: "GET", HTTP2: true, Added: Added{ClientHints: []string{"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"}, Referer: true, Priority: true, StorageAccess: true}},
		want:   []string{"sec-ch-ua-platform", "user-agent", "sec-ch-ua", "sec-ch-ua-mobile", "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-storage-access", "referer", "accept-encoding", "accept-language", "priority"},
		pseudo: []string{":method", ":authority", ":scheme", ":path"},
	},
	{
		id: "chrome155-1#198", verdict: verdictOrder,
		ua:     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
		r:      Request{Engine: Engine{Kind: Chromium, Major: 155}, Class: ClassNavigation, Method: "GET", HTTP2: true, Added: Added{ClientHints: []string{"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"}, Referer: true, Cookie: true, Priority: true, FetchUser: true}},
		want:   []string{"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "upgrade-insecure-requests", "user-agent", "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest", "referer", "accept-encoding", "accept-language", "cookie", "priority"},
		pseudo: []string{":method", ":authority", ":scheme", ":path"},
	},
	{
		id: "chrome155-1#697", verdict: verdictOrder,
		ua:     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
		r:      Request{Engine: Engine{Kind: Chromium, Major: 155}, Class: ClassFetch, Method: "POST", HTTP2: true, Calls: []string{"x-api-key", "content-type", "accept", "x-gyjwza5z-f", "x-gyjwza5z-b", "x-gyjwza5z-c", "x-gyjwza5z-d", "x-gyjwza5z-z", "x-gyjwza5z-a"}, ShapePrefix: "x-gyjwza5z-", Added: Added{ClientHints: []string{"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"}, Origin: true, Referer: true, Cookie: true, Body: true, Priority: true}},
		want:   []string{"content-length", "sec-ch-ua-platform", "x-gyjwza5z-z", "sec-ch-ua", "x-gyjwza5z-f", "x-api-key", "sec-ch-ua-mobile", "x-gyjwza5z-b", "x-gyjwza5z-a", "user-agent", "accept", "x-gyjwza5z-c", "content-type", "x-gyjwza5z-d", "origin", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "referer", "accept-encoding", "accept-language", "cookie", "priority"},
		pseudo: []string{":method", ":authority", ":scheme", ":path"},
	},
	{
		id: "control-chrome154-1#27", verdict: verdictOrder,
		ua:     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36",
		r:      Request{Engine: Engine{Kind: Chromium, Major: 154}, Class: ClassNavigation, Method: "GET", HTTP2: true, Added: Added{ClientHints: []string{"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"}, Priority: true, FetchUser: true}},
		want:   []string{"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "upgrade-insecure-requests", "user-agent", "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest", "accept-encoding", "accept-language", "priority"},
		pseudo: []string{":method", ":authority", ":scheme", ":path"},
	},
	{
		id: "control-chrome154-1#45", verdict: verdictOrder,
		ua:     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36",
		r:      Request{Engine: Engine{Kind: Chromium, Major: 154}, Class: ClassScript, Method: "GET", HTTP2: true, Added: Added{ClientHints: []string{"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"}, Referer: true, Priority: true, StorageAccess: true}},
		want:   []string{"sec-ch-ua-platform", "user-agent", "sec-ch-ua", "sec-ch-ua-mobile", "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-storage-access", "referer", "accept-encoding", "accept-language", "priority"},
		pseudo: []string{":method", ":authority", ":scheme", ":path"},
	},
	// Safari 26/27 on real devices (BrowserStack).
	{
		id: "control-ios26#31", verdict: verdictOrder,
		ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.6 Mobile/15E148 Safari/604.1",
		r:    Request{Engine: Engine{Kind: WebKit, Major: 26, Minor: 6}, Class: ClassScript, Method: "GET", HTTP2: true, Inserted: true, Added: Added{Referer: true, Priority: true}},
		want: []string{"sec-fetch-dest", "user-agent", "accept", "referer", "sec-fetch-site", "sec-fetch-mode", "accept-language", "priority", "accept-encoding"},
	},
	{
		id: "safari27.0-a#30", verdict: verdictOrder,
		ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Mobile/15E148 Safari/604.1",
		r:    Request{Engine: Engine{Kind: WebKit, Major: 27}, Class: ClassScript, Method: "GET", HTTP2: true, Inserted: true, Added: Added{Referer: true, Priority: true}},
		want: []string{"sec-fetch-dest", "user-agent", "accept", "referer", "sec-fetch-site", "sec-fetch-mode", "accept-language", "priority", "accept-encoding"},
	},
	{
		id: "control-ios26-b#33", verdict: verdictOrder,
		ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0.1 Mobile/15E148 Safari/604.1",
		r:    Request{Engine: Engine{Kind: WebKit, Major: 26}, Class: ClassFetch, Method: "POST", HTTP2: true, Calls: []string{"content-type", "accept", "x-requested-with", "x-probe-a", "x-probe-b", "accept-api-version"}, Added: Added{Origin: true, Referer: true, Body: true, Priority: true}},
		want: []string{"content-type", "accept", "x-requested-with", "sec-fetch-site", "x-probe-a", "sec-fetch-mode", "origin", "x-probe-b", "user-agent", "referer", "content-length", "sec-fetch-dest", "accept-api-version", "accept-language", "priority", "accept-encoding"},
	},
	{
		id: "control-ios26-b#35", verdict: verdictAmbiguous,
		ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0.1 Mobile/15E148 Safari/604.1",
		r:    Request{Engine: Engine{Kind: WebKit, Major: 26}, Class: ClassXHR, Method: "POST", HTTP2: true, Calls: []string{"content-type", "x-probe-a", "x-probe-b"}, Added: Added{Origin: true, Referer: true, Body: true, Priority: true}},
		want: []string{"accept", "content-type", "sec-fetch-site", "origin", "x-probe-b", "sec-fetch-mode", "x-probe-a", "user-agent", "referer", "sec-fetch-dest", "content-length", "accept-language", "priority", "accept-encoding"},
	},
	{
		id: "safari27.0-b#35", verdict: verdictOrder,
		ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Mobile/15E148 Safari/604.1",
		r:    Request{Engine: Engine{Kind: WebKit, Major: 27}, Class: ClassFetch, Method: "POST", HTTP2: true, Calls: []string{"content-type", "accept", "x-requested-with", "x-probe-a", "x-probe-b", "accept-api-version"}, Added: Added{Origin: true, Referer: true, Body: true, Priority: true}},
		want: []string{"content-type", "accept", "x-requested-with", "sec-fetch-site", "x-probe-a", "sec-fetch-mode", "origin", "x-probe-b", "user-agent", "referer", "content-length", "sec-fetch-dest", "accept-api-version", "accept-language", "priority", "accept-encoding"},
	},
	// iOS Safari and Chrome for iOS probe sessions (BrowserStack), by WebKit generation.
	{
		id: "ios18-crios-16#21", verdict: verdictLate,
		ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/149.0.7827.137 Mobile/15E148 Safari/604.1",
		r:    Request{Engine: Engine{Kind: WebKit, Major: 18, Minor: 6, WebView: true}, Class: ClassScript, Method: "GET", HTTP2: true, Inserted: true, Added: Added{Referer: true}},
		want: []string{"accept", "sec-fetch-site", "sec-fetch-dest", "accept-language", "sec-fetch-mode", "user-agent", "referer", "accept-encoding"},
	},
	{
		id: "ios18-safari-14#27", verdict: verdictLate,
		ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
		r:    Request{Engine: Engine{Kind: WebKit, Major: 18}, Class: ClassScript, Method: "GET", HTTP2: true, Inserted: true, Added: Added{Referer: true}},
		want: []string{"accept", "sec-fetch-site", "sec-fetch-dest", "accept-language", "sec-fetch-mode", "user-agent", "referer", "accept-encoding"},
	},
	{
		id: "ios18-safari-16#30", verdict: verdictOrder,
		ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1",
		r:    Request{Engine: Engine{Kind: WebKit, Major: 18, Minor: 5}, Class: ClassScript, Method: "GET", HTTP2: true, Inserted: true, Added: Added{Referer: true, Priority: true}},
		want: []string{"sec-fetch-dest", "user-agent", "accept", "referer", "sec-fetch-site", "sec-fetch-mode", "accept-language", "priority", "accept-encoding"},
	},
	{
		id: "probe-crios-13#25", verdict: verdictUnwitnessed,
		ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 18_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/149.0.7827.137 Mobile/15E148 Safari/604.1",
		r:    Request{Engine: Engine{Kind: WebKit, Major: 18, Minor: 4, WebView: true}, Class: ClassFetch, Method: "GET", HTTP2: true, Calls: []string{"X-Alpha", "X-Beta"}, Added: Added{Referer: true, Cookie: true}},
		want: []string{"x-alpha", "x-beta", "accept", "sec-fetch-site", "accept-encoding", "accept-language", "sec-fetch-mode", "user-agent", "referer", "sec-fetch-dest", "cookie"},
	},
	{
		id: "probe-crios-14#18", verdict: verdictUnwitnessed,
		ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/149.0.7827.137 Mobile/15E148 Safari/604.1",
		r:    Request{Engine: Engine{Kind: WebKit, Major: 18, WebView: true}, Class: ClassXHR, Method: "GET", HTTP2: true, Calls: []string{"X-Alpha", "X-Beta"}, Added: Added{Referer: true, Cookie: true}},
		want: []string{"x-alpha", "x-beta", "accept", "sec-fetch-site", "accept-encoding", "accept-language", "sec-fetch-mode", "user-agent", "referer", "sec-fetch-dest", "cookie"},
	},
	{
		id: "probe-crios26-15#24", verdict: verdictOrder,
		ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 26_6_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/149.0.7827.137 Mobile/15E148 Safari/604.1",
		r:    Request{Engine: Engine{Kind: WebKit, Major: 26, Minor: 6, WebView: true}, Class: ClassXHR, Method: "GET", HTTP2: true, Calls: []string{"X-Alpha", "X-Beta"}, Added: Added{Referer: true, Cookie: true, Priority: true}},
		want: []string{"accept", "sec-fetch-site", "x-beta", "sec-fetch-mode", "x-alpha", "user-agent", "referer", "sec-fetch-dest", "accept-language", "priority", "accept-encoding", "cookie"},
	},
	{
		id: "probe-crios26-15#25", verdict: verdictAmbiguous,
		ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 26_6_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/149.0.7827.137 Mobile/15E148 Safari/604.1",
		r:    Request{Engine: Engine{Kind: WebKit, Major: 26, Minor: 6, WebView: true}, Class: ClassXHR, Method: "GET", HTTP2: true, Calls: []string{"X-Alpha", "Accept-Language"}, Added: Added{Referer: true, Cookie: true, Priority: true}},
		want: []string{"accept", "sec-fetch-site", "sec-fetch-mode", "x-alpha", "accept-language", "referer", "sec-fetch-dest", "user-agent", "priority", "accept-encoding", "cookie"},
	},
	{
		id: "probe-crios26-15#26", verdict: verdictOrder,
		ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 26_6_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/149.0.7827.137 Mobile/15E148 Safari/604.1",
		r:    Request{Engine: Engine{Kind: WebKit, Major: 26, Minor: 6, WebView: true}, Class: ClassFetch, Method: "GET", HTTP2: true, Calls: []string{"X-Alpha", "X-Beta"}, Added: Added{Referer: true, Cookie: true, Priority: true}},
		want: []string{"accept", "sec-fetch-site", "x-beta", "sec-fetch-mode", "x-alpha", "user-agent", "referer", "sec-fetch-dest", "accept-language", "priority", "accept-encoding", "cookie"},
	},
	{
		id: "probe-crios26-15#28", verdict: verdictOrder,
		ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 26_6_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/149.0.7827.137 Mobile/15E148 Safari/604.1",
		r:    Request{Engine: Engine{Kind: WebKit, Major: 26, Minor: 6, WebView: true}, Class: ClassScript, Method: "GET", HTTP2: true, Inserted: true, Added: Added{Referer: true, Cookie: true, Priority: true}},
		want: []string{"sec-fetch-dest", "user-agent", "accept", "referer", "sec-fetch-site", "sec-fetch-mode", "accept-language", "priority", "accept-encoding", "cookie"},
	},
	{
		id: "probe-safari-16#19", verdict: verdictUnwitnessed,
		ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1",
		r:    Request{Engine: Engine{Kind: WebKit, Major: 18, Minor: 6}, Class: ClassXHR, Method: "GET", HTTP2: true, Calls: []string{"X-Alpha", "X-Beta"}, Added: Added{Referer: true, Cookie: true, Priority: true}},
		want: []string{"accept", "x-beta", "sec-fetch-site", "sec-fetch-mode", "x-alpha", "user-agent", "referer", "sec-fetch-dest", "accept-language", "priority", "accept-encoding", "cookie"},
	},
	{
		id: "probe-safari-16#22", verdict: verdictAmbiguous,
		ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1",
		r:    Request{Engine: Engine{Kind: WebKit, Major: 18, Minor: 6}, Class: ClassXHR, Method: "POST", HTTP2: true, Calls: []string{"X-Alpha", "Content-Type"}, Added: Added{Origin: true, Referer: true, Cookie: true, Body: true, Priority: true}},
		want: []string{"accept", "content-type", "origin", "sec-fetch-site", "sec-fetch-mode", "x-alpha", "user-agent", "referer", "sec-fetch-dest", "content-length", "accept-language", "priority", "accept-encoding", "cookie"},
	},
	// Chrome 157 on Windows: measurement browser (plain channel=chrome) through compat-http against non-Target hosts,
	// testdata/chrome157_measurement_witness.json.
	{
		id: "chrome157-m#f0a068", verdict: verdictOrder,
		ua:     "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36",
		r:      Request{Engine: Engine{Kind: Chromium, Major: 157}, Class: ClassNavigation, Method: "GET", HTTP2: true, Added: Added{ClientHints: lowEntropyHints, Priority: true, FetchUser: true}},
		want:   []string{"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "upgrade-insecure-requests", "user-agent", "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest", "accept-encoding", "accept-language", "priority"},
		pseudo: []string{":method", ":authority", ":scheme", ":path"},
	},
	{
		id: "chrome157-m#a36c88", verdict: verdictOrder,
		ua:     "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36",
		r:      Request{Engine: Engine{Kind: Chromium, Major: 157}, Class: ClassScript, Method: "GET", HTTP2: true, Added: Added{ClientHints: lowEntropyHints, Referer: true, Cookie: true, Priority: true}},
		want:   []string{"sec-ch-ua-platform", "user-agent", "sec-ch-ua", "sec-ch-ua-mobile", "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "referer", "accept-encoding", "accept-language", "cookie", "priority"},
		pseudo: []string{":method", ":authority", ":scheme", ":path"},
	},
	{
		id: "chrome157-m#70bca8", verdict: verdictOrder,
		ua:     "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36",
		r:      Request{Engine: Engine{Kind: Chromium, Major: 157}, Class: ClassScript, Method: "GET", HTTP2: true, Added: Added{ClientHints: lowEntropyHints, Referer: true, StorageAccess: true}},
		want:   []string{"sec-ch-ua-platform", "user-agent", "sec-ch-ua", "sec-ch-ua-mobile", "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-storage-access", "referer", "accept-encoding", "accept-language"},
		pseudo: []string{":method", ":authority", ":scheme", ":path"},
	},
	{
		id: "chrome157-m#63acd2", verdict: verdictOrder,
		ua:     "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36",
		r:      Request{Engine: Engine{Kind: Chromium, Major: 157}, Class: ClassFetch, Method: "GET", HTTP2: true, Calls: []string{"x-alpha", "x-beta"}, Added: Added{ClientHints: lowEntropyHints, Origin: true, Referer: true, Priority: true}},
		want:   []string{"x-beta", "x-alpha", "sec-ch-ua-platform", "user-agent", "sec-ch-ua", "sec-ch-ua-mobile", "accept", "origin", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "referer", "accept-encoding", "accept-language", "priority"},
		pseudo: []string{":method", ":authority", ":scheme", ":path"},
	},
	{
		id: "chrome157-m#95eaa0", verdict: verdictOrder,
		ua:     "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36",
		r:      Request{Engine: Engine{Kind: Chromium, Major: 157}, Class: ClassFetch, Method: "POST", HTTP2: true, Calls: []string{"x-probe", "content-type"}, Added: Added{ClientHints: lowEntropyHints, Origin: true, Referer: true, Body: true, Priority: true}},
		want:   []string{"content-length", "sec-ch-ua-platform", "user-agent", "x-probe", "sec-ch-ua", "content-type", "sec-ch-ua-mobile", "accept", "origin", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "referer", "accept-encoding", "accept-language", "priority"},
		pseudo: []string{":method", ":authority", ":scheme", ":path"},
	},
}

func TestWitnesses(t *testing.T) {
	law := testLaw(t)
	for _, w := range witnesses {
		t.Run(w.id, func(t *testing.T) {
			if e := EngineFromUserAgent(w.ua); e != w.r.Engine {
				t.Fatalf("%q parses as %s, case says %s", w.ua, e, w.r.Engine)
			}
			got, err := Order(w.r)
			switch w.verdict {
			case verdictOrder:
				if err != nil || !slices.Equal(got.Header, w.want) {
					t.Fatalf("law %v (%v)\ncapture %v", got.Header, err, w.want)
				}
				if w.pseudo != nil && !slices.Equal(got.Pseudo, w.pseudo) {
					t.Fatalf("pseudo %v, capture %v", got.Pseudo, w.pseudo)
				}
			case verdictUnwitnessed:
				wantErr[*UnwitnessedError](t, err)
			case verdictAmbiguous:
				wantErr[*AmbiguousError](t, err)
				if outcomes, err := Outcomes(w.r); err != nil || !containsOrder(outcomes, w.want) {
					t.Fatalf("outcomes %v (%v) omit the capture %v", outcomes, err, w.want)
				}
			case verdictLate:
				wantLateOrder(t, w.id, w.r)
			}
		})
	}
	if law.Chromium.Witnessed[1] < 157 {
		t.Errorf("Chrome 157 witnesses reproduce but the law's majors %v stop before 157", law.Chromium.Witnessed)
	}
}

func TestWebKitCounterwitnesses(t *testing.T) {
	w := &testLaw(t).WebKit
	for _, g := range w.Generations {
		for _, cw := range g.Counterwitness {
			id := fmt.Sprintf("%s#%d", cw.HAR, cw.Entry)
			i := slices.IndexFunc(witnesses, func(x witness) bool { return x.id == id })
			if i < 0 {
				t.Errorf("generation %s counterwitness %s is not in witnesses", g.Name, id)
				continue
			}
			if got := w.generation(witnesses[i].r.Engine); got == nil || got.Name != g.Name {
				t.Errorf("generation %s counterwitness %s is a build of %v", g.Name, id, got)
			}
			d, _ := webkitSplit(w, witnesses[i].want)
			if !slices.Equal(d, cw.Dictionary) {
				t.Errorf("generation %s counterwitness %s dictionary %v, law %v", g.Name, id, d, cw.Dictionary)
				continue
			}
			if reach, err := cfReaches(d, insertionModel(w, d, nil), d); err != nil || reach {
				t.Errorf("generation %s counterwitness %s: the insertion model reaches %v (%v)", g.Name, id, d, err)
			}
		}
	}
}

func webkitSplit(w *webkitLaw, names []string) (dict, tail []string) {
	end := len(names)
	for end > 0 && slices.Contains(w.Unresolved, names[end-1]) {
		end--
	}
	ti := len(w.CFNetworkTail)
	for end > 0 {
		j := slices.Index(w.CFNetworkTail[:ti], names[end-1])
		if j < 0 {
			break
		}
		ti = j
		end--
	}
	return names[:end], names[end:]
}

// cfReaches reports whether some insertion history obeying pred iterates in want order.
func cfReaches(names []string, pred []uint64, want []string) (bool, error) {
	n := len(names)
	caps := cfCaps()
	final := slices.IndexFunc(caps[:], func(c int) bool { return n <= c })
	if final < 0 {
		return false, fmt.Errorf("%d keys exceed the modelled CF table sizes", n)
	}
	finalSize := cfSizes()[final]
	rank := make([]int, n)
	for i, name := range names {
		rank[i] = slices.Index(want, name)
		if rank[i] < 0 {
			return false, nil
		}
	}
	hashes := make([]uint64, n)
	for i, name := range names {
		hashes[i] = cfStrHash(name)
	}
	type state struct {
		done  uint64
		slots []uint8
	}
	consistent := func(slots []uint8) bool {
		last := -1
		for _, k := range slots {
			if k != 0 {
				if rank[k-1] < last {
					return false
				}
				last = rank[k-1]
			}
		}
		return true
	}
	states := []state{{}}
	for used := range n {
		seen := map[string]struct{}{}
		var next []state
		for _, s := range states {
			for i := range n {
				bit := uint64(1) << i
				if s.done&bit != 0 || pred[i]&^s.done != 0 {
					continue
				}
				slots, err := cfAdd(s.slots, used, i, hashes)
				if err != nil {
					return false, err
				}
				if len(slots) == finalSize && !consistent(slots) {
					continue
				}
				key := fmt.Sprintf("%x:%s", s.done|bit, slots)
				if _, dup := seen[key]; dup {
					continue
				}
				seen[key] = struct{}{}
				next = append(next, state{s.done | bit, slots})
			}
		}
		if len(next) == 0 {
			return false, nil
		}
		if len(next) > 1<<22 {
			return false, fmt.Errorf("%d states", len(next))
		}
		states = next
	}
	return true, nil
}

// Commons before uncommons, content-length last, plus extra precedences.
func insertionModel(w *webkitLaw, names []string, extra [][2]string) []uint64 {
	d := &webkitDictionary{names: names, pred: make([]uint64, len(names))}
	common := func(n string) bool { return slices.Contains(w.CommonHeaders, n) }
	for _, a := range names {
		for _, b := range names {
			if a != b && ((common(a) && a != "content-length" && !common(b)) || b == "content-length") {
				d.before(a, b)
			}
		}
	}
	for _, e := range extra {
		d.before(e[0], e[1])
	}
	return d.pred
}

func containsOrder(outcomes [][]string, o []string) bool {
	return slices.ContainsFunc(outcomes, func(x []string) bool { return slices.Equal(x, o) })
}

func lowerAll(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = strings.ToLower(n)
	}
	return out
}

// The law generation keeps a page-set Accept-Language as one dictionary entry; the late generation refuses it, and so
// an early one, ordered as late (HYPOTHESIS(webkit_early_falls_back_to_late)).
func TestWebKitPageSetAcceptLanguageByGeneration(t *testing.T) {
	lawBuild := Engine{Kind: WebKit, Major: 18, Minor: 3}
	lateBuild := Engine{Kind: WebKit, Major: 18, Minor: 6}
	xhr := Request{Engine: lawBuild, Class: ClassXHR, Method: "GET", HTTP2: true, Calls: []string{"X-Alpha", "Accept-Language"},
		Added: Added{Referer: true, Cookie: true, Priority: true}}
	_, err := Order(xhr)
	wantErr[*AmbiguousError](t, err)
	outcomes, err := Outcomes(xhr)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range outcomes {
		for _, name := range []string{"accept-language", "priority", "accept-encoding", "cookie"} {
			if n := len(slices.DeleteFunc(slices.Clone(o), func(h string) bool { return h != name })); n != 1 {
				t.Errorf("law generation outcome %v carries %s %d times", o, name, n)
			}
		}
		if !slices.Contains(dictionaryOf(t, xhr, o), "accept-language") {
			t.Errorf("law generation outcome %v: page-set accept-language is not a dictionary entry", o)
		}
	}
	xhr.Engine = lateBuild
	_, err = Order(xhr)
	wantErr[*UnwitnessedError](t, err)
	early := xhr
	early.Engine = Engine{Kind: WebKit, Major: 18}
	_, err = Order(early)
	wantErr[*UnwitnessedError](t, err)
}

// TestChrome157FormWitnesses reproduces the Chrome 157 native form POSTs of
// testdata/chrome157_qantas_form_witness.json (qantas-1#346, qantas-2#371,
// qantas-3#366: one Windows Chrome 157 machine's same-site booking form to
// book.qantas.com), which carry the Chrome 150-155 run's browser set.
func TestChrome157FormWitnesses(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "chrome157_qantas_form_witness.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		UA       string `json:"ua"`
		Captures []struct {
			ID     string   `json:"id"`
			Pseudo []string `json:"pseudo"`
			Order  []string `json:"order"`
		} `json:"captures"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	engine := EngineFromUserAgent(fixture.UA)
	if engine != (Engine{Kind: Chromium, Major: 157}) {
		t.Fatalf("fixture UA parses as %s", engine)
	}
	if len(fixture.Captures) != 3 {
		t.Fatalf("fixture holds %d captures, want the three qantas HARs'", len(fixture.Captures))
	}
	for _, capture := range fixture.Captures {
		t.Run(capture.ID, func(t *testing.T) {
			r := Request{Engine: engine, Class: ClassForm, Method: "POST", HTTP2: true, Added: Added{
				ClientHints: lowEntropyHints, Origin: true, Body: true, Referer: true,
				Cookie: slices.Contains(capture.Order, "cookie"), Priority: true, FetchUser: true,
			}}
			got, err := OrderUniversal(r)
			if err != nil || !slices.Equal(got.Header, capture.Order) || !slices.Equal(got.Pseudo, capture.Pseudo) {
				t.Fatalf("law %v %v (%v)\ncapture %v %v", got.Pseudo, got.Header, err, capture.Pseudo, capture.Order)
			}
		})
	}
}

// TestSafariEchoWitnesses replays testdata/safari27_echo_witness.json:
// BrowserStack real iPhones on Safari 27.2 (two sessions, iPhone 18 Pro),
// 27.0 and the 26.6.1 control, each request's HTTP/2 HEADERS frame as
// tls.peet.ws received it from the device's own transport. Every class's
// order is byte-identical across the four sessions; each capture states
// its verdict under the late generation's law:
//   - universal: OrderUniversal is the capture (navigations, the bare
//     same-origin fetch GET);
//   - refused: Order and OrderUniversal refuse it (the page-header fetch
//     GET is probe-safari-16#19's dictionary);
//   - outcome: Order leaves it ambiguous, the capture is one of its
//     outcomes, and OrderUniversal's canonical history is another (a
//     same-origin XHR POST: origin before sec-fetch-site);
//   - unreached: no outcome of the law is the capture (same-origin
//     page-header XHR and fetch POSTs).
func TestSafariEchoWitnesses(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "safari27_echo_witness.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Sessions []struct {
			Tag       string `json:"tag"`
			UserAgent string `json:"user_agent"`
			Captures  []struct {
				ID      string     `json:"id"`
				Class   string     `json:"class"`
				Method  string     `json:"method"`
				Calls   []string   `json:"calls"`
				Pseudo  []string   `json:"pseudo"`
				Order   []string   `json:"order"`
				Fields  [][]string `json:"fields"`
				Verdict string     `json:"verdict"`
			} `json:"captures"`
		} `json:"sessions"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	classes := map[string]Class{"navigation": ClassNavigation, "fetch": ClassFetch, "xhr": ClassXHR}
	first := map[string][]string{}
	releases := map[Engine]bool{}
	for _, s := range fixture.Sessions {
		engine := EngineFromUserAgent(s.UserAgent)
		if g := testLaw(t).WebKit.generation(engine); g == nil || g.Name != "late" {
			t.Fatalf("%s: %q is %s, not a late-generation build", s.Tag, s.UserAgent, engine)
		}
		releases[engine] = true
		for _, c := range s.Captures {
			t.Run(c.ID, func(t *testing.T) {
				names := make([]string, len(c.Fields))
				for i, f := range c.Fields {
					names[i] = f[0]
				}
				if !slices.Equal(names, c.Order) {
					t.Fatalf("fields %v disagree with order %v", names, c.Order)
				}
				class := strings.TrimPrefix(c.ID, s.Tag+"#")
				if o, ok := first[class]; !ok {
					first[class] = c.Order
				} else if !slices.Equal(o, c.Order) {
					t.Errorf("order %v differs from the first session's %v", c.Order, o)
				}
				r := Request{Engine: engine, Class: classes[c.Class], Method: c.Method, HTTP2: true, Calls: c.Calls, Added: Added{
					Origin: slices.Contains(c.Order, "origin"), Referer: slices.Contains(c.Order, "referer"),
					Cookie: slices.Contains(c.Order, "cookie"), Body: slices.Contains(c.Order, "content-length"),
					Priority: slices.Contains(c.Order, "priority"),
				}}
				universal, uerr := OrderUniversal(r)
				strict, serr := Order(r)
				outcomes, _ := Outcomes(r)
				switch c.Verdict {
				case "universal":
					if uerr != nil || !slices.Equal(universal.Header, c.Order) || !slices.Equal(universal.Pseudo, c.Pseudo) {
						t.Fatalf("universal %v %v (%v)\ncapture %v %v", universal.Pseudo, universal.Header, uerr, c.Pseudo, c.Order)
					}
				case "refused":
					wantErr[*UnwitnessedError](t, serr)
					wantErr[*UnwitnessedError](t, uerr)
				case "outcome":
					wantErr[*AmbiguousError](t, serr)
					if !containsOrder(outcomes, c.Order) {
						t.Fatalf("outcomes %v omit the capture %v", outcomes, c.Order)
					}
					if uerr != nil || slices.Equal(universal.Header, c.Order) {
						t.Fatalf("universal %v (%v) now reproduces the capture: reclassify it", universal.Header, uerr)
					}
				case "unreached":
					if containsOrder(outcomes, c.Order) || serr == nil && slices.Equal(strict.Header, c.Order) ||
						uerr == nil && slices.Equal(universal.Header, c.Order) {
						t.Fatalf("the law now reaches the capture %v: reclassify it", c.Order)
					}
				default:
					t.Fatalf("verdict %q", c.Verdict)
				}
			})
		}
	}
	for _, want := range []Engine{{Kind: WebKit, Major: 27, Minor: 2}, {Kind: WebKit, Major: 26, Minor: 6}} {
		if !releases[want] {
			t.Errorf("no %s session in the fixture", want)
		}
	}
}
