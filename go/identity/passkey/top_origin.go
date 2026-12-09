package passkey

import (
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"golang.org/x/net/idna"
)

// allowedClient compares the client data's origins with the configured ones
// exactly, as browsers serialise them; the WebAuthn library ignores case.
func (s *Service) allowedClient(client protocol.CollectedClientData) bool {
	if !slices.Contains(s.opts.Origins, client.Origin) {
		return false
	}
	if !client.CrossOrigin {
		return client.TopOrigin == ""
	}
	return client.TopOrigin != "" && slices.Contains(s.opts.TopOrigins, client.TopOrigin)
}

// Compare the spelling of a configured origin with the serialized host and
// port a browser can return. Runtime comparisons then use exact strings.
func serializedTopOrigin(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.Hostname() == "" {
		return false
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return false
		}
		host = ip.String()
		if ip.Is6() {
			if ip.Is4In6() {
				b := ip.As16()
				host = fmt.Sprintf("::ffff:%x:%x", uint16(b[12])<<8|uint16(b[13]), uint16(b[14])<<8|uint16(b[15]))
			}
			host = "[" + host + "]"
		}
	} else {
		ascii, err := idna.Lookup.ToASCII(host)
		if err != nil || ascii != host || strings.ToLower(host) != host {
			return false
		}
		// A numeric final label invokes the browser's IPv4 parser. Only
		// canonical dotted decimal would already have passed ParseAddr.
		labels := strings.Split(strings.TrimSuffix(host, "."), ".")
		last := labels[len(labels)-1]
		if last != "" && (strings.Trim(last, "0123456789") == "" || strings.HasPrefix(last, "0x") && strings.Trim(last[2:], "0123456789abcdef") == "") {
			return false
		}
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || strconv.FormatUint(n, 10) != port || (u.Scheme == "https" && n == 443) || (u.Scheme == "http" && n == 80) {
			return false
		}
		host += ":" + port
	}
	return raw == u.Scheme+"://"+host
}
