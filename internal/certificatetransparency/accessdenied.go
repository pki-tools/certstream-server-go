package certificatetransparency

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

// accessDeniedNoteInterval limits how often a refused log is reported.
const accessDeniedNoteInterval = 5 * time.Minute

var accessDeniedReg = struct {
	sync.Mutex
	last map[string]time.Time
}{last: map[string]time.Time{}}

// isAccessDenied reports whether status means the request was refused
// rather than failed: 401, 403, 407 or 451.
func isAccessDenied(status int) bool {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden,
		http.StatusProxyAuthRequired, http.StatusUnavailableForLegalReasons:
		return true
	}

	return false
}

// noteAccessDenied logs, at most once per log every accessDeniedNoteInterval,
// a refused request with the start of the response body, and records it on
// the errors page. The status alone cannot tell the causes apart, but the
// body does: Google Cloud Storage refusing access answers with an XML
// AccessDenied error naming the permission, Google's front end blocking a
// client with an HTML page, and a filtering proxy or firewall with its own
// page. The body is put back so the caller still reads all of it.
func noteAccessDenied(logURL, logName string, req *http.Request, resp *http.Response) {
	now := time.Now()

	accessDeniedReg.Lock()
	if now.Sub(accessDeniedReg.last[logURL]) < accessDeniedNoteInterval {
		accessDeniedReg.Unlock()
		return
	}
	accessDeniedReg.last[logURL] = now
	accessDeniedReg.Unlock()

	snippet := ""

	if resp.Body != nil {
		head := make([]byte, 512)
		n, _ := io.ReadFull(resp.Body, head)
		head = head[:n]

		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(head), resp.Body), resp.Body}

		snippet = strings.Join(strings.Fields(string(head)), " ")
		if len(snippet) > 300 {
			snippet = snippet[:300] + "..."
		}
	}

	via := "directly"
	if p := ProxyAssignment(logURL); p != "" {
		via = "via egress proxy " + p
	}

	msg := fmt.Sprintf("HTTP %d for %s (%s): %s", resp.StatusCode, req.URL.String(), via, snippet)

	log.Printf("Request refused for '%s': %s\n", logURL, msg)
	RecordError(logURL, logName, ErrCatConnection, msg)
}
