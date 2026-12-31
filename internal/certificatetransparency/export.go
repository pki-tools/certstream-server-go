package certificatetransparency

import (
	"errors"
	"fmt"

	"filippo.io/sunlight"

	"github.com/d-Rickyy-b/certstream-server-go/internal/models"
)

// CCADBURL is the CCADB report the server reads CA owners from.
const CCADBURL = "https://ccadb.my.salesforce-sites.com/ccadb/AllCertificateRecordsCSVFormatv4"

// DefaultUserAgent is the server's User-Agent, which carries the contact URL
// static CT logs require.
func DefaultUserAgent() string { return userAgent }

// LoadCAOwners downloads CCADB and sets the CA owners that parsed entries
// are labelled with, as the server does at startup. It returns how many
// issuers it found.
func LoadCAOwners() (int, error) {
	owners, err := DownloadAndParseCSV(CCADBURL, 18, 0, true)
	if err != nil {
		return 0, err
	}

	if len(owners) == 0 {
		return 0, errors.New("CCADB data was empty")
	}

	CAOwners = owners
	UpdateCAOwners(owners)

	return len(owners), nil
}

// ParseTiledEntry parses one static CT (tiled) log entry exactly as the
// server does for the stream, for tools that read tiles themselves.
func ParseTiledEntry(entry *sunlight.LogEntry, index int64, logName, monitoringURL, operator string) (models.Entry, error) {
	tw := &tiledWorker{name: logName, monitoringURL: monitoringURL, operatorName: operator}

	e, err := tw.parseTiledEntry(entry, index)
	if err != nil {
		return models.Entry{}, fmt.Errorf("index %d: %w", index, err)
	}

	return e, nil
}
