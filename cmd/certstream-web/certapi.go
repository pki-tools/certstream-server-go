package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// certKey identifies a certificate in the database by its sort key.
type certKey struct {
	NotBefore string // "2006-01-02 15:04:05", UTC
	Serial    string // lower-case hex
}

// parseCertKey reads nb (a date and time, or Unix seconds) and serial
// (hex, colons allowed) from a request.
func parseCertKey(r *http.Request) (certKey, error) {
	q := r.URL.Query()
	nb := strings.TrimSpace(q.Get("nb"))
	serial := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(q.Get("serial")), ":", ""))

	if secs, err := strconv.ParseInt(nb, 10, 64); err == nil {
		nb = time.Unix(secs, 0).UTC().Format(time.DateTime)
	}

	if _, err := time.Parse(time.DateTime, nb); err != nil {
		return certKey{}, badRequest{"nb must be the certificate's not_before, as 2006-01-02 15:04:05 (UTC) or Unix seconds"}
	}

	if b, err := hex.DecodeString(serial); err != nil || len(b) == 0 || len(b) > 40 {
		return certKey{}, badRequest{"serial must be the serial number in hex"}
	}

	return certKey{NotBefore: nb, Serial: serial}, nil
}

func (k certKey) query() string {
	return url.Values{"nb": {k.NotBefore}, "serial": {k.Serial}}.Encode()
}

// certRow is a certificate's row from the database, as column → value.
type certRow struct {
	Meta   []colMeta      `json:"meta"`
	Values map[string]any `json:"values"`
}

var errCertNotFound = badRequest{"No certificate with that issue time and serial number is in the database."}

func (s *Server) lookupCert(ctx context.Context, k certKey, user string) (*certRow, error) {
	db := s.cfg.ClickHouse.Database
	sql := `SELECT not_before, not_after, lower(hex(serial_number)) AS serial, lower(hex(fingerprint_sha256)) AS fingerprint,
		ct_log_url, ct_log_index, issuer_cn, ca_owner, lower(hex(issuer_ki)) AS issuer_key_id,
		subject_cn, subject_o, subject_c, subject_st, if(empty(subject_extra), '', toJSONString(subject_extra)) AS other_subject_fields,
		key_type, key_size, sig_alg, san_identities, reg_domains, san_count, wildcard_sans, cert_type, validation_type, is_ca
		FROM ` + db + `.certs FINAL
		WHERE not_before = {nb:DateTime('UTC')} AND serial_number = unhex({sn:String}) LIMIT 1`

	p := url.Values{}
	p.Set("param_nb", k.NotBefore)
	p.Set("param_sn", k.Serial)

	t, err := s.ch.readTable(ctx, sql, p, user, 1)
	if err != nil {
		return nil, err
	}

	if len(t.Data) == 0 {
		return nil, errCertNotFound
	}

	var vals []any
	if err := json.Unmarshal(t.Data[0], &vals); err != nil {
		return nil, err
	}

	row := &certRow{Meta: t.Meta, Values: map[string]any{}}
	for i, m := range t.Meta {
		if i < len(vals) {
			row.Values[m.Name] = vals[i]
		}
	}

	return row, nil
}

// source says where the full certificate can be downloaded from.
func (c *certRow) source() (certSource, error) {
	fp, err := hex.DecodeString(cellString(c.Values["fingerprint"]))
	if err != nil || len(fp) != 32 {
		return certSource{}, errors.New("the database has no fingerprint for this certificate")
	}

	idx, err := strconv.ParseUint(cellString(c.Values["ct_log_index"]), 10, 64)
	if err != nil {
		return certSource{}, errors.New("the database has no log index for this certificate")
	}

	logURL := cellString(c.Values["ct_log_url"])
	if logURL == "" {
		return certSource{}, errors.New("the database does not say which log holds this certificate")
	}

	return certSource{LogURL: logURL, Index: idx, Fingerprint: fp}, nil
}

func (s *Server) certPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, "cert.html", map[string]any{"User": userOf(r), "Path": r.URL.Path, "AI": s.aiAllowed(userOf(r))})
}

// apiCert returns the database's row for a certificate.
func (s *Server) apiCert(r *http.Request) (any, error) {
	k, err := parseCertKey(r)
	if err != nil {
		return nil, err
	}

	row, err := s.lookupCert(r.Context(), k, userOf(r))
	if err != nil {
		return nil, err
	}

	src := map[string]any{"pem_url": "/cert.pem?" + k.query(), "page_url": "/cert?" + k.query()}

	if logURL := cellString(row.Values["ct_log_url"]); isCrtsh(logURL) {
		src["kind"] = "crt.sh"
		src["view_url"] = "https://crt.sh/?id=" + cellString(row.Values["ct_log_index"])
	} else {
		src["kind"] = "CT log"
	}

	src["crtsh_url"] = "https://crt.sh/?sha256=" + cellString(row.Values["fingerprint"])

	return map[string]any{"row": row, "source": src}, nil
}

// fetchCert finds a certificate's source in the database and downloads it.
func (s *Server) fetchCert(ctx context.Context, k certKey, user string) (*FetchResult, error) {
	row, err := s.lookupCert(ctx, k, user)
	if err != nil {
		return nil, err
	}

	src, err := row.source()
	if err != nil {
		return nil, badRequest{err.Error()}
	}

	res, err := s.certs.Fetch(ctx, src)
	if err != nil {
		var he *httpStatusError
		if errors.As(err, &he) {
			return nil, badRequest{"Could not download the certificate: " + err.Error()}
		}

		log.Printf("fetching certificate %s from %s #%d: %v", k.Serial, src.LogURL, src.Index, err)

		return nil, badRequest{"Could not download the certificate: " + err.Error()}
	}

	return res, nil
}

// apiCertRaw downloads, parses and describes the full certificate.
func (s *Server) apiCertRaw(r *http.Request) (any, error) {
	k, err := parseCertKey(r)
	if err != nil {
		return nil, err
	}

	res, err := s.fetchCert(r.Context(), k, userOf(r))
	if err != nil {
		return nil, err
	}

	details, err := parseCert(res.DER)
	if err != nil {
		return nil, badRequest{err.Error()}
	}

	return map[string]any{
		"details":  details,
		"from":     res.From,
		"cached":   res.Cached,
		"verified": res.Verified,
		"size":     len(res.DER),
	}, nil
}

// certPEM downloads the certificate as a PEM file.
func (s *Server) certPEM(w http.ResponseWriter, r *http.Request) {
	k, err := parseCertKey(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	res, err := s.fetchCert(r.Context(), k, userOf(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="cert-%s.pem"`, k.Serial[:min(len(k.Serial), 40)]))
	_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: res.DER})
}
