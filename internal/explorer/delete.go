package explorer

import (
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const deletedMarker = ".fritkot-deleted.json"

func allowMutation(w http.ResponseWriter, r *http.Request) bool {
	host := r.Host
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	if host != "localhost" && host != "127.0.0.1" && host != "[::1]" && host != "::1" {
		http.Error(w, "local host required", http.StatusForbidden)
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		parsed, err := url.Parse(origin)
		if err != nil || parsed.Host != r.Host || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			http.Error(w, "cross-origin request denied", http.StatusForbidden)
			return false
		}
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		http.Error(w, "cross-site request denied", http.StatusForbidden)
		return false
	}
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		http.Error(w, "application/json required", http.StatusUnsupportedMediaType)
		return false
	}
	return true
}

func (s *Server) deleteAnalysis(w http.ResponseWriter, r *http.Request) {
	if !allowMutation(w, r) {
		return
	}
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	analysis, ok := s.analyses[id]
	if !ok {
		http.Error(w, "unknown active analysis", http.StatusNotFound)
		return
	}
	// Only the directory registered for this exact case is touched. No recursive
	// removal: preserve reports, workflow snapshots and evaluation artifacts.
	dir, ok := s.directories[id]
	if !ok {
		http.Error(w, "analysis storage is unavailable", http.StatusConflict)
		return
	}
	marker, err := os.OpenFile(filepath.Join(dir, deletedMarker), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		http.Error(w, "could not mark analysis as deleted", http.StatusConflict)
		return
	}
	err = json.NewEncoder(marker).Encode(map[string]string{"case_id": id, "deleted_at_utc": time.Now().UTC().Format(time.RFC3339)})
	closeErr := marker.Close()
	if err != nil || closeErr != nil {
		_ = os.Remove(filepath.Join(dir, deletedMarker))
		http.Error(w, "could not save deletion marker", http.StatusInternalServerError)
		return
	}
	s.deleted[id] = analysis
	delete(s.analyses, id)
	for i, c := range s.cases {
		if c.ID == id {
			s.cases = append(s.cases[:i], s.cases[i+1:]...)
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": id, "status": "deleted", "recovery": "Saved files retained; restore is available."})
}

func (s *Server) restoreAnalysis(w http.ResponseWriter, r *http.Request) {
	if !allowMutation(w, r) {
		return
	}
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	analysis, ok := s.deleted[id]
	if !ok {
		http.Error(w, "unknown deleted analysis", http.StatusNotFound)
		return
	}
	if err := os.Remove(filepath.Join(s.directories[id], deletedMarker)); err != nil {
		http.Error(w, "could not restore analysis", http.StatusConflict)
		return
	}
	s.analyses[id] = analysis
	s.cases = append(s.cases, analysis.Case)
	delete(s.deleted, id)
	writeJSON(w, http.StatusOK, analysis.Case)
}
