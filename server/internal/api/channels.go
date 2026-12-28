package api

import (
	"errors"
	"net/http"

	"github.com/coronas2k/labwarden/server/internal/notify"
)

// requirePassword refuses a request while the dashboard has no password.
// Channels stored earlier keep working; LABWARDEN_NOTIFY_* always does.
func (s *Server) requirePassword(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.authEnabled() {
			writeErr(w, http.StatusForbidden, "notification channels can only be changed while sign-in is on; without it, use the LABWARDEN_NOTIFY_* variables")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) listChannels(w http.ResponseWriter, r *http.Request) {
	chs, err := s.notify.Channels(r.Context())
	if err != nil {
		s.storeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"channels": chs})
}

func (s *Server) createChannel(w http.ResponseWriter, r *http.Request) {
	var in notify.ChannelInput
	if err := decodeJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	c, err := s.notify.CreateChannel(r.Context(), in)
	if err != nil {
		s.storeErr(w, r, err)
		return
	}
	s.event(r, "info", "system", "", "", "notification channel created: "+c.Name)
	writeJSON(w, http.StatusCreated, c)
}

func (s *Server) updateChannel(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	var in notify.ChannelInput
	if err := decodeJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	c, err := s.notify.UpdateChannel(r.Context(), id, in)
	if err != nil {
		s.storeErr(w, r, err)
		return
	}
	s.event(r, "info", "system", "", "", "notification channel changed: "+c.Name)
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) deleteChannel(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	name, err := s.notify.DeleteChannel(r.Context(), id)
	if err != nil {
		s.storeErr(w, r, err)
		return
	}
	s.event(r, "info", "system", "", "", "notification channel deleted: "+name)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) testChannel(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	if err := s.notify.TestChannel(r.Context(), id); err != nil {
		var de *notify.DeliveryError
		if errors.As(err, &de) {
			writeErr(w, http.StatusBadGateway, de.Error())
			return
		}
		s.storeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "sent"})
}
