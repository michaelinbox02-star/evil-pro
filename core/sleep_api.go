package core

import "net/http"

// handleSleep exposes the per-server global link switch. GET reports the
// current state; POST {"sleeping": true|false} turns all public links off/on.
// The dashboard host stays reachable in both states.
func (ds *DashboardServer) handleSleep(w http.ResponseWriter, r *http.Request) {
	if ds == nil || ds.cfg == nil {
		jsonErr(w, http.StatusServiceUnavailable, "engine unavailable")
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]interface{}{"sleeping": ds.cfg.IsSleeping()})
		return
	}
	var payload struct {
		Sleeping *bool `json:"sleeping"`
	}
	if err := readJSON(r, &payload); err != nil || payload.Sleeping == nil {
		jsonErr(w, http.StatusBadRequest, "invalid body: expected {\"sleeping\": true|false}")
		return
	}
	var err error
	if ds.hp != nil {
		err = ds.hp.SetSleeping(*payload.Sleeping)
	} else {
		err = ds.cfg.SetSleepMode(*payload.Sleeping)
	}
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"sleeping": ds.cfg.IsSleeping()})
}
