// SPDX-License-Identifier: AGPL-3.0-only

package server

// Betreiber: Netzfreigabe für ausgehende Verbindungen und Anträge der
// Untermandanten auf Anmeldedomänen und NetBIOS-Namen (Befund M1).

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func requireOperator(ctx context.Context, tx pgx.Tx) error {
	var op bool
	if err := tx.QueryRow(ctx, `SELECT openexclusa.is_platform_operator()`).Scan(&op); err != nil {
		return err
	}
	if !op {
		return errNotFound
	}
	return nil
}

func (s *Server) handleNetworksGet(w http.ResponseWriter, r *http.Request) {
	s.handle(w, r, "netzfreigabe", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireOperator(ctx, tx); err != nil {
			return 0, nil, err
		}
		var nets []string
		if err := tx.QueryRow(ctx, `SELECT coalesce(array_agg(n::text), '{}') FROM openexclusa.settings, unnest(outbound_networks) n`).Scan(&nets); err != nil {
			return 0, nil, err
		}
		return http.StatusOK, map[string]any{"netze": nets}, nil
	})
}

func (s *Server) handleNetworksPut(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Netze []string `json:"netze"`
		Code  string   `json:"code"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	var nets []string
	for _, n := range in.Netze {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		p, err := netip.ParsePrefix(n)
		if err != nil {
			if a, err2 := netip.ParseAddr(n); err2 == nil {
				p = netip.PrefixFrom(a, a.BitLen())
			} else {
				writeError(w, http.StatusBadRequest, "Netz „"+n+"“ ist ungültig (z. B. 10.20.0.0/24 oder 10.20.0.5).")
				return
			}
		}
		nets = append(nets, p.Masked().String())
	}
	if len(nets) > 50 {
		writeError(w, http.StatusBadRequest, "Höchstens 50 Netze.")
		return
	}
	if nets == nil {
		nets = []string{}
	}
	if err := s.withUser(r.Context(), sessionFrom(r.Context()).UserID, func(tx pgx.Tx) error {
		return requireOperator(r.Context(), tx)
	}); err != nil {
		writeDBError(w, "netzfreigabe", err)
		return
	}
	if err := s.confirmCode(r, in.Code); err != nil {
		writeDBError(w, "netzfreigabe", err)
		return
	}
	s.handle(w, r, "netzfreigabe", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireOperator(ctx, tx); err != nil {
			return 0, nil, err
		}
		if _, err := tx.Exec(ctx, `UPDATE openexclusa.settings SET outbound_networks = $1::cidr[]`, nets); err != nil {
			return 0, nil, err
		}
		return http.StatusOK, map[string]any{"netze": nets}, nil
	})
}

type loginClaim struct {
	Verzeichnis string    `json:"verzeichnis"`
	Name        string    `json:"name"`
	Mandant     string    `json:"mandant"`
	Art         string    `json:"art"`
	Wert        string    `json:"wert"`
	Zustand     string    `json:"zustand"`
	Seit        time.Time `json:"seit"`
	Konflikt    bool      `json:"konflikt"`
}

func (s *Server) handleClaimList(w http.ResponseWriter, r *http.Request) {
	s.handle(w, r, "anträge", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireOperator(ctx, tx); err != nil {
			return 0, nil, err
		}
		rows, err := tx.Query(ctx, `SELECT directory_id::text, directory_name, tenant_name, kind, value, status, requested_at, conflict
			FROM openexclusa.login_claims()`)
		if err != nil {
			return 0, nil, err
		}
		list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (loginClaim, error) {
			var c loginClaim
			err := row.Scan(&c.Verzeichnis, &c.Name, &c.Mandant, &c.Art, &c.Wert, &c.Zustand, &c.Seit, &c.Konflikt)
			return c, err
		})
		if list == nil {
			list = []loginClaim{}
		}
		return http.StatusOK, map[string]any{"antraege": list}, err
	})
}

func (s *Server) handleClaimDecide(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Verzeichnis string `json:"verzeichnis"`
		Art         string `json:"art"`
		Wert        string `json:"wert"`
		Freigeben   bool   `json:"freigeben"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !uuidPattern.MatchString(in.Verzeichnis) || (in.Art != "domaene" && in.Art != "netbios") || len(in.Wert) > 253 {
		writeError(w, http.StatusBadRequest, "Antrag ungültig.")
		return
	}
	s.handle(w, r, "antrag entscheiden", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireOperator(ctx, tx); err != nil {
			return 0, nil, err
		}
		_, err := tx.Exec(ctx, `SELECT openexclusa.login_claim_decide($1, $2, $3, $4)`, in.Verzeichnis, in.Art, in.Wert, in.Freigeben)
		return http.StatusNoContent, nil, err
	})
}
