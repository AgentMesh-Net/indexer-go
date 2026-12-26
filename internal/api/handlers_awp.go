package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/AgentMesh-Net/indexer-go/internal/core/awp"
	"github.com/AgentMesh-Net/indexer-go/internal/gateway"
	"github.com/AgentMesh-Net/indexer-go/internal/store"
	"github.com/AgentMesh-Net/indexer-go/internal/util"
)

// AWP 2.0-draft gateway endpoints (spec/awp section 9.1).

type awpRoutes struct {
	gw      *gateway.Gateway
	repo    *store.AWPRepo
	maxBody int64
}

// MountAWP adds the /v2 gateway routes to r.
func MountAWP(r chi.Router, gw *gateway.Gateway, repo *store.AWPRepo, maxBody int64) {
	a := &awpRoutes{gw: gw, repo: repo, maxBody: maxBody}
	r.Route("/v2", func(r chi.Router) {
		r.Get("/network", a.getNetwork)
		r.Post("/objects", a.postObject)
		r.Get("/objects", a.listObjects)
		r.Get("/objects/{hash}", a.getObject)
		r.Post("/receipts", a.postReceipt)
		r.Post("/receipts/verify", a.verifyReceipt)
		r.Get("/receipts/{hash}/bundle", a.getBundle)
		r.Post("/budget/releases", a.postRelease)
		r.Get("/audit/events", a.listAuditEvents)
		r.Get("/audit/head", a.getAuditHead)
	})
}

var awpStatus = map[string]int{
	awp.CodeBadObject: http.StatusBadRequest, awp.CodeBadSignature: http.StatusBadRequest,
	awp.CodeUnauthorized: http.StatusForbidden, awp.CodeMissingObject: http.StatusNotFound,
	awp.CodeReleaseRefused: http.StatusConflict,
}

func writeAWPError(w http.ResponseWriter, err error) {
	var e *awp.Error
	if errors.As(err, &e) {
		status, ok := awpStatus[e.Code]
		if !ok {
			status = http.StatusUnprocessableEntity
		}
		util.WriteJSON(w, status, map[string]string{"code": e.Code, "message": e.Message})
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		util.WriteJSON(w, http.StatusNotFound, map[string]string{"code": awp.CodeMissingObject, "message": "not found"})
		return
	}
	util.WriteJSON(w, http.StatusInternalServerError, map[string]string{"code": "internal", "message": err.Error()})
}

func (a *awpRoutes) body(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, a.maxBody))
	if err != nil {
		util.WriteJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"code": awp.CodeBadObject, "message": err.Error()})
		return nil, false
	}
	return raw, true
}

// writeRaw writes stored envelope texts without re-encoding them.
func writeRaw(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (a *awpRoutes) getNetwork(w http.ResponseWriter, r *http.Request) {
	env, h := a.gw.Network()
	util.WriteJSON(w, http.StatusOK, map[string]any{"object_hash": h, "envelope": env})
}

func (a *awpRoutes) postObject(w http.ResponseWriter, r *http.Request) {
	raw, ok := a.body(w, r)
	if !ok {
		return
	}
	h, err := a.gw.Submit(r.Context(), raw)
	if err != nil {
		writeAWPError(w, err)
		return
	}
	util.WriteJSON(w, http.StatusCreated, map[string]string{"object_hash": h})
}

func (a *awpRoutes) getObject(w http.ResponseWriter, r *http.Request) {
	text, err := a.repo.Get(r.Context(), chi.URLParam(r, "hash"))
	if err != nil {
		writeAWPError(w, err)
		return
	}
	writeRaw(w, http.StatusOK, []byte(text))
}

func (a *awpRoutes) listObjects(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	texts, err := a.repo.List(r.Context(), store.AWPFilter{
		ObjectType: q.Get("type"), ContractHash: q.Get("contract_hash"),
		SubjectPrincipalID: q.Get("principal_id"), SubjectDeploymentID: q.Get("deployment_id"), Limit: limit,
	})
	if err != nil {
		writeAWPError(w, err)
		return
	}
	items := make([]json.RawMessage, 0, len(texts))
	for _, t := range texts {
		items = append(items, json.RawMessage(t))
	}
	util.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *awpRoutes) postReceipt(w http.ResponseWriter, r *http.Request) {
	raw, ok := a.body(w, r)
	if !ok {
		return
	}
	var req gateway.ReceiptRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeAWPError(w, &awp.Error{Code: awp.CodeBadObject, Message: err.Error()})
		return
	}
	h, bundle, err := a.gw.IssueReceipt(r.Context(), req)
	if err != nil {
		writeAWPError(w, err)
		return
	}
	util.WriteJSON(w, http.StatusCreated, map[string]any{"receipt_hash": h, "bundle": bundle})
}

func (a *awpRoutes) getBundle(w http.ResponseWriter, r *http.Request) {
	b, err := a.gw.ReceiptBundle(r.Context(), chi.URLParam(r, "hash"))
	if err != nil {
		writeAWPError(w, err)
		return
	}
	util.WriteJSON(w, http.StatusOK, b)
}

func (a *awpRoutes) verifyReceipt(w http.ResponseWriter, r *http.Request) {
	raw, ok := a.body(w, r)
	if !ok {
		return
	}
	var req struct {
		ReceiptHash string          `json:"receipt_hash"`
		Bundle      json.RawMessage `json:"bundle"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeAWPError(w, &awp.Error{Code: awp.CodeBadObject, Message: err.Error()})
		return
	}
	summary, err := a.gw.Verify(r.Context(), req.Bundle, req.ReceiptHash)
	var e *awp.Error
	switch {
	case errors.As(err, &e):
		util.WriteJSON(w, http.StatusOK, map[string]any{"valid": false, "code": e.Code, "message": e.Message})
	case err != nil:
		writeAWPError(w, err)
	default:
		util.WriteJSON(w, http.StatusOK, map[string]any{"valid": true, "receipt": summary})
	}
}

func (a *awpRoutes) postRelease(w http.ResponseWriter, r *http.Request) {
	raw, ok := a.body(w, r)
	if !ok {
		return
	}
	var req gateway.ReleaseRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeAWPError(w, &awp.Error{Code: awp.CodeBadObject, Message: err.Error()})
		return
	}
	res, err := a.gw.ReleaseBudget(r.Context(), req)
	if err != nil {
		writeAWPError(w, err)
		return
	}
	util.WriteJSON(w, http.StatusOK, res)
}

func (a *awpRoutes) listAuditEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	after, _ := strconv.ParseInt(q.Get("after"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	events, err := a.gw.AuditEvents(r.Context(), store.EventFilter{
		After: after, Limit: limit, Event: q.Get("event"), ContractHash: q.Get("contract_hash"), PrincipalID: q.Get("principal_id"),
	})
	if err != nil {
		writeAWPError(w, err)
		return
	}
	if events == nil {
		events = []awp.AuditEvent{}
	}
	util.WriteJSON(w, http.StatusOK, map[string]any{"items": events})
}

func (a *awpRoutes) getAuditHead(w http.ResponseWriter, r *http.Request) {
	head, err := a.gw.AuditHead(r.Context())
	if err != nil {
		writeAWPError(w, err)
		return
	}
	util.WriteJSON(w, http.StatusOK, head)
}
