package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"

	"github.com/udibo/oauth2/go"
)

type fixture struct {
	Endpoint     string
	AccessToken  string
	Subject      string
	Organization struct{ ID string }
	Post         Post
	Permissions  []string
	Cases        []scenario
}

type scenario struct {
	Status   int
	Results  map[string]bool
	Expected []string
}

func loadFixture() (fixture, error) {
	var f fixture
	data, err := os.ReadFile("cases.json")
	if errors.Is(err, os.ErrNotExist) {
		data, err = os.ReadFile("../cases.json")
	}
	if err != nil {
		return f, err
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return f, err
	}
	if len(f.Cases) == 0 {
		return f, errors.New("cases.json has no scenarios")
	}
	return f, nil
}

type fixtureTransport struct {
	fixture
	scenario
	calls int
}

func (t *fixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	defer r.Body.Close()
	t.calls++
	var request struct {
		Permissions []string
		Resource    oauth2.CheckResource
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	resource := oauth2.CheckResource{Type: "organization", ID: t.Organization.ID}
	if r.Method != http.MethodPost || r.URL.String() != t.Endpoint ||
		r.Header.Get("Authorization") != "Bearer "+t.AccessToken ||
		r.Header.Get("Content-Type") != "application/json" ||
		decoder.Decode(&request) != nil || request.Resource != resource ||
		!slices.Equal(request.Permissions, t.Permissions) {
		return &http.Response{StatusCode: http.StatusBadRequest, Body: http.NoBody}, nil
	}
	if t.Status != http.StatusOK {
		return &http.Response{StatusCode: t.Status, Body: http.NoBody}, nil
	}
	body, err := json.Marshal(map[string]any{
		"subject": t.Subject, "resource": resource, "results": t.Results,
	})
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: t.Status,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}, nil
}
