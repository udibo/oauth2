package tenant

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"strings"

	"github.com/udibo/oauth2/go/internal/jsonobject"
)

// LinkedAccount is an external account linked to a fake tenant user.
type LinkedAccount struct {
	ID, Provider, DisplayName string
	Email                     *string
}
type accountLink struct {
	userID string
	view   linkedView
}
type linkedView struct {
	ID          string  `json:"id"`
	Provider    string  `json:"provider"`
	DisplayName string  `json:"displayName"`
	Email       *string `json:"email"`
	CreatedAt   string  `json:"createdAt"`
}

// LinkAccount seeds an external identity owned by one person.
func (t *Tenant) LinkAccount(userID string, account LinkedAccount) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.users[userID].ID == "" || account.Provider == "" {
		return "", errors.New("unknown user or missing linked identity provider")
	}
	if account.ID == "" {
		account.ID = newID()
	}
	if _, exists := t.links[account.ID]; exists {
		return "", errors.New("duplicate linked identity")
	}
	if account.DisplayName == "" {
		account.DisplayName = account.Provider
	}
	if account.Email != nil {
		account.Email = new(*account.Email)
	}
	t.links[account.ID] = accountLink{userID, linkedView{account.ID, account.Provider, account.DisplayName, account.Email, iso(t.services.Clock())}}
	t.linkOrder = append(t.linkOrder, account.ID)
	return account.ID, nil
}

func metadata(raw []byte) (map[string]json.RawMessage, error) {
	m, err := jsonobject.Decode(raw)
	if err != nil {
		return nil, errors.New("metadata must be a JSON object")
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&value) != nil {
		return nil, errors.New("invalid metadata")
	}
	var valid func(any, int) bool
	valid = func(v any, depth int) bool {
		switch x := v.(type) {
		case map[string]any:
			if depth > 8 {
				return false
			}
			for k, e := range x {
				if strings.ContainsRune(k, 0) || !valid(e, depth+1) {
					return false
				}
			}
		case []any:
			if depth > 8 {
				return false
			}
			for _, e := range x {
				if !valid(e, depth+1) {
					return false
				}
			}
		case string:
			return !strings.ContainsRune(x, 0)
		}
		return true
	}
	if !valid(value, 1) {
		return nil, errors.New("metadata exceeds eight levels or contains a NUL character")
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return nil, err
	}
	if out.Len()-1 > 16*1024 {
		return nil, errors.New("metadata must be at most 16384 bytes")
	}
	return m, nil
}
func metadataSnapshot(m map[string]json.RawMessage) (map[string]json.RawMessage, error) {
	if m == nil {
		return map[string]json.RawMessage{}, nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return metadata(raw)
}
func bodyObject(w http.ResponseWriter, r *http.Request) (map[string]json.RawMessage, error) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
	if err != nil {
		return nil, err
	}
	return jsonobject.Decode(raw)
}
func badField(w http.ResponseWriter, field string, err error) {
	fieldProblem(w, field, err.Error())
}
func fieldProblem(w http.ResponseWriter, field, message string) {
	problem(w, 400, message, map[string]any{"fieldErrors": map[string]string{field: message}})
}

func (t *Tenant) account(w http.ResponseWriter, r *http.Request, user string) {
	const base = "/api/account"
	const linked = base + "/linked-accounts"
	path := r.URL.EscapedPath()
	switch {
	case path == base && r.Method == "GET":
		t.mu.RLock()
		m := t.userMetadata[user]
		t.mu.RUnlock()
		jsonReply(w, 200, map[string]any{"userMetadata": m})
	case path == base && r.Method == "PATCH":
		fields, err := bodyObject(w, r)
		if err != nil || len(fields) != 1 || fields["userMetadata"] == nil {
			problem(w, 400, "Only userMetadata may be written here", nil)
			return
		}
		incoming, err := metadata(fields["userMetadata"])
		if err != nil {
			badField(w, "userMetadata", err)
			return
		}
		t.mu.Lock()
		merged := maps.Clone(t.userMetadata[user])
		for k, v := range incoming {
			if string(v) == "null" {
				delete(merged, k)
			} else {
				merged[k] = v
			}
		}
		m, err := metadataSnapshot(merged)
		if err == nil {
			t.userMetadata[user] = m
		}
		t.mu.Unlock()
		if err != nil {
			badField(w, "userMetadata", err)
			return
		}
		jsonReply(w, 200, map[string]any{"userMetadata": m})
	case path == linked && r.Method == "GET":
		t.mu.RLock()
		rows := []linkedView{}
		for _, id := range t.linkOrder {
			if entry, ok := t.links[id]; ok && entry.userID == user {
				rows = append(rows, entry.view)
			}
		}
		password := t.users[user].HasPassword
		t.mu.RUnlock()
		jsonReply(w, 200, map[string]any{"identities": rows, "hasPassword": password == nil || *password, "connectable": []any{}})
	case strings.HasPrefix(path, linked+"/") && r.Method == "DELETE":
		if !emptyBody(r) {
			problem(w, 400, "Only an empty request body is accepted", nil)
			return
		}
		id := strings.TrimPrefix(path, linked+"/")
		t.mu.Lock()
		if entry, ok := t.links[id]; !ok || entry.userID != user {
			t.mu.Unlock()
			problem(w, 404, "Connected account not found.", nil)
			return
		}
		password := t.users[user].HasPassword
		if password != nil && !*password {
			another := false
			for k, e := range t.links {
				if k != id && e.userID == user {
					another = true
					break
				}
			}
			if !another {
				t.mu.Unlock()
				problem(w, 409, "This is your only way to sign in.", map[string]any{"reason": "last_method"})
				return
			}
		}
		delete(t.links, id)
		for i, k := range t.linkOrder {
			if k == id {
				t.linkOrder = append(t.linkOrder[:i], t.linkOrder[i+1:]...)
				break
			}
		}
		t.mu.Unlock()
		w.WriteHeader(204)
	default:
		http.NotFound(w, r)
	}
}
