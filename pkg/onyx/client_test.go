package onyx

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDecodeABCIResponse(t *testing.T) {
	payload := "# CrossCheck Registry\nStatus: VERIFIED"
	b64 := base64.StdEncoding.EncodeToString([]byte(payload))
	raw := []byte(`{"jsonrpc":"2.0","result":{"response":{"ResponseBase":{"Error":null,"Data":"` + b64 + `","Log":""}}}}`)

	got, err := DecodeABCIResponse(raw)
	if err != nil {
		t.Fatalf("DecodeABCIResponse failed: %v", err)
	}
	if got != payload {
		t.Fatalf("expected %q, got %q", payload, got)
	}
}

func TestClientQRenderAgainstMockRPC(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/abci_query" {
			dataB64 := base64.StdEncoding.EncodeToString([]byte("# Live Realm Output"))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"result": map[string]any{
					"response": map[string]any{
						"ResponseBase": map[string]any{
							"Error": nil,
							"Data":  dataB64,
							"Log":   "",
						},
					},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	c := NewClient(srv.URL)
	out, err := c.QRender("gno.land/r/sys/users", "")
	if err != nil {
		t.Fatalf("QRender failed: %v", err)
	}
	if !strings.Contains(out, "Live Realm Output") {
		t.Fatalf("unexpected qrender output: %q", out)
	}
}
