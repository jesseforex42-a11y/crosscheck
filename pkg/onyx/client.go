package onyx

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const DefaultRPC = "https://rpc.onyx.testnets.gno.land:443"

// Client talks to a live Gno.land Tendermint2 JSON-RPC endpoint (e.g. Onyx Testnet onyx-1).
type Client struct {
	RPCURL     string
	HTTPClient *http.Client
}

// NewClient constructs an Onyx RPC client.
func NewClient(rpcURL string) *Client {
	if strings.TrimSpace(rpcURL) == "" {
		rpcURL = DefaultRPC
	}
	return &Client{
		RPCURL: strings.TrimRight(rpcURL, "/"),
		HTTPClient: &http.Client{
			Timeout: 12 * time.Second,
		},
	}
}

// NetworkStatus summarizes live chain metadata from /status.
type NetworkStatus struct {
	Network           string `json:"network"`
	Moniker           string `json:"moniker"`
	LatestBlockHeight string `json:"latest_block_height"`
	LatestBlockTime   string `json:"latest_block_time"`
}

// Status queries /status on the configured Gno RPC endpoint.
func (c *Client) Status() (*NetworkStatus, error) {
	resp, err := c.HTTPClient.Get(c.RPCURL + "/status")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Result struct {
			NodeInfo struct {
				Network string `json:"network"`
				Moniker string `json:"moniker"`
			} `json:"node_info"`
			SyncInfo struct {
				LatestBlockHeight string `json:"latest_block_height"`
				LatestBlockTime   string `json:"latest_block_time"`
			} `json:"sync_info"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}
	return &NetworkStatus{
		Network:           parsed.Result.NodeInfo.Network,
		Moniker:           parsed.Result.NodeInfo.Moniker,
		LatestBlockHeight: parsed.Result.SyncInfo.LatestBlockHeight,
		LatestBlockTime:   parsed.Result.SyncInfo.LatestBlockTime,
	}, nil
}

// ABCIQuery executes a Gno TM2 /abci_query with base64-encoded data and decodes ResponseBase.Data.
func (c *Client) ABCIQuery(path, data string) (string, error) {
	b64 := base64.StdEncoding.EncodeToString([]byte(data))
	qURL := fmt.Sprintf("%s/abci_query?path=%s&data=%s",
		c.RPCURL,
		url.QueryEscape(fmt.Sprintf("%q", path)),
		url.QueryEscape(fmt.Sprintf("%q", b64)),
	)
	resp, err := c.HTTPClient.Get(qURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	return DecodeABCIResponse(body)
}

// DecodeABCIResponse parses Tendermint2 /abci_query JSON and returns the decoded UTF-8 payload.
func DecodeABCIResponse(raw []byte) (string, error) {
	var parsed struct {
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Data    string `json:"data"`
		} `json:"error"`
		Result struct {
			Response struct {
				ResponseBase struct {
					Error any    `json:"Error"`
					Data  string `json:"Data"`
					Log   string `json:"Log"`
				} `json:"ResponseBase"`
			} `json:"response"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", err
	}
	if parsed.Error != nil {
		return "", fmt.Errorf("rpc error %d: %s (%s)", parsed.Error.Code, parsed.Error.Message, parsed.Error.Data)
	}
	rb := parsed.Result.Response.ResponseBase
	if rb.Error != nil {
		return "", fmt.Errorf("abci error: %s", rb.Log)
	}
	if rb.Data == "" {
		return "", nil
	}
	decoded, err := base64.StdEncoding.DecodeString(rb.Data)
	if err != nil {
		return "", fmt.Errorf("base64 decode response: %w", err)
	}
	return string(decoded), nil
}

// QRender invokes vm/qrender for a realm path and optional render query path.
func (c *Client) QRender(pkgPath, renderPath string) (string, error) {
	return c.ABCIQuery("vm/qrender", pkgPath+":"+renderPath)
}

// QPaths lists deployed realm/package paths matching a prefix (e.g. "gno.land/r/").
func (c *Client) QPaths(prefix string) ([]string, error) {
	out, err := c.ABCIQuery("vm/qpaths", prefix)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			paths = append(paths, line)
		}
	}
	return paths, nil
}
