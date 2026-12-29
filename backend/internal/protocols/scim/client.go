package scim

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client is a SCIM 2.0 client for outbound provisioning
type Client struct {
	baseURL    string
	authToken  string
	httpClient *http.Client
}

// NewClient creates a new SCIM client
func NewClient(baseURL, authToken string) *Client {
	return &Client{
		baseURL:   strings.TrimRight(baseURL, "/"),
		authToken: authToken,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// ================== Service Provider Discovery ==================

// GetServiceProviderConfig retrieves the target server's configuration
func (c *Client) GetServiceProviderConfig(ctx context.Context) (*ServiceProviderConfig, error) {
	resp, err := c.doRequest(ctx, "GET", "/ServiceProviderConfig", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var config ServiceProviderConfig
	if err := json.NewDecoder(resp.Body).Decode(&config); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &config, nil
}

// ================== User Operations ==================

// CreateUser creates a new user on the remote server
func (c *Client) CreateUser(ctx context.Context, user *User) (*User, error) {
	resp, err := c.doRequest(ctx, "POST", "/Users", user)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		return nil, c.parseError(resp)
	}

	var created User
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &created, nil
}

// UpdateUser replaces a user (PUT)
func (c *Client) UpdateUser(ctx context.Context, id string, user *User) (*User, error) {
	resp, err := c.doRequest(ctx, "PUT", "/Users/"+url.PathEscape(id), user)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var updated User
	if err := json.NewDecoder(resp.Body).Decode(&updated); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &updated, nil
}

// ================== Helper Methods ==================

func (c *Client) doRequest(ctx context.Context, method, path string, body interface{}) (*http.Response, error) {
	var bodyReader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(data)
	}

	fullURL := c.baseURL + path
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", ContentTypeSCIM)
	req.Header.Set("Accept", ContentTypeSCIM)

	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}

	return c.httpClient.Do(req)
}

func (c *Client) parseError(resp *http.Response) error {
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("HTTP %d: failed to read error response", resp.StatusCode)
	}

	var errResp ErrorResponse
	if err := json.Unmarshal(body, &errResp); err == nil && errResp.Detail != "" {
		return &SCIMError{
			Status:   resp.StatusCode,
			ScimType: errResp.ScimType,
			Detail:   errResp.Detail,
		}
	}

	return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
}

// ================== Sync Operations ==================

// SyncResult contains the result of a sync operation
type SyncResult struct {
	Created  int                   `json:"created"`
	Updated  int                   `json:"updated"`
	Deleted  int                   `json:"deleted"`
	Errors   int                   `json:"errors"`
	Mappings map[string]string     `json:"mappings"` // local ID -> remote ID
	Details  []SyncOperationDetail `json:"details,omitempty"`
}

// SyncOperationDetail contains details about a sync operation
type SyncOperationDetail struct {
	LocalID   string `json:"localId"`
	RemoteID  string `json:"remoteId,omitempty"`
	Operation string `json:"operation"` // create, update, delete
	Status    string `json:"status"`    // success, error
	Error     string `json:"error,omitempty"`
}

// SyncUsers synchronizes local users to the remote server
func (c *Client) SyncUsers(ctx context.Context, localUsers []*User, existingMappings map[string]string) (*SyncResult, error) {
	result := &SyncResult{
		Mappings: make(map[string]string),
		Details:  make([]SyncOperationDetail, 0),
	}

	// Copy existing mappings
	for k, v := range existingMappings {
		result.Mappings[k] = v
	}

	for _, user := range localUsers {
		detail := SyncOperationDetail{
			LocalID: user.ID,
		}

		outboundUser := outboundUserCopy(user)

		// Check if user already synced
		if remoteID, exists := existingMappings[user.ID]; exists {
			// Update existing user
			detail.Operation = "update"
			detail.RemoteID = remoteID

			updated, err := c.UpdateUser(ctx, remoteID, outboundUser)
			if err != nil {
				detail.Status = "error"
				detail.Error = err.Error()
				result.Errors++
			} else {
				detail.Status = "success"
				if updated.ID != "" {
					detail.RemoteID = updated.ID
				}
				result.Mappings[user.ID] = detail.RemoteID
				result.Updated++
			}
		} else {
			// Create new user
			detail.Operation = "create"

			created, err := c.CreateUser(ctx, outboundUser)
			if err != nil {
				detail.Status = "error"
				detail.Error = err.Error()
				result.Errors++
			} else if created.ID == "" {
				detail.Status = "error"
				detail.Error = "target returned a created user without the required id attribute"
				result.Errors++
			} else {
				detail.Status = "success"
				detail.RemoteID = created.ID
				result.Mappings[user.ID] = created.ID
				result.Created++
			}
		}

		result.Details = append(result.Details, detail)
	}

	return result, nil
}

// outboundUserCopy removes source-server managed attributes before a resource
// is sent to another SCIM service. RFC 7643 marks id and meta as server-assigned
// and groups as readOnly; forwarding them would teach an invalid provisioning
// pattern and is rejected by strict SCIM implementations.
func outboundUserCopy(source *User) *User {
	copy := *source
	copy.ID = ""
	copy.Meta = nil
	copy.Groups = nil
	copy.Password = ""
	if copy.ExternalID == "" {
		copy.ExternalID = source.ID
	}
	return &copy
}
