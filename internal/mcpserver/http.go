package mcpserver

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const httpSessionTimeout = 30 * time.Minute

// HTTPHandler serves stateful Streamable MCP only at /mcp. Every MCP method
// requires either the raw token or its Bearer Authorization form.
func HTTPHandler(server *mcp.Server, token string) http.Handler {
	expected := sha256.Sum256([]byte(token))
	streamable := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{
			SessionTimeout:        httpSessionTimeout,
			CrossOriginProtection: http.NewCrossOriginProtection(),
		},
	)

	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/mcp" {
			http.NotFound(response, request)
			return
		}

		credential := request.Header.Get("Authorization")
		if strings.HasPrefix(credential, "Bearer ") {
			credential = strings.TrimPrefix(credential, "Bearer ")
		}
		actual := sha256.Sum256([]byte(credential))
		matches := subtle.ConstantTimeCompare(actual[:], expected[:])
		if credential == "" || matches != 1 {
			response.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(response, "Unauthorized", http.StatusUnauthorized)
			return
		}
		streamable.ServeHTTP(response, request)
	})
}
