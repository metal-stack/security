package security

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

var signatureAlgorithms = []string{
	jwt.SigningMethodRS256.Alg(),
	jwt.SigningMethodRS384.Alg(),
	jwt.SigningMethodRS512.Alg(),
	jwt.SigningMethodES256.Alg(),
	jwt.SigningMethodES384.Alg(),
	jwt.SigningMethodES512.Alg(),
	jwt.SigningMethodPS256.Alg(),
	jwt.SigningMethodPS384.Alg(),
	jwt.SigningMethodPS512.Alg(),
	jwt.SigningMethodEdDSA.Alg(),
}

// ParseTokenClaimsUnvalidated returns the UNVALIDATED claims from the bearer token in the authentication header.
func ParseTokenClaimsUnvalidated(req *http.Request) (*jwt.RegisteredClaims, error) {
	tokenString, err := ExtractBearer(req)
	if err != nil {
		return nil, err
	}

	// parse token unvalidated, extract claims that should always be present
	parsedClaims := &jwt.RegisteredClaims{}
	parser := jwt.NewParser()
	token, _, err := parser.ParseUnverified(tokenString, parsedClaims)
	if err != nil {
		return nil, fmt.Errorf("error parsing token: %w", err)
	}

	// ParseUnverified does not check the signing method, do it here
	if !slices.Contains(signatureAlgorithms, token.Method.Alg()) {
		return nil, fmt.Errorf("error parsing token: unsupported signing method %q", token.Method.Alg())
	}

	return parsedClaims, nil
}

// ExtractBearer extracts the Bearer Token from the request header
func ExtractBearer(rq *http.Request) (string, error) {
	auth := rq.Header.Get(AuthzHeaderKey)
	if auth == "" {
		return "", errNoAuthFound
	}
	if len(auth) > 6 && strings.ToUpper(auth[0:7]) == "BEARER " {
		return auth[7:], nil
	}

	return "", errNoAuthFound
}
