package security

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/stretchr/testify/assert"

	"github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v4/jwk"
)

func TestCreateTokenAndKeys(t *testing.T) {

	algs := []jwt.SigningMethod{
		jwt.SigningMethodRS256, jwt.SigningMethodRS384, jwt.SigningMethodRS512,
		jwt.SigningMethodPS256, jwt.SigningMethodPS384, jwt.SigningMethodPS512,
		jwt.SigningMethodES256, jwt.SigningMethodES384, jwt.SigningMethodES512,
		jwt.SigningMethodEdDSA,
	}

	for _, alg := range algs {
		t.Run(alg.Alg(), func(t *testing.T) {

			clientID := "myClient"
			tc := &TokenCfg{
				Alg:           alg,
				IssuerUrl:     "http://metal-stack.io",
				Audience:      jwt.ClaimStrings{"aud1", "aud2", clientID},
				ExpiresAt:     time.Now().Add(5 * time.Minute),
				IssuedAt:      time.Now(),
				Id:            "#123abc",
				Subject:       "theSubject",
				Name:          "theName",
				PreferredName: "thePreferredName",
				Email:         "me@metal-stack.io",
				Roles:         []string{"role1", "r-o-l-e-2", "r$o$l$e-3"},
			}

			srv, token, err := GenerateTokenAndKeyServer(tc, func(cfg *TokenCfg) (string, jwk.Key, jwk.Key) {
				return MustCreateTokenAndKeys(tc)
			})
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()

			ic := &IssuerConfig{
				Annotations: map[string]string{},
				Tenant:      "Tn",
				Issuer:      srv.URL,
				ClientID:    clientID,
			}

			oidc, err := NewGenericOIDC(ic, AllowedSignAlgs([]string{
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
			}))
			if err != nil {
				t.Fatal(err)
			}

			rq := &http.Request{
				Header: createHeader(AuthzHeaderKey, "Bearer "+token),
			}

			u, err := oidc.User(rq)
			if err != nil {
				t.Fatal(err)
			}

			assert.Equal(t, "Tn", u.Tenant)
			assert.Equal(t, u.Name, tc.PreferredName)
			assert.Equal(t, u.EMail, tc.Email)

			var rr []ResourceAccess
			for _, r := range tc.Roles {
				rr = append(rr, ResourceAccess(r))
			}
			diff := cmp.Diff(u.Groups, rr)
			if diff != "" {
				t.Error(diff)
			}

		})
	}
}
