package security

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/google/uuid"

	"github.com/gorilla/mux"

	"github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v4/jwk"
)

// TokenCfg contains the data for filling the token
type TokenCfg struct {
	Alg           jwt.SigningMethod
	KeyBitlength  int
	IssuerUrl     string
	Audience      []string
	ExpiresAt     time.Time
	IssuedAt      time.Time
	Id            string
	Subject       string
	Name          string
	PreferredName string
	Email         string
	Roles         []string
}

const (
	//nolint:gosec
	defaultTokenIssuerURL = "https://oidc.metal-stack.io"
	//nolint:gosec
	defaultTokenSubject  = "AItOawmwtWwcT0k51BayewNvutrJUqsvl6qs7A4"
	defaultTokenClientID = "metal-stack"
	defaultTokenName     = "Achim Admin"
	//nolint:gosec
	defaultTokenEMail         = "achim@metal-stack.io"
	defaultTokenPreferredName = "xyz4711"
)

// DefaultTokenCfg creates a TokenCfg filled with default values
func DefaultTokenCfg() *TokenCfg {
	return &TokenCfg{
		Alg:           jwt.SigningMethodRS256,
		KeyBitlength:  0, // use default, i.e. 2048 for RSA
		IssuerUrl:     defaultTokenIssuerURL,
		Audience:      []string{defaultTokenClientID},
		ExpiresAt:     time.Now().Add(5 * time.Minute),
		IssuedAt:      time.Now(),
		Id:            "123",
		Subject:       defaultTokenSubject,
		Name:          defaultTokenName,
		PreferredName: defaultTokenPreferredName,
		Email:         defaultTokenEMail,
		Roles:         []string{"Tn_k8s-all-all-cadm"},
	}
}

// MustCreateTokenAndKeys creates a keyset and token, panics on error
func MustCreateTokenAndKeys(cfg *TokenCfg) (token string, pubKey jwk.Key, privKey jwk.Key) {
	token, pubKey, privKey, err := CreateTokenAndKeys(cfg)
	if err != nil {
		panic(err)
	}
	return token, pubKey, privKey
}

// CreateTokenAndKeys creates a keyset and token
func CreateTokenAndKeys(cfg *TokenCfg) (token string, pubKey jwk.Key, privKey jwk.Key, err error) {
	pubKey, privKey, err = CreateWebkeyPair(cfg.Alg, "sig", cfg.KeyBitlength)
	if err != nil {
		return "", nil, nil, err
	}

	cl := GenericOIDCClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    cfg.IssuerUrl,
			Subject:   cfg.Subject,
			Audience:  cfg.Audience,
			ExpiresAt: jwt.NewNumericDate(cfg.ExpiresAt),
			NotBefore: jwt.NewNumericDate(cfg.IssuedAt),
			IssuedAt:  jwt.NewNumericDate(cfg.IssuedAt),
			ID:        cfg.Id,
		},
		Name:              cfg.Name,
		PreferredUsername: cfg.PreferredName,
		EMail:             cfg.Email,
		Roles:             cfg.Roles,
	}

	token, err = CreateToken(cfg.Alg, privKey, cl)
	if err != nil {
		return "", nil, nil, err
	}

	return token, pubKey, privKey, nil
}

// TokenProvider creates the token with the given TokenCfg
type TokenProvider func(cfg *TokenCfg) (string, jwk.Key, jwk.Key)

type KeyServerConfig struct {
	keyResponseDelay time.Duration
}

type KeyServerOption func(cfg *KeyServerConfig)

func KeyResponseTimeDelay(delay time.Duration) KeyServerOption {
	return func(cfg *KeyServerConfig) {
		cfg.keyResponseDelay = delay
	}
}

// GenerateTokenAndKeyServer starts keyserver, patches tokenCfg (issuer), generates token.
// This method is intended for test purposes, where you need a server that provides
// '.well-known/openid-configuration' and '/keys' endpoints.
func GenerateTokenAndKeyServer(tc *TokenCfg, tokenProvider TokenProvider, opts ...KeyServerOption) (srv *httptest.Server, token string, err error) {

	cfg := &KeyServerConfig{}
	for _, o := range opts {
		o(cfg)
	}

	var issuer string
	var pubKey jwk.Key
	mx := mux.NewRouter()

	// start test-http-server, the local address will be the issuer-url for our token
	srv = httptest.NewServer(mx)

	// closure: used by fake-oidc-key-server below
	issuer = srv.URL
	// patch TokenCfg with local issuer
	tc.IssuerUrl = issuer
	// generate token
	token, pubKey, _ = tokenProvider(tc)

	// enable oidc discovery
	mx.HandleFunc("/.well-known/openid-configuration", func(writer http.ResponseWriter, request *http.Request) {
		p := providerJSON{
			Issuer:     issuer,
			JWKSURL:    issuer + "/keys",
			Algorithms: []string{tc.Alg.Alg()},
		}
		err := json.NewEncoder(writer).Encode(p)
		if err != nil {
			writer.WriteHeader(http.StatusInternalServerError)
		}
	})
	// key-endpoint to obtain public-key for token validation
	mx.HandleFunc("/keys", func(writer http.ResponseWriter, request *http.Request) {
		ks := jwk.NewSet()
		if err := ks.AddKey(pubKey); err != nil {
			writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		if cfg.keyResponseDelay > 0 {
			time.Sleep(cfg.keyResponseDelay)
		}
		err := json.NewEncoder(writer).Encode(ks)
		if err != nil {
			writer.WriteHeader(http.StatusInternalServerError)
		}
	})

	return srv, token, nil
}

// providerJSON is the response struct for the .well-known/openid-configuration endpoint
type providerJSON struct {
	Issuer      string   `json:"issuer"`
	AuthURL     string   `json:"authorization_endpoint"`
	TokenURL    string   `json:"token_endpoint"`
	JWKSURL     string   `json:"jwks_uri"`
	UserInfoURL string   `json:"userinfo_endpoint"`
	Algorithms  []string `json:"id_token_signing_alg_values_supported"`
}

// CreateToken creates a signed jwt token with the given claims.
// The private key is used for signing, its key id is set as "kid" header.
func CreateToken(method jwt.SigningMethod, privKey jwk.Key, cl jwt.Claims) (string, error) {
	rawKey, err := jwk.Export[any](privKey)
	if err != nil {
		return "", fmt.Errorf("unable to export private key: %w", err)
	}

	token := jwt.NewWithClaims(method, cl)
	if kid, ok := privKey.KeyID(); ok {
		token.Header["kid"] = kid
	}

	return token.SignedString(rawKey)
}

// CreateWebkeyPair creates a JSON Web Key pair.
// method is one of the jwt signing methods, e.g. jwt.SigningMethodRS256.
// use is "sig" for signature or "enc" for encryption, see https://tools.ietf.org/html/rfc7517#page-6
// Arbitrary keylenBits are not supported for Elliptic Curve Algs, here the Bits must match the Algorithms.
func CreateWebkeyPair(method jwt.SigningMethod, use string, keylenBits int) (jwk.Key, jwk.Key, error) {
	publicKey, privateKey, err := GenerateSigningKey(method, keylenBits)
	if err != nil {
		return nil, nil, err
	}

	kid := uuid.New().String()

	publicWebKey, err := toWebKey(publicKey, kid, method.Alg(), use)
	if err != nil {
		return nil, nil, err
	}
	privateWebKey, err := toWebKey(privateKey, kid, method.Alg(), use)
	if err != nil {
		return nil, nil, err
	}

	return publicWebKey, privateWebKey, nil
}

func toWebKey(raw any, kid, alg, use string) (jwk.Key, error) {
	key, err := jwk.Import[jwk.Key](raw)
	if err != nil {
		return nil, fmt.Errorf("unable to import key: %w", err)
	}
	for k, v := range map[string]string{
		jwk.KeyIDKey:     kid,
		jwk.AlgorithmKey: alg,
		jwk.KeyUsageKey:  use,
	} {
		if err := key.Set(k, v); err != nil {
			return nil, fmt.Errorf("unable to set %s on key: %w", k, err)
		}
	}
	return key, nil
}

// GenerateSigningKey generates a keypair for the given signing method.
// bits is only relevant for RSA (default and minimum 2048). For elliptic curve
// algorithms the key size is defined by the curve, bits must be 0 or match it.
func GenerateSigningKey(method jwt.SigningMethod, bits int) (crypto.PublicKey, crypto.PrivateKey, error) {
	if method == nil {
		return nil, nil, errors.New("no signing method given")
	}

	var curve elliptic.Curve

	switch method {
	case jwt.SigningMethodRS256, jwt.SigningMethodRS384, jwt.SigningMethodRS512,
		jwt.SigningMethodPS256, jwt.SigningMethodPS384, jwt.SigningMethodPS512:
		if bits == 0 {
			bits = 2048
		}
		if bits < 2048 {
			return nil, nil, errors.New("invalid key size for RSA key, 2048 or more is required")
		}
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			return nil, nil, err
		}
		return key.Public(), key, nil
	case jwt.SigningMethodEdDSA:
		if bits != 0 && bits != 256 {
			return nil, nil, errors.New("invalid elliptic curve key size, this algorithm does not support arbitrary size")
		}
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		return pub, key, nil
	case jwt.SigningMethodES256:
		curve = elliptic.P256()
	case jwt.SigningMethodES384:
		curve = elliptic.P384()
	case jwt.SigningMethodES512:
		curve = elliptic.P521() // The NIST P-521 named curve has an order (n) length of 521 bits, this is not a typo.
	default:
		return nil, nil, fmt.Errorf("unsupported algorithm %s for signing key", method.Alg())
	}

	if bits != 0 && bits != curve.Params().BitSize {
		return nil, nil, errors.New("invalid elliptic curve key size, this algorithm does not support arbitrary size")
	}
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return key.Public(), key, nil
}
