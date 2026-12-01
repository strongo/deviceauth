package deviceauth

import (
	"bytes"
	"context"
	jsonv1 "encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func TestCredentialJSONLegacyCompatibility(t *testing.T) {
	for name, value := range map[string]Credential{
		"minimal":           {AccessToken: "token"},
		"empty scopes":      {AccessToken: "token", Scopes: []string{}},
		"full special text": {AccessToken: "<>&\u2028\u2029\xff", TokenType: "Bearer", RefreshToken: "refresh", Expiry: time.Unix(1234, 125).UTC(), Issuer: "https://issuer.example", ClientID: "client", AccountName: "雪", Scopes: []string{"a", "b"}},
		"invalid expiry retains existing ignored marshal error": {AccessToken: "token", Expiry: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)},
	} {
		t.Run(name, func(t *testing.T) {
			legacy, _ := jsonv1.MarshalIndent(value, "", "  ")
			want := append(legacy, '\n')
			got, err := encodeCredential(value)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("credential bytes changed: got %q/%v, want %q", got, err, want)
			}
		})
	}
	for name, text := range map[string]string{
		"case duplicate null": `{"ACCESS_TOKEN":"first","access_token":"last","access_token":null,"scopes":["a",null]}`,
		"UTF8":                "{\"access_token\":\"\xff\"}", "null": `null`, "empty": "", "truncated": `{"access_token":`,
		"trailing":     `{"access_token":"token"} {}`,
		"invalid type": `{"access_token":1}`, "invalid expiry": `{"access_token":"token","expiry":"bad"}`,
	} {
		t.Run("decode/"+name, func(t *testing.T) {
			var want Credential
			wantErr := jsonv1.Unmarshal([]byte(text), &want)
			if wantErr != nil {
				want = Credential{}
				wantErr = fmt.Errorf("decode credential: %w", wantErr)
			} else if want.AccessToken == "" {
				want = Credential{}
				wantErr = errors.New("decode credential: access token is missing")
			}
			got, err := decodeCredential([]byte(text))
			assertJSONError(t, err, wantErr)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("credential decode changed: got %#v, want %#v", got, want)
			}
		})
	}
}

func TestUserInfoJSONLegacyCompatibility(t *testing.T) {
	for name, tt := range map[string]struct {
		body            string
		want            Identity
		validationError string
	}{
		"first value":          {body: `{"sub":"subject","aud":"client"} {broken`, want: Identity{Subject: "subject", Audience: []string{"client"}}},
		"case duplicates null": {body: `{"SUB":"first","sub":"subject","sub":null,"AUD":["client",null,"other"],"scope":["a","a","b"]}`, want: Identity{Subject: "subject", Audience: []string{"client", "other"}, Scopes: []string{"a", "b"}}},
		"invalid UTF8":         {body: "{\"sub\":\"subject\",\"aud\":\"client\",\"name\":\"<>&\u2028\u2029\xff\"}", want: Identity{Subject: "subject", Name: "<>&\u2028\u2029\ufffd", Audience: []string{"client"}}},
		"empty":                {body: ""}, "partial key": {body: `{"su`}, "partial value": {body: `{"sub":`},
		"after comma": {body: `{"sub":"subject",`}, "trailing comma": {body: `{"sub":"subject",}`}, "type": {body: `{"sub":1}`},
		"limit truncation":   {body: "{" + strings.Repeat(" ", 1<<20)},
		"valid before limit": {body: `{"sub":"subject","aud":"client"}` + strings.Repeat(" ", 1<<20) + `broken`, want: Identity{Subject: "subject", Audience: []string{"client"}}},
		"missing subject":    {body: `{"aud":"client"}`, validationError: "deviceauth: userinfo subject is required"},
		"null audience":      {body: `{"sub":"subject","aud":null}`, validationError: "deviceauth: userinfo aud is required"},
		"numeric audience":   {body: `{"sub":"subject","aud":1}`, validationError: "deviceauth: userinfo aud must be a string or string array"},
		"bad scope":          {body: `{"sub":"subject","aud":"client","scope":[1]}`, validationError: "deviceauth: userinfo scope must be a string or string array"},
	} {
		t.Run(name, func(t *testing.T) {
			var legacy struct {
				Subject  string            `json:"sub"`
				Name     string            `json:"name"`
				Email    string            `json:"email"`
				Audience jsonv1.RawMessage `json:"aud"`
				Scope    jsonv1.RawMessage `json:"scope"`
			}
			decodeErr := jsonv1.NewDecoder(io.LimitReader(strings.NewReader(tt.body), 1<<20)).Decode(&legacy)
			var wantErr error
			if decodeErr != nil {
				wantErr = fmt.Errorf("decode userinfo: %w", decodeErr)
			} else if tt.validationError != "" {
				wantErr = errors.New(tt.validationError)
			}
			client := newTestClient(t, "https://fixture.example", "client")
			ctx := context.WithValue(context.Background(), oauth2.HTTPClient, &http.Client{Transport: roundTripperFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tt.body)), Header: make(http.Header)}, nil
			})})
			got, err := client.UserInfo(ctx, &oauth2.Token{AccessToken: "offline-token"})
			assertJSONError(t, err, wantErr)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("userinfo changed: got %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestResponseErrorJSONLegacyCompatibility(t *testing.T) {
	for name, body := range map[string]string{
		"first value": `{"error":"access_denied"} {broken`, "case duplicate null": `{"ERROR":"access_denied","error":null}`,
		"partial semantic error": `{"error":"access_denied","ERROR":1}`, "truncated": `{"error":"access_denied",`,
		"limit": `{"error":"` + strings.Repeat("x", 4096) + `"}`, "empty": "",
	} {
		t.Run(name, func(t *testing.T) {
			var legacy struct {
				Error string `json:"error"`
			}
			_ = jsonv1.NewDecoder(io.LimitReader(strings.NewReader(body), 4096)).Decode(&legacy)
			want := &ResponseError{Operation: "userinfo", StatusCode: 403, OAuthError: safeOAuthErrorCode(legacy.Error)}
			got := responseError("userinfo", &http.Response{StatusCode: 403, Body: io.NopCloser(strings.NewReader(body))})
			assertJSONError(t, got, want)
		})
	}
}

func assertJSONError(t *testing.T, got, want error) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("error changed: got %T %v, want %T %v", got, got, want, want)
	}
}

type jsonErrorReader struct{ err error }

func (r jsonErrorReader) Read([]byte) (int, error) { return 0, r.err }

func TestUserInfoJSONReaderErrorLegacyCompatibility(t *testing.T) {
	var discarded any
	syntaxErr := jsonv1.Unmarshal([]byte("{"), &discarded)
	for name, readErr := range map[string]error{
		"reader error":                       errors.New("offline read failed"),
		"unexpected EOF":                     io.ErrUnexpectedEOF,
		"wrapped EOF":                        fmt.Errorf("reader context: %w", io.ErrUnexpectedEOF),
		"syntax-shaped reader error":         syntaxErr,
		"wrapped syntax-shaped reader error": fmt.Errorf("reader context: %w", syntaxErr),
		"same legacy error text":             errors.New("unexpected end of JSON input"),
	} {
		for _, prefix := range []string{"", `{"sub":`} {
			t.Run(name+prefix, func(t *testing.T) {
				newReader := func() io.Reader { return io.MultiReader(strings.NewReader(prefix), jsonErrorReader{readErr}) }
				var legacy any
				wantErr := jsonv1.NewDecoder(newReader()).Decode(&legacy)
				client := newTestClient(t, "https://fixture.example", "client")
				ctx := context.WithValue(context.Background(), oauth2.HTTPClient, &http.Client{Transport: roundTripperFunc(func(*http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: 200, Body: io.NopCloser(newReader()), Header: make(http.Header)}, nil
				})})
				_, err := client.UserInfo(ctx, &oauth2.Token{AccessToken: "offline-token"})
				assertJSONError(t, err, fmt.Errorf("decode userinfo: %w", wantErr))
			})
		}
	}
}
