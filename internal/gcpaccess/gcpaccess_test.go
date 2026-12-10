package gcpaccess

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
)

// fakeIAM answers testIamPermissions for one project, granting what it holds and refusing every
// other project the way Google does, with permission denied.
func fakeIAM(t *testing.T, project string, holds ...string) (*httptest.Server, *[][]string) {
	t.Helper()
	var asked [][]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/projects/"+project+":testIamPermissions" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `{"error":{"code":403,"message":"The caller does not have permission"}}`)
			return
		}
		var body struct {
			Permissions []string `json:"permissions"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("request body: %v", err)
		}
		asked = append(asked, body.Permissions)
		var granted []string
		for _, p := range body.Permissions {
			if slices.Contains(holds, p) {
				granted = append(granted, p)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string][]string{"permissions": granted})
	}))
	t.Cleanup(srv.Close)
	return srv, &asked
}

func TestGrantedReturnsWhatTheCredentialsHoldInTheOrderAsked(t *testing.T) {
	srv, _ := fakeIAM(t, "shop-prod-4821", "compute.instances.list", "storage.buckets.list")
	got, err := NewWith(srv.Client(), srv.URL).Granted(context.Background(), "shop-prod-4821",
		[]string{"storage.buckets.list", "cloudsql.instances.list", "compute.instances.list", "storage.buckets.list"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"storage.buckets.list", "compute.instances.list"}; !slices.Equal(got, want) {
		t.Errorf("granted = %v, want %v", got, want)
	}
}

// Google takes at most a hundred permissions a call, so a longer list is asked in parts and
// answered as one.
func TestGrantedAsksInBatches(t *testing.T) {
	var perms []string
	for i := range batch + 5 {
		perms = append(perms, fmt.Sprintf("svc.thing%03d.list", i))
	}
	srv, asked := fakeIAM(t, "p", perms[0], perms[batch+4])
	got, err := NewWith(srv.Client(), srv.URL).Granted(context.Background(), "p", perms)
	if err != nil {
		t.Fatal(err)
	}
	if len(*asked) != 2 || len((*asked)[0]) != batch || len((*asked)[1]) != 5 {
		t.Errorf("asked in %d calls of %v", len(*asked), lens(*asked))
	}
	if len(got) != 2 {
		t.Errorf("granted = %v", got)
	}
}

func lens(calls [][]string) []int {
	var out []int
	for _, c := range calls {
		out = append(out, len(c))
	}
	return out
}

// A project the credentials cannot see and one that does not exist get one answer from Google, and
// the error names both.
func TestAProjectTheCredentialsCannotReadIsAnError(t *testing.T) {
	srv, _ := fakeIAM(t, "shop-prod-4821")
	_, err := NewWith(srv.Client(), srv.URL).Granted(context.Background(), "shop-data-1177", []string{"a.b.c"})
	if err == nil || !strings.Contains(err.Error(), "project shop-data-1177 does not exist, or the credentials cannot read it") {
		t.Errorf("error = %v", err)
	}
}

func TestAnUnexpectedAnswerCarriesGooglesMessage(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
		want   string
	}{
		"an invalid permission":   {http.StatusBadRequest, `{"error":{"message":"Permission x.y.z is not valid"}}`, "400 Bad Request: Permission x.y.z is not valid"},
		"a body that is not JSON": {http.StatusInternalServerError, "upstream down", "500 Internal Server Error: upstream down"},
		"an unreadable success":   {http.StatusOK, "not json", "unreadable answer"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = fmt.Fprint(w, tc.body)
			}))
			defer srv.Close()
			_, err := NewWith(srv.Client(), srv.URL).Granted(context.Background(), "p", []string{"a.b.c"})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestAnUnreachableEndpointIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	if _, err := NewWith(http.DefaultClient, srv.URL).Granted(context.Background(), "p", []string{"a.b.c"}); err == nil {
		t.Error("a closed endpoint answered")
	}
}

// With no credentials anywhere, the error says where Draugr looked and how to provide some.
func TestNoCredentialsSaysHowToProvideThem(t *testing.T) {
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", t.TempDir()+"/missing.json")
	_, err := New(context.Background())
	if !errors.Is(err, ErrNoCredentials) {
		t.Errorf("error = %v, want ErrNoCredentials", err)
	}
}

func TestNewFindsCredentialsFromTheEnvironment(t *testing.T) {
	path := t.TempDir() + "/adc.json"
	key := `{"type":"authorized_user","client_id":"id","client_secret":"secret","refresh_token":"token"}`
	if err := writeFile(path, key); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", path)
	if _, err := New(context.Background()); err != nil {
		t.Errorf("New: %v", err)
	}
}

func writeFile(path, body string) error {
	return os.WriteFile(path, []byte(body), 0o600)
}

// userKey is a sign-in of the kind `gcloud auth application-default login` writes.
const userKey = `{"type":"authorized_user","client_id":"id","client_secret":"secret","refresh_token":"token"}`

// signIns gives the test a home whose ~/.config/gcloud holds a sign-in, and a separate gcloud folder,
// returned, that holds one when withSDKFile is set: two accounts on one machine.
func signIns(t *testing.T, withSDKFile bool) (home, sdk string) {
	t.Helper()
	home, sdk = t.TempDir(), t.TempDir()
	if err := os.MkdirAll(home+"/.config/gcloud", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(home+"/.config/gcloud/"+adcFile, userKey); err != nil {
		t.Fatal(err)
	}
	if withSDKFile {
		if err := writeFile(sdk+"/"+adcFile, userKey); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	t.Setenv("CLOUDSDK_CONFIG", "")
	return home, sdk
}

func never() bool  { return false }
func always() bool { return true }

// The sign-in Prowler uses is the one in CLOUDSDK_CONFIG where that is set, so the permission check
// reads that one and not ~/.config/gcloud, and says which it read.
func TestCredentialsAreFoundWhereProwlerFindsThem(t *testing.T) {
	home, sdk := signIns(t, true)
	if _, source, err := find(context.Background(), never); err != nil || source != home+"/.config/gcloud/"+adcFile {
		t.Errorf("no variable: %q, %v", source, err)
	}
	t.Setenv("CLOUDSDK_CONFIG", sdk)
	if _, source, err := find(context.Background(), never); err != nil || source != sdk+"/"+adcFile {
		t.Errorf("CLOUDSDK_CONFIG: %q, %v", source, err)
	}
	key := t.TempDir() + "/key.json"
	if err := writeFile(key, userKey); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", key)
	if _, source, err := find(context.Background(), never); err != nil || source != key {
		t.Errorf("GOOGLE_APPLICATION_CREDENTIALS beside CLOUDSDK_CONFIG: %q, %v", source, err)
	}
}

// A CLOUDSDK_CONFIG folder with no sign-in leaves Prowler the metadata server or nothing, never
// ~/.config/gcloud, and the check does the same.
func TestAnEmptyCloudSDKFolderNeverFallsBackToTheHomeFolder(t *testing.T) {
	_, sdk := signIns(t, false)
	t.Setenv("CLOUDSDK_CONFIG", sdk)
	_, _, err := find(context.Background(), never)
	if !errors.Is(err, ErrNoCredentials) || !strings.Contains(err.Error(), "CLOUDSDK_CONFIG names "+sdk) {
		t.Errorf("off Google Cloud = %v", err)
	}
	creds, source, err := find(context.Background(), always)
	if err != nil || source != metadataServer || creds.TokenSource == nil {
		t.Errorf("on Google Cloud = %q, %v", source, err)
	}
}

func TestAnUnreadableCloudSDKSignInIsAnError(t *testing.T) {
	for name, body := range map[string]string{"not JSON": "{", "an unknown type": `{"type":"nothing"}`} {
		t.Run(name, func(t *testing.T) {
			_, sdk := signIns(t, false)
			if err := writeFile(sdk+"/"+adcFile, body); err != nil {
				t.Fatal(err)
			}
			t.Setenv("CLOUDSDK_CONFIG", sdk)
			if _, _, err := find(context.Background(), never); err == nil || !strings.Contains(err.Error(), sdk+"/"+adcFile) {
				t.Errorf("error = %v, want one naming the file", err)
			}
		})
	}
	_, sdk := signIns(t, false)
	if err := os.Mkdir(sdk+"/"+adcFile, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLOUDSDK_CONFIG", sdk)
	if _, _, err := find(context.Background(), never); err == nil || errors.Is(err, ErrNoCredentials) {
		t.Errorf("a folder in the file's place = %v", err)
	}
}

// A message names the credentials it checked, since a machine can hold more than one sign-in.
func TestATesterNamesItsCredentials(t *testing.T) {
	for source, want := range map[string]string{
		"":             "the credentials",
		metadataServer: "the credentials from the metadata server",
		"/x/adc.json":  "the credentials in /x/adc.json",
	} {
		if got := (&Tester{source: source}).Credentials(); got != want {
			t.Errorf("%q: %q, want %q", source, got, want)
		}
	}
	_, sdk := signIns(t, true)
	t.Setenv("CLOUDSDK_CONFIG", sdk)
	tester, err := New(context.Background())
	if err != nil || tester.Credentials() != "the credentials in "+sdk+"/"+adcFile {
		t.Errorf("New = %v, %v", tester, err)
	}
	srv, _ := fakeIAM(t, "shop-prod-4821")
	tester.client, tester.endpoint = srv.Client(), srv.URL
	if _, err := tester.Granted(context.Background(), "shop-data-1177", []string{"a.b.c"}); err == nil ||
		!strings.Contains(err.Error(), "or the credentials in "+sdk+"/"+adcFile+" cannot read it") {
		t.Errorf("refused = %v", err)
	}
}
