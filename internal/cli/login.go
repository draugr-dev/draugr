package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/draugr-dev/draugr/internal/login"
	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/internal/version"
	"github.com/draugr-dev/draugr/pkg/tui"
)

// hostedServer is the server Draugr runs, which login and logout use where nothing names another.
// Every installed copy keeps this address, so it changes only to one the old one still answers for.
// Nothing else falls back to it: a scan and doctor use a login only for a server the descriptor or
// the machine names, so a login held here is never sent for a descriptor that does not.
const hostedServer = "https://app.draugr.dev"

// loginClient builds the device-flow client for a server, swapped in tests to skip the waits.
var loginClient = func(server string) (login.Client, error) {
	host, err := os.Hostname()
	if err != nil {
		host = ""
	}
	return login.NewClient(server, login.Device{Name: host, Version: version.Version})
}

// serverDefaults says which server login and logout use when none is given.
const serverDefaults = "With no server given, the server is $DRAUGR_API_URL if set, else publish.apiUrl in this machine's\n" +
	"configuration, else " + hostedServer + "."

func newLoginCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "login [server]",
		Short: "Sign in to a Draugr server for the organization-policy check",
		Long: "Sign in to a Draugr server. It prints a code and an address: open the address on any machine,\n" +
			"enter the code and approve.\n\n" +
			"The token is check-only and lasts until the server's expiry. It is kept in the OS keychain,\n" +
			"never in a file, and used by `draugr doctor --policy` and the scan's policy check when\n" +
			"$DRAUGR_API_TOKEN is not set. It never publishes a run.\n\n" +
			serverDefaults,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			server, byDefault, err := serverArg(args)
			if err != nil {
				return err
			}
			return runLogin(cmd.Context(), cmd.OutOrStdout(), server, byDefault)
		},
	}
	return cmd
}

func newLogoutCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "logout [server]",
		Short: "Revoke the login for a Draugr server and remove it from the keychain",
		Long: "Tell the server to revoke the token `draugr login` stored, and remove it from the OS keychain.\n\n" +
			serverDefaults,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			server, _, err := serverArg(args)
			if err != nil {
				return err
			}
			return runLogout(cmd.Context(), cmd.OutOrStdout(), server)
		},
	}
}

// serverArg is the server a login command names, else $DRAUGR_API_URL, else publish.apiUrl in the
// machine's configuration, else the hosted server, which byDefault reports.
//
// An argument that is empty is refused rather than defaulted: it is a script's unset variable, and
// the server that script meant is not the hosted one.
func serverArg(args []string) (server string, byDefault bool, err error) {
	if len(args) == 1 {
		if server = strings.TrimSpace(args[0]); server == "" {
			return "", false, errors.New("the server argument is empty: pass a URL such as https://draugr.example, " +
				"or no argument to use $DRAUGR_API_URL, publish.apiUrl or " + hostedServer)
		}
	} else {
		if server, err = defaultServer(); err != nil {
			return "", false, err
		}
		if server == "" {
			server, byDefault = hostedServer, true
		}
	}
	server = strings.TrimRight(server, "/")
	if _, err := login.Origin(server); err != nil {
		return "", false, err
	}
	return server, byDefault, nil
}

// defaultServer is the server the environment or the machine's configuration names, or none.
//
// A configuration file that cannot be read is an error, because it may name the organization's own
// server. The project's draugr.config.yaml is not consulted: it is committed with the repository,
// and a repository does not choose where a person signs in.
func defaultServer() (string, error) {
	if server := strings.TrimSpace(os.Getenv("DRAUGR_API_URL")); server != "" {
		return server, nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	res, err := loadConfig(wd)
	if err != nil {
		return "", err
	}
	machine, _ := configuredAPIURLs(res, wd)
	return strings.TrimSpace(machine), nil
}

// unnamedDevice stands in for the hostname in a login to the hosted server by default. The server
// asks for a name and shows it to whoever approves, and a person whose organization runs its own
// server may not have meant this one, so its machine names stay out of the request.
const unnamedDevice = "unnamed"

// runLogin signs in to server. byDefault is a server nobody named, which is said, and which is not
// told the machine's hostname.
func runLogin(ctx context.Context, w io.Writer, server string, byDefault bool) error {
	if netpolicy.Offline() {
		return netpolicy.Refuse("login", server+"/v1/device/code")
	}
	origin, err := login.Origin(server)
	if err != nil {
		return err
	}
	client, err := loginClient(server)
	if err != nil {
		return err
	}
	if byDefault {
		client.Device.Name = unnamedDevice
	}
	// Before the first request, so the server is on the screen before anything is sent to it.
	col := tui.For(w)
	writeLoginServer(w, col, server, byDefault)
	auth, err := client.Authorize(ctx)
	if err != nil {
		return fmt.Errorf("draugr login %s: %w", server, err)
	}
	writeLoginCode(w, col, auth)
	l, err := client.Wait(ctx, auth)
	switch {
	case errors.Is(err, login.ErrDenied):
		return loginDeniedError(auth)
	case errors.Is(err, login.ErrExpired):
		return loginExpiredError(server, auth)
	case err != nil:
		return fmt.Errorf("draugr login %s: %w", server, err)
	}
	if err := loginStore().Set(origin, l); err != nil {
		// A token nobody holds is still live until it expires, so it is ended rather than left.
		if rerr := client.Revoke(context.WithoutCancel(ctx), l.Token); rerr != nil {
			return errors.Join(loginNotStoredError(err), rerr)
		}
		return loginNotStoredError(err)
	}
	_, _ = fmt.Fprintln(w, loginApprovedLine(col, l))
	return nil
}

func runLogout(ctx context.Context, w io.Writer, server string) error {
	origin, err := login.Origin(server)
	if err != nil {
		return err
	}
	store := loginStore()
	l, err := store.Get(origin)
	if errors.Is(err, login.ErrNotLoggedIn) {
		_, _ = fmt.Fprintln(w, logoutNoneLine(tui.For(w), server))
		return nil
	}
	if err != nil {
		return err
	}
	var revokeErr error
	if netpolicy.Offline() {
		revokeErr = netpolicy.Refuse("revoking the token", l.Server+"/v1/device/revoke")
	} else if client, cerr := loginClient(l.Server); cerr != nil {
		revokeErr = cerr
	} else {
		revokeErr = client.Revoke(ctx, l.Token)
	}
	if err := store.Delete(origin); err != nil && !errors.Is(err, login.ErrNotLoggedIn) {
		return err
	}
	if revokeErr != nil {
		return logoutNotRevokedError(l, revokeErr)
	}
	_, _ = fmt.Fprintln(w, logoutLine(tui.For(w), l))
	return nil
}
