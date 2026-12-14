// certstream-web is a small web UI for the certificates that
// certstream-clickhouse loads into ClickHouse: search by name, domain,
// organisation or CA, a read-only SQL page, summaries and exports.
// Access is by invitation only; users sign in with an emailed link.
//
//	certstream-web -config certstream-web.yaml             run the server
//	certstream-web -config certstream-web.yaml invite EMAIL add a user and send them a link
//	certstream-web -config certstream-web.yaml revoke EMAIL remove a user's access
//	certstream-web -config certstream-web.yaml users        list users
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"
	"time"
)

var version = "dev"

func main() {
	if os.Getenv("JOURNAL_STREAM") != "" {
		// systemd's journal adds its own timestamps.
		log.SetFlags(0)
	}

	configPath := flag.String("config", "certstream-web.yaml", "configuration file")
	showVersion := flag.Bool("version", false, "print the version and exit")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `Usage: %s [-config FILE] [command]

Commands:
  serve                       run the web server (the default)
  invite [-no-email] EMAIL... give EMAIL access and send a sign-in link valid for 3 days;
                              with -no-email, or no SMTP settings, print the link instead
  revoke EMAIL...             remove access and end the user's sessions
  users                       list users
  ai-grant EMAIL...           let invited users use the Ask page
  ai-revoke EMAIL...          stop them using it
  ai-check [-model M]         test the ai settings: ClickHouse grants and each model
  ai-usage [-days N]          questions, tokens and cost per model and per user
  eval [-model M]... [-file F] [-only TEXT] [-v]
                              ask test questions and score each model's answers

Flags:
`, os.Args[0])
		flag.PrintDefaults()
	}

	flag.Parse()

	if *showVersion {
		fmt.Println("certstream-web", version)
		return
	}

	cfg, err := loadConfig(*configPath)
	if err != nil {
		log.Fatal(err)
	}

	store, err := openStore(cfg.DataDir)
	if err != nil {
		log.Fatal(err)
	}
	defer store.Close()

	args := flag.Args()
	cmd := "serve"

	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}

	switch cmd {
	case "serve":
		err = serve(cfg, store)
	case "invite":
		err = invite(cfg, store, args)
	case "revoke":
		err = revoke(store, args)
	case "users":
		err = listUsers(store)
	case "ai-grant":
		err = setAI(store, args, true)
	case "ai-revoke":
		err = setAI(store, args, false)
	case "ai-check":
		err = aiCheck(cfg, args)
	case "ai-usage":
		err = aiUsage(store, args)
	case "eval":
		err = evalRun(cfg, args)
	default:
		flag.Usage()
		os.Exit(2)
	}

	if err != nil {
		log.Fatal(err)
	}
}

func serve(cfg *Config, store *Store) error {
	s, err := newServer(cfg, store)
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		// No write timeout: exports stream for as long as they take.
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()

		for {
			if err := store.Prune(); err != nil {
				log.Printf("pruning sessions: %v", err)
			}

			select {
			case <-t.C:
			case <-ctx.Done():
				return
			}
		}
	}()

	go func() {
		<-ctx.Done()

		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		_ = srv.Shutdown(shutdown)
	}()

	if cfg.ClickHouse.InsecureSkipVerify {
		log.Printf("WARNING: clickhouse.insecure_skip_verify is set: ClickHouse's TLS certificate is not checked")
	}

	if !s.mailer.configured() {
		log.Printf("SMTP is not configured: sign-in links will be written to this log")
	}

	log.Printf("certstream-web %s listening on %s (public URL %s), ClickHouse %s database %s",
		version, cfg.Listen, cfg.PublicURL, cfg.ClickHouse.URL, cfg.ClickHouse.Database)

	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}

	return nil
}

func invite(cfg *Config, store *Store, args []string) error {
	fs := flag.NewFlagSet("invite", flag.ExitOnError)
	noEmail := fs.Bool("no-email", false, "print the sign-in link instead of emailing it")
	_ = fs.Parse(args)

	if fs.NArg() == 0 {
		return errors.New("usage: invite [-no-email] EMAIL...")
	}

	mailer := &Mailer{cfg: cfg.SMTP}
	by := "command line"

	if u := os.Getenv("SUDO_USER"); u != "" {
		by += " (" + u + ")"
	} else if u := os.Getenv("USER"); u != "" {
		by += " (" + u + ")"
	}

	for _, a := range fs.Args() {
		email, err := normalizeEmail(a)
		if err != nil {
			return err
		}

		if err := store.Invite(email, by); err != nil {
			return err
		}

		token, err := store.NewLoginToken(email, inviteLinkValid)
		if err != nil {
			return err
		}

		link := cfg.PublicURL + "/auth?t=" + token

		if *noEmail || !mailer.configured() {
			fmt.Printf("Invited %s. Sign-in link (works once, for 3 days):\n%s\n", email, link)
			continue
		}

		err = mailer.sendLink(email, "You're invited to certstream",
			"You have been given access to certstream, a search of Certificate Transparency logs. Use this link to sign in:",
			link, inviteLinkValid)
		if err != nil {
			return fmt.Errorf("invited %s, but the email failed: %w\nRun invite again with -no-email to get a link to pass on", email, err)
		}

		fmt.Printf("Invited %s and emailed a sign-in link. Later they can ask for a new link at %s/login\n", email, cfg.PublicURL)
	}

	return nil
}

func revoke(store *Store, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: revoke EMAIL...")
	}

	for _, a := range args {
		email, err := normalizeEmail(a)
		if err != nil {
			return err
		}

		if err := store.Revoke(email); err != nil {
			return fmt.Errorf("%s: %w", email, err)
		}

		fmt.Printf("Revoked %s and ended their sessions. invite gives access again.\n", email)
	}

	return nil
}

func listUsers(store *Store) error {
	users, err := store.Users()
	if err != nil {
		return err
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "EMAIL\tSTATUS\tASK PAGE\tINVITED\tLAST SIGN-IN\tINVITED BY")

	for _, u := range users {
		status := "active"
		if u.Disabled {
			status = "revoked"
		}

		last := "never"
		if !u.LastLogin.IsZero() {
			last = u.LastLogin.Format("2006-01-02 15:04")
		}

		ai := "no"
		if u.AI {
			ai = "yes"
		}

		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", u.Email, status, ai, u.InvitedAt.Format("2006-01-02"), last, u.InvitedBy)
	}

	return tw.Flush()
}
