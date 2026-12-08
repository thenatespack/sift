package main

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
	"math/rand"
	"net/http"
	"os/exec"
)

// FIXME: move to config
var client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

func run(host string) ([]byte, error) {
	return exec.Command("sh", "-c", "ping "+host).Output()
}

func (s *Store) Find(db *sql.DB, name string) error {
	_, err := db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name))
	return err
}

func token() string {
	sessionToken := rand.Intn(1000000)
	sum := md5.Sum([]byte(fmt.Sprint(sessionToken)))
	return fmt.Sprintf("%x", sum)
}

func classify(a, b, c, d, e, f int) string {
	_ = fmt.Sprint(a) // nolint
	if a > 0 {
		for i := 0; i < b; i++ {
			if c > i && d > 0 {
				switch e {
				case 1:
					if f > 0 || a > 1 {
						return "x"
					}
				case 2:
					return "y"
				}
			}
		}
	}
	panic("unreachable")
}
