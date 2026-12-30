package database

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/tidwall/buntdb"
)

const BitmLinkTable = "bitm_links"

// BitmLink is a durable record of a browser-in-the-middle capture link.
// It is stored separately from session rows so clearing session history or
// cookies does not destroy the operator's ability to reopen a saved browser
// profile. The Chrome profile directory remains under cfg/bitm-profiles/<token>.
type BitmLink struct {
	Token       string            `json:"token"`
	Kind        string            `json:"kind"` // "bitm" or "dynamic"
	Phishlet    string            `json:"phishlet"`
	SessionId   string            `json:"session_id"`
	SessionDbId int               `json:"session_db_id,omitempty"`
	Username    string            `json:"username"`
	Password    string            `json:"password,omitempty"`
	LandingURL  string            `json:"landing_url"`
	UserAgent   string            `json:"useragent"`
	RemoteAddr  string            `json:"remote_addr"`
	Custom      map[string]string `json:"custom,omitempty"`
	TakeoverURL string            `json:"takeover_url"`
	Label       string            `json:"label,omitempty"`
	CookieCount int               `json:"cookie_count,omitempty"`
	CreatedAt   int64             `json:"created_at"`
	UpdatedAt   int64             `json:"updated_at"`
}

func (d *Database) bitmLinkKey(token string) string {
	return BitmLinkTable + ":" + strings.TrimSpace(token)
}

func (d *Database) SaveBitmLink(l *BitmLink) error {
	if d == nil || d.db == nil {
		return fmt.Errorf("database unavailable")
	}
	if l == nil || strings.TrimSpace(l.Token) == "" {
		return fmt.Errorf("bitm link token is required")
	}
	now := time.Now().UTC().Unix()
	l.Token = strings.TrimSpace(l.Token)
	if l.Kind == "" {
		l.Kind = "bitm"
	}
	if l.CreatedAt <= 0 {
		l.CreatedAt = now
	}
	if l.UpdatedAt <= 0 {
		l.UpdatedAt = now
	}
	if l.Custom == nil {
		l.Custom = map[string]string{}
	}
	jf, err := json.Marshal(l)
	if err != nil {
		return err
	}
	return d.db.Update(func(tx *buntdb.Tx) error {
		_, _, _ = tx.Set(d.bitmLinkKey(l.Token), string(jf), nil)
		return nil
	})
}

func (d *Database) GetBitmLink(token string) (*BitmLink, error) {
	if d == nil || d.db == nil {
		return nil, fmt.Errorf("database unavailable")
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, fmt.Errorf("bitm link not found")
	}
	var out *BitmLink
	err := d.db.View(func(tx *buntdb.Tx) error {
		v, err := tx.Get(d.bitmLinkKey(token))
		if err != nil {
			return err
		}
		l := &BitmLink{}
		if err := json.Unmarshal([]byte(v), l); err != nil {
			return err
		}
		out = l
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (d *Database) ListBitmLinks() ([]*BitmLink, error) {
	if d == nil || d.db == nil {
		return nil, fmt.Errorf("database unavailable")
	}
	out := []*BitmLink{}
	prefix := BitmLinkTable + ":"
	err := d.db.View(func(tx *buntdb.Tx) error {
		return tx.Ascend("", func(key, val string) bool {
			if !strings.HasPrefix(key, prefix) {
				return true
			}
			l := &BitmLink{}
			if err := json.Unmarshal([]byte(val), l); err == nil && l.Token != "" {
				out = append(out, l)
			}
			return true
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (d *Database) DeleteBitmLink(token string) error {
	if d == nil || d.db == nil {
		return fmt.Errorf("database unavailable")
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return fmt.Errorf("bitm link not found")
	}
	return d.db.Update(func(tx *buntdb.Tx) error {
		if _, err := tx.Delete(d.bitmLinkKey(token)); err != nil {
			return err
		}
		return nil
	})
}

func (d *Database) DeleteAllBitmLinks() (int, error) {
	if d == nil || d.db == nil {
		return 0, fmt.Errorf("database unavailable")
	}
	links, err := d.ListBitmLinks()
	if err != nil {
		return 0, err
	}
	deleted := 0
	for _, l := range links {
		if err := d.DeleteBitmLink(l.Token); err == nil {
			deleted++
		}
	}
	return deleted, nil
}

// GetSessionBySid returns the session row for an engine session token.
func (d *Database) GetSessionBySid(sid string) (*Session, error) {
	if d == nil || d.db == nil {
		return nil, fmt.Errorf("database unavailable")
	}
	return d.sessionsGetBySid(sid)
}
