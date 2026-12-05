package profile

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// Catalog contains manually entered profiles and the last successful contents
// of each subscription.
type Catalog struct {
	Manual        []Profile      `json:"manual"`
	Subscriptions []Subscription `json:"subscriptions"`
}

// Subscription identifies a feed by its original URL and stores the most
// recently imported VLESS profiles from it.
type Subscription struct {
	URL      string    `json:"url"`
	Profiles []Profile `json:"profiles"`
}

const maxCatalogBytes = 16 << 20

var errInvalidCatalog = errors.New("invalid profile catalog")

// Load reads a catalog. A missing catalog is an empty, ready-to-use catalog.
func Load(path string) (Catalog, error) {
	if path == "" {
		return Catalog{}, errInvalidCatalog
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return emptyCatalog(), nil
	}
	if err != nil {
		return Catalog{}, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxCatalogBytes+1))
	if err != nil {
		return Catalog{}, err
	}
	if len(data) > maxCatalogBytes {
		return Catalog{}, errInvalidCatalog
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var catalog Catalog
	if err := decoder.Decode(&catalog); err != nil {
		return Catalog{}, errInvalidCatalog
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return Catalog{}, errInvalidCatalog
	}
	normalizeCatalog(&catalog)
	return catalog, nil
}

// Save writes a same-directory temporary file and replaces the catalog with
// os.Rename. Profile URIs contain reusable credentials.
func (c Catalog) Save(path string) error {
	if path == "" {
		return errInvalidCatalog
	}
	c.Subscriptions = append([]Subscription(nil), c.Subscriptions...)
	normalizeCatalog(&c)
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return errInvalidCatalog
	}
	data = append(data, '\n')
	if len(data) > maxCatalogBytes {
		return errInvalidCatalog
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	base := filepath.Base(path)
	temp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempName, path); err != nil {
		return err
	}
	return nil
}

func emptyCatalog() Catalog {
	return Catalog{Manual: []Profile{}, Subscriptions: []Subscription{}}
}

func normalizeCatalog(c *Catalog) {
	if c.Manual == nil {
		c.Manual = []Profile{}
	}
	if c.Subscriptions == nil {
		c.Subscriptions = []Subscription{}
	}
	for i := range c.Subscriptions {
		if c.Subscriptions[i].Profiles == nil {
			c.Subscriptions[i].Profiles = []Profile{}
		}
	}
}
