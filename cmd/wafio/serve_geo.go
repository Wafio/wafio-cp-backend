package main

import (
	"log"
	"os"
	"path/filepath"

	"github.com/wafio/wafio-cp-backend/internal/adapter/http/handlers"
	"github.com/wafio/wafio-cp-backend/internal/config"
	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/shared/geo"
)

// findGeoDB looks for dir/prefix*/filename (dated dirs e.g. GeoLite2-City_20260101/GeoLite2-City.mmdb).
// If a normalized name is provided it is checked first at dir/normalized (e.g. country.mmdb).
func findGeoDB(dir, prefix, filename, normalized string) string {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return ""
	}
	// Check normalized filename first (produced by `wafio fetch-data`).
	if normalized != "" {
		p := filepath.Join(absDir, normalized)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	// Fallback: scan for dated sub-directory.
	entries, err := os.ReadDir(absDir)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if !e.IsDir() || len(e.Name()) < len(prefix) {
			continue
		}
		if e.Name()[:len(prefix)] == prefix {
			p := filepath.Join(absDir, e.Name(), filename)
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	return ""
}

// geoServices holds the GeoIP readers of the process. A reader whose database file is
// missing or unreadable stays off: the enricher is then a no-op and the lookup is nil.
type geoServices struct {
	enricher         handlers.GeoEnricher
	enricherReloader handlers.GeoEnricherReloader
	enricherCloser   *geo.MaxMindEnricher
	lookup           domain.GeoLookup
	lookupReloader   handlers.GeoLookupReloader
	ranges           handlers.GeoRangeSource
	lookupCloser     *geo.MaxMindLookup
}

func openGeoServices(cfg *config.Config) geoServices {
	g := geoServices{enricher: geo.NoopEnricher{}}
	geoDir := filepath.Join("security-data", "geoip")
	g.openEnricher(cfg, geoDir)
	g.openLookup(cfg, geoDir)
	return g
}

// close releases the readers, the lookup first.
func (g *geoServices) close() {
	if g.lookupCloser != nil {
		_ = g.lookupCloser.Close() // shutdown path; nothing left to report
	}
	if g.enricherCloser != nil {
		_ = g.enricherCloser.Close() // shutdown path; nothing left to report
	}
}

// openEnricher sets up the enricher for the dashboard geo map (city, lat, lon, ISP) from GeoLite2-City
// and GeoLite2-ASN. WAFIO_GEOIP_DB_PATH is for geoblocking (Country); city/ISP need separate City and ASN DBs.
func (g *geoServices) openEnricher(cfg *config.Config, geoDir string) {
	cityPath := cfg.Geo.CityDBPath
	asnPath := cfg.Geo.ASNDBPath
	if cityPath == "" {
		cityPath = findGeoDB(geoDir, "GeoLite2-City", "GeoLite2-City.mmdb", "city.mmdb")
	}
	if asnPath == "" {
		asnPath = findGeoDB(geoDir, "GeoLite2-ASN", "GeoLite2-ASN.mmdb", "asn.mmdb")
	}
	if cityPath == "" && asnPath == "" {
		return
	}
	e, err := geo.NewMaxMindEnricher(cityPath, asnPath)
	if err != nil {
		log.Printf("GeoIP enricher init failed: %v (geo map will show country only)", err)
		return
	}
	g.enricher = e
	if closer, ok := e.(*geo.MaxMindEnricher); ok {
		g.enricherReloader = closer
		g.enricherCloser = closer
	}
	if cityPath != "" {
		log.Printf("Geo map: city/lat/lon from %s", cityPath)
	}
	if asnPath != "" {
		log.Printf("Geo map: ISP from %s", asnPath)
	}
}

// openLookup sets up the country-only lookup that adds country codes to WAF agent decision telemetry.
func (g *geoServices) openLookup(cfg *config.Config, geoDir string) {
	countryPath := cfg.Geo.CountryDBPath
	if countryPath == "" {
		countryPath = findGeoDB(geoDir, "GeoLite2-Country", "GeoLite2-Country.mmdb", "country.mmdb")
	}
	if countryPath == "" {
		return
	}
	l, err := geo.NewMaxMindLookup(countryPath)
	if err != nil {
		log.Printf("GeoIP country lookup init failed: %v (WAF agent events won't have country codes)", err)
		return
	}
	g.lookup = l
	if closer, ok := l.(*geo.MaxMindLookup); ok {
		g.lookupReloader = closer
		g.ranges = closer
		g.lookupCloser = closer
	}
	log.Printf("GeoIP country lookup: %s", countryPath)
}
