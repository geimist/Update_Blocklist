package appdb

import (
	"database/sql"
	"fmt"
	"sort"
)

// HitHour holds the connection attempts from blocked addresses in one full hour.
type HitHour struct {
	Hour      int64 // Unix time
	WebOpen   int64 // ports of websites, protection not active
	WebDenied int64 // ports of websites, protection active
	Other     int64 // all other ports
}

// HitDay is one chart column.
type HitDay struct {
	Day       string `json:"day"`
	WebOpen   int64  `json:"web_open"`
	WebDenied int64  `json:"web_denied"`
	Other     int64  `json:"other"`
}

// HitDays returns the sums per local day. span <= 0 means the whole history.
// live are sums that are not stored yet.
func HitDays(db *sql.DB, span int, live *HitHour) ([]HitDay, error) {
	since := "0000-00-00"
	if span > 0 {
		if err := db.QueryRow(`SELECT date('now','localtime', ?)`, fmt.Sprintf("-%d days", span)).Scan(&since); err != nil {
			return nil, err
		}
	}
	rows, err := db.Query(`
SELECT date(hour, 'unixepoch', 'localtime') AS day, SUM(web_open), SUM(web_denied), SUM(other)
FROM hits GROUP BY day HAVING day >= ? ORDER BY day`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HitDay{}
	for rows.Next() {
		var d HitDay
		if err := rows.Scan(&d.Day, &d.WebOpen, &d.WebDenied, &d.Other); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil || live == nil {
		return out, err
	}
	rows.Close()
	var day string
	if err := db.QueryRow(`SELECT date(?, 'unixepoch', 'localtime')`, live.Hour).Scan(&day); err != nil {
		return nil, err
	}
	if day < since {
		return out, nil
	}
	i := sort.Search(len(out), func(i int) bool { return out[i].Day >= day })
	if i == len(out) || out[i].Day != day {
		out = append(out, HitDay{})
		copy(out[i+1:], out[i:])
		out[i] = HitDay{Day: day}
	}
	out[i].WebOpen += live.WebOpen
	out[i].WebDenied += live.WebDenied
	out[i].Other += live.Other
	return out, nil
}
