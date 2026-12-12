package core

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"gramium/internal/safe"
)

type IPInfo struct {
	Status      string  `json:"status"`
	Country     string  `json:"country"`
	CountryCode string  `json:"countryCode"`
	Region      string  `json:"region"`
	RegionName  string  `json:"regionName"`
	City        string  `json:"city"`
	Zip         string  `json:"zip"`
	Lat         float64 `json:"lat"`
	Lon         float64 `json:"lon"`
	Timezone    string  `json:"timezone"`
	Isp         string  `json:"isp"`
	Org         string  `json:"org"`
	As          string  `json:"as"`
	Query       string  `json:"query"`
}

// GetIPInfo asks ip-api.com for the public IP. The free endpoint is plain HTTP, so
// the network path (or proxy exit) can read and alter the answer.
func (n *Node) GetIPInfo() (*IPInfo, error) {
	tr := &http.Transport{DisableKeepAlives: true} // Proxy is nil: environment variables are ignored
	if proxyURL := n.Proxy(); proxyURL != "" {
		dial, err := safe.ProxyDialer(proxyURL)
		if err != nil {
			return nil, err
		}
		tr.DialContext = dial
	}
	ctx, cancel := context.WithTimeout(n.ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://ip-api.com/json/", nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var info IPInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&info); err != nil {
		return nil, err
	}
	if info.Status != "success" {
		return nil, errors.New("ip-api.com returned an error")
	}
	for _, s := range []*string{&info.Country, &info.CountryCode, &info.Region, &info.RegionName, &info.City,
		&info.Zip, &info.Timezone, &info.Isp, &info.Org, &info.As, &info.Query} {
		*s = safe.Text(*s, 100)
	}
	return &info, nil
}
