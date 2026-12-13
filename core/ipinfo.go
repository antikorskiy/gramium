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
	Query      string  `json:"ip"`
	Success    bool    `json:"success"`
	Country    string  `json:"country"`
	RegionName string  `json:"region"`
	City       string  `json:"city"`
	Lat        float64 `json:"latitude"`
	Lon        float64 `json:"longitude"`
	Connection struct {
		ASN uint32 `json:"asn"`
		Org string `json:"org"`
		ISP string `json:"isp"`
	} `json:"connection"`
	Timezone struct {
		ID string `json:"id"`
	} `json:"timezone"`
}

// GetIPInfo asks ipwho.is over HTTPS for the public IP address.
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
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ipwho.is/", nil)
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
	if !info.Success {
		return nil, errors.New("ipwho.is returned an error")
	}
	for _, s := range []*string{&info.Query, &info.Country, &info.RegionName, &info.City,
		&info.Connection.Org, &info.Connection.ISP, &info.Timezone.ID} {
		*s = safe.Text(*s, 100)
	}
	return &info, nil
}
