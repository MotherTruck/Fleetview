package containers

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestCollectNetworksFlagsDanglingNetworksAsUnused(t *testing.T) {
	all := []dockerNetwork{
		{Name: "used-net", Driver: "bridge", Scope: "local", Created: "2026-01-01T00:00:00Z"},
		{Name: "unused-net", Driver: "bridge", Scope: "local", Created: "2026-01-02T00:00:00Z"},
	}
	dangling := []dockerNetwork{all[1]}
	client := &http.Client{Transport: volumeTransportFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/networks" {
			if req.URL.Query().Get("filters") != "" {
				return jsonResponse(t, 200, dangling), nil
			}
			return jsonResponse(t, 200, all), nil
		}
		// Per-network inspect call for attached container names.
		return jsonResponse(t, 200, dockerNetwork{Containers: map[string]dockerNetworkContainer{}}), nil
	})}
	available, networks, err := collectNetworksWithClient(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	if !available {
		t.Fatal("expected available=true")
	}
	if len(networks) != 2 {
		t.Fatalf("expected 2 networks, got %d", len(networks))
	}
	byName := map[string]Network{}
	for _, n := range networks {
		byName[n.Name] = n
	}
	if !byName["used-net"].InUse {
		t.Error("used-net should be InUse=true")
	}
	if byName["unused-net"].InUse {
		t.Error("unused-net should be InUse=false")
	}
}

func TestCollectNetworksIncludesAttachedContainerNames(t *testing.T) {
	all := []dockerNetwork{{Name: "appnet", Driver: "bridge", Scope: "local"}}
	client := &http.Client{Transport: volumeTransportFunc(func(req *http.Request) (*http.Response, error) {
		switch {
		case req.URL.Path == "/networks":
			return jsonResponse(t, 200, all), nil
		case req.URL.Path == "/networks/appnet":
			return jsonResponse(t, 200, dockerNetwork{
				Containers: map[string]dockerNetworkContainer{
					"abc": {Name: "web"},
					"def": {Name: "db"},
				},
			}), nil
		default:
			t.Fatalf("unexpected request path %s", req.URL.Path)
			return nil, nil
		}
	})}
	_, networks, err := collectNetworksWithClient(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	if len(networks) != 1 {
		t.Fatalf("expected 1 network, got %d", len(networks))
	}
	if got := networks[0].Containers; len(got) != 2 || got[0] != "db" || got[1] != "web" {
		t.Fatalf("expected sorted [db web], got %v", got)
	}
}

func TestCollectNetworksUnavailableWhenDockerUnreachable(t *testing.T) {
	client := &http.Client{Transport: volumeTransportFunc(func(_ *http.Request) (*http.Response, error) {
		return nil, context.DeadlineExceeded
	})}
	available, networks, err := collectNetworksWithClient(context.Background(), client)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if available {
		t.Error("expected available=false")
	}
	if len(networks) != 0 {
		t.Errorf("expected no networks, got %d", len(networks))
	}
}

func TestRemoveNetworkRejectsUntrustedNames(t *testing.T) {
	for _, name := range []string{"../etc/passwd", "name with spaces", "", strings.Repeat("a", 300)} {
		if err := removeNetworkWithClient(context.Background(), http.DefaultClient, name); err == nil {
			t.Errorf("accepted invalid network name %q", name)
		}
	}
}

func TestRemoveNetworkUsesConstrainedDockerRequest(t *testing.T) {
	client := &http.Client{Transport: volumeTransportFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != "DELETE" || req.URL.Host != "docker" || req.URL.Path != "/networks/my-net" {
			t.Errorf("unexpected request %s %s", req.Method, req.URL.String())
		}
		return &http.Response{StatusCode: 204, Body: http.NoBody, Header: http.Header{}}, nil
	})}
	if err := removeNetworkWithClient(context.Background(), client, "my-net"); err != nil {
		t.Fatal(err)
	}
	client.Transport = volumeTransportFunc(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 403, Status: "403 Forbidden", Body: http.NoBody, Header: http.Header{}}, nil
	})
	if err := removeNetworkWithClient(context.Background(), client, "my-net"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected Docker 403 error, got %v", err)
	}
}

func TestPruneNetworksParsesResponse(t *testing.T) {
	client := &http.Client{Transport: volumeTransportFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != "POST" || req.URL.Path != "/networks/prune" {
			t.Errorf("unexpected request %s %s", req.Method, req.URL.String())
		}
		return jsonResponse(t, 200, dockerPruneNetworksResponse{NetworksDeleted: []string{"a", "b"}}), nil
	})}
	deleted, err := pruneNetworksWithClient(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	if len(deleted) != 2 {
		t.Fatalf("unexpected result: deleted=%v", deleted)
	}
}
