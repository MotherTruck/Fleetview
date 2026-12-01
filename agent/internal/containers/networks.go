package containers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"time"
)

// Network is one Docker network as reported by the dashboard's "Networks"
// panel -- a sibling view to the container/volume lists, for the same
// "see what's on this host, clean up what's unused" workflow Portainer's
// network browser covers.
type Network struct {
	Name    string `json:"name"`
	Driver  string `json:"driver"`
	Scope   string `json:"scope"`
	Subnet  string `json:"subnet,omitempty"`
	Gateway string `json:"gateway,omitempty"`
	// Internal mirrors Docker's own flag: true means containers on this
	// network can't reach the outside world through it.
	Internal   bool     `json:"internal"`
	CreatedAt  string   `json:"created_at"`
	Containers []string `json:"containers"`
	// InUse is true when at least one container is attached -- derived
	// from Docker's own "dangling" filter rather than just checking
	// len(Containers), so it matches exactly what `docker network prune`
	// would remove (which also always excludes the three predefined
	// networks regardless of attachment).
	InUse bool `json:"in_use"`
}

type dockerNetworkIPAMConfig struct {
	Subnet  string `json:"Subnet"`
	Gateway string `json:"Gateway"`
}

type dockerNetworkIPAM struct {
	Config []dockerNetworkIPAMConfig `json:"Config"`
}

type dockerNetworkContainer struct {
	Name string `json:"Name"`
}

type dockerNetwork struct {
	Name       string                            `json:"Name"`
	Driver     string                            `json:"Driver"`
	Scope      string                            `json:"Scope"`
	Created    string                            `json:"Created"`
	Internal   bool                              `json:"Internal"`
	IPAM       dockerNetworkIPAM                 `json:"IPAM"`
	Containers map[string]dockerNetworkContainer `json:"Containers"`
}

// CollectNetworks lists every Docker network on this host, each flagged
// with whether it's currently attached to a container and which
// containers those are. Called unconditionally alongside Collect
// (container inventory) -- "available" mirrors Collect's own meaning
// (false when Docker itself isn't reachable, not when there simply are
// no custom networks).
func CollectNetworks(ctx context.Context) (bool, []Network, error) {
	return collectNetworksWithClient(ctx, dockerClient())
}

func collectNetworksWithClient(ctx context.Context, client *http.Client) (bool, []Network, error) {
	all, err := fetchNetworkList(ctx, client, "")
	if err != nil {
		return false, []Network{}, nil
	}
	danglingFilter := url.QueryEscape(`{"dangling":["true"]}`)
	dangling, err := fetchNetworkList(ctx, client, "?filters="+danglingFilter)
	if err != nil {
		// Falling back to "every network counted in-use" (rather than
		// failing the whole collection) is the safe direction to err in:
		// it only suppresses the prune-candidate badge, never offers to
		// delete something we failed to confirm is actually unused.
		dangling = nil
	}
	danglingNames := make(map[string]bool, len(dangling))
	for _, network := range dangling {
		danglingNames[network.Name] = true
	}
	result := make([]Network, 0, len(all))
	for _, network := range all {
		var subnet, gateway string
		if len(network.IPAM.Config) > 0 {
			subnet = network.IPAM.Config[0].Subnet
			gateway = network.IPAM.Config[0].Gateway
		}
		result = append(result, Network{
			Name:       network.Name,
			Driver:     network.Driver,
			Scope:      network.Scope,
			Subnet:     subnet,
			Gateway:    gateway,
			Internal:   network.Internal,
			CreatedAt:  network.Created,
			Containers: attachedContainerNames(ctx, client, network.Name),
			InUse:      !danglingNames[network.Name],
		})
	}
	return true, result, nil
}

// attachedContainerNames inspects one network to list which containers are
// currently attached to it -- the plain network list (fetchNetworkList)
// doesn't include this, only a per-network inspect does. A failure here
// (network removed mid-scan, Docker hiccup) just yields an empty list
// rather than failing the whole collection over one network's detail.
func attachedContainerNames(ctx context.Context, client *http.Client, name string) []string {
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://docker/networks/"+url.PathEscape(name), nil)
	if err != nil {
		return []string{}
	}
	response, err := client.Do(request)
	if err != nil {
		return []string{}
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return []string{}
	}
	var decoded dockerNetwork
	if err := json.NewDecoder(response.Body).Decode(&decoded); err != nil {
		return []string{}
	}
	names := make([]string, 0, len(decoded.Containers))
	for _, container := range decoded.Containers {
		names = append(names, container.Name)
	}
	sort.Strings(names)
	return names
}

func fetchNetworkList(ctx context.Context, client *http.Client, query string) ([]dockerNetwork, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://docker/networks"+query, nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("Docker returned %s", response.Status)
	}
	var decoded []dockerNetwork
	if err := json.NewDecoder(response.Body).Decode(&decoded); err != nil {
		return nil, fmt.Errorf("decode Docker networks: %w", err)
	}
	return decoded, nil
}

// RemoveNetwork deletes one named network. Docker itself refuses with 403
// if the network still has active endpoints (even one container), and
// always refuses to remove any of the three predefined networks (bridge,
// host, none) regardless of attachment -- so this never needs its own
// "is it actually removable" check, the engine is the source of truth,
// same as RemoveVolume.
func RemoveNetwork(ctx context.Context, name string) error {
	client := dockerClient()
	client.Timeout = 15 * time.Second
	return removeNetworkWithClient(ctx, client, name)
}

func removeNetworkWithClient(ctx context.Context, client *http.Client, name string) error {
	if !volumeNamePattern.MatchString(name) {
		return fmt.Errorf("invalid Docker network name")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodDelete, "http://docker/networks/"+url.PathEscape(name), nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("Docker network remove: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		return nil
	}
	return fmt.Errorf("Docker network remove: %s", dockerErrorMessage(response))
}

type dockerPruneNetworksResponse struct {
	NetworksDeleted []string `json:"NetworksDeleted"`
}

// PruneNetworks removes every network not attached to any container, the
// same operation `docker network prune` performs -- one request rather
// than looping RemoveNetwork per name, matching PruneVolumes's reasoning
// exactly. Docker itself always excludes the three predefined networks
// from pruning, so this never risks removing bridge/host/none.
func PruneNetworks(ctx context.Context) ([]string, error) {
	client := dockerClient()
	client.Timeout = 2 * time.Minute
	return pruneNetworksWithClient(ctx, client)
}

func pruneNetworksWithClient(ctx context.Context, client *http.Client) ([]string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://docker/networks/prune", nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("Docker network prune: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("Docker network prune: %s", dockerErrorMessage(response))
	}
	var decoded dockerPruneNetworksResponse
	if err := json.NewDecoder(response.Body).Decode(&decoded); err != nil {
		return nil, fmt.Errorf("decode Docker network prune response: %w", err)
	}
	return decoded.NetworksDeleted, nil
}
